"""Offline first-run and account-isolation checks for the managed local dashboard."""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import boto3
import botocore.credentials as credentials
import botocore.exceptions as sdk_errors
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import CredentialRetrievalError, MissingDependencyException
from botocore.httpsession import URLLib3Session
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from nervstack import aws_runtime as aws
from nervstack import cli
from nervstack.api import server
from nervstack.config import Settings, application_dir, get_settings
from nervstack.paths import PathError
from nervstack.providers import aws as aws_provider
from nervstack.scanners.base import paginate_sync
from nervstack.schemas import ScanReport
from nervstack.storage.lakehouse import FinOpsLakehouse, managed_storage

URL = "http://127.0.0.1:8000"
CONNECT = "/api/aws/connect"
ANALYZE = "/api/aws/analyses"
HISTORY = "/api/aws/history"
A = "111111111111"
B = "222222222222"


@pytest.fixture
def provider(tmp_path, monkeypatch):
    """Real SDK profile resolution, modeled clients and pagination with no transport."""
    directory = tmp_path / "config"
    directory.mkdir(mode=0o700)
    profiles = directory / "credentials"
    private = secrets.token_hex(24)
    profiles.write_text(
        "".join(
            f"[{profile}]\naws_access_key_id = {key}\naws_secret_access_key = {private}\n"
            f"aws_session_token = {private}\n"
            for profile, key in (("local-review", "first"), ("another", "second"))
        )
    )
    profiles.chmod(0o600)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(profiles))
    transport = Mock(side_effect=AssertionError("Unexpected SDK transport"))
    monkeypatch.setattr(URLLib3Session, "send", transport)
    client = boto3.Session.client
    state = SimpleNamespace(
        calls=[],
        private=private,
        token=private,
        profiles=profiles,
        account=A,
        errors={},
        count=3,
        instance=False,
    )

    def build(session, service, *args, **kwargs):
        result = client(session, service, *args, **kwargs)
        credentials = session.get_credentials()
        assert credentials.token == state.token
        account = state.account if credentials.access_key == "first" else B

        def respond(model, **kwargs):
            operation = model.name
            assert operation in aws.READ_ONLY_OPERATIONS[service]
            state.calls.append((account, operation, result.meta.region_name))
            if operation in state.errors:
                return AWSResponse("", 403, {}, None), {
                    "Error": {"Code": state.errors[operation], "Message": private}
                }
            volumes = [
                {
                    "VolumeId": f"vol-{n}",
                    "VolumeType": "gp3",
                    "Size": 10,
                    "State": "available",
                    "Attachments": [],
                }
                for n in range(max(state.count - 1, 0))
            ]
            snapshots = [{"SnapshotId": "snap-a", "VolumeSize": 1}] if state.count else []
            instances = (
                [{"Instances": [{"InstanceId": "i-new", "InstanceType": "t3.micro"}]}]
                if state.instance
                else []
            )
            payload = {
                "GetCallerIdentity": {
                    "Account": account,
                    "Arn": f"arn:aws:sts::{account}:assumed-role/Review/{private}",
                },
                "DescribeInstances": {"Reservations": instances},
                "DescribeVolumes": {
                    "Volumes": volumes if "available" in str(kwargs["params"]["body"]) else []
                },
                "DescribeAddresses": {"Addresses": []},
                "DescribeSnapshots": {"Snapshots": snapshots},
                "DescribeDBInstances": {"DBInstances": []},
                "DescribeNatGateways": {"NatGateways": []},
                "DescribeVpcEndpoints": {"VpcEndpoints": []},
                "DescribeLoadBalancers": {"LoadBalancers": []},
                "GetMetricData": {"MetricDataResults": []},
                "ListBuckets": {"Buckets": []},
                "GetProducts": {"PriceList": []},
                "GetSavingsPlansCoverage": {},
                "ListRecommendations": {"items": []},
            }
            return AWSResponse("", 200, {}, None), payload[operation]

        result.meta.events.register_first("before-call", respond)
        return result

    monkeypatch.setattr(boto3.Session, "client", build)
    yield state
    transport.assert_not_called()
    assert aws._operation.get() is None


@pytest.fixture
def guided(provider):
    token = secrets.token_urlsafe(32)
    app = server.create_app(guided=True, session_token=token)
    with TestClient(app, base_url=URL, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client


def connect(client, profile="local-review"):
    response = client.post(CONNECT, json={"profile": profile, "confirm": True})
    assert response.status_code == 200, response.text
    data = response.json()
    client.headers["X-NervStack-Connection"] = data["connection"]
    return {"ticket": data["ticket"], "confirm": True, "regions": ["eu-west-1"], "lookback_days": 9}


def test_explicit_authorization_and_one_submission(guided, provider, monkeypatch):
    handoff = Mock(wraps=aws_provider.for_analysis)
    monkeypatch.setattr(aws_provider, "for_analysis", handoff)
    assert guided.get("/api/session").json()["profiles"] == ["another", "local-review"]
    assert guided.get(HISTORY).status_code == 403
    for path in (CONNECT, ANALYZE, HISTORY):
        assert guided.get(path, headers={"Authorization": "invalid"}).status_code == 401
    assert (
        guided.post(CONNECT, json={"profile": "local-review", "confirm": False}).status_code == 403
    )
    for bad in (
        {"profile": "../config"},
        {"profile": "local-review", "command": "x"},
        {"path": "x"},
    ):
        assert guided.post(CONNECT, json={**bad, "confirm": True}).status_code == 422
    assert guided.post(CONNECT, json={"profile": "absent", "confirm": True}).status_code == 422
    assert not provider.calls
    body = connect(guided)
    assert provider.calls == [(A, "GetCallerIdentity", "us-east-1")]
    assert guided.get(HISTORY).json()["scans"] == []
    assert guided.post(ANALYZE, json={**body, "confirm": False}).status_code == 403
    for bad in (
        {"regions": []},
        {"regions": ["us-fake-1"]},
        {"regions": ["us-east-1"] * 2},
        {"lookback_days": 6},
        {"lookback_days": 91},
        {"export": True},
        {"account": B},
    ):
        assert guided.post(ANALYZE, json={**body, **bad}).status_code == 422
    with server._operation_lock:
        assert guided.post(ANALYZE, json=body).status_code == 409
    assert len(provider.calls) == 1
    response = guided.post(ANALYZE, json=body)
    assert response.status_code == 200, response.text
    data = response.json()
    handoff.assert_called_once()
    inventory, telemetry, scope, *_ = handoff.call_args.args
    assert inventory.scope == telemetry.scope == scope
    assert scope.authority == A and not scope.synthetic
    assert all(item.identity.scope == scope for item in inventory.items)
    assert sum(op == "GetCallerIdentity" for _, op, _ in provider.calls) == 2
    assert data["account"] == A and data["regions"] == ["eu-west-1"] and data["lookback_days"] == 9
    assert data["provider_evidence_refreshed"] and not data["historical"]
    assert data["inventory_complete"] and data["telemetry_gaps"] == 0
    assert data["finding_count"] == 3 and data["patch_count"] == 0
    assert (
        data["evidence_counts"]["protected"] == 1 and data["evidence_counts"]["insufficient"] == 2
    )
    assert (A, "DescribeInstances", "eu-west-1") in provider.calls
    calls = list(provider.calls)
    assert guided.post(ANALYZE, json=body).status_code == 409
    assert (
        guided.post(
            "/api/patches/preview", json={"scan_id": data["scan_id"], "demo": False}
        ).status_code
        == 403
    )
    assert guided.get(HISTORY).json()["scans"][0]["scan_id"] == data["scan_id"]
    detail = guided.get(HISTORY + "/" + data["scan_id"]).json()
    assert detail["historical"] and not detail["provider_evidence_refreshed"]
    assert detail["lookback_days"] == 9 and provider.calls == calls
    assert detail["dependencies"] == data["dependencies"]
    assert data["dependencies"]["discovered"] == 3
    assert all("node_id" in row["dependencies"] for row in detail["offenders"])
    result = CliRunner().invoke(cli.app, ["report", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["scan_trend"][0]["scan_id"] == data["scan_id"]
    assert provider.private not in response.text + result.output + json.dumps(detail)
    assert provider.calls == calls


def test_managed_cli_to_dashboard_and_account_change(guided, provider, tmp_path, monkeypatch):
    repo = tmp_path / "project"
    repo.mkdir()
    repo.chmod(0o775)
    monkeypatch.chdir(repo)
    settings = cli._build_settings(regions="eu-west-1", lookback_days=8)
    assert settings.managed
    # Drive the CLI orchestrator with the offline SDK substitute.
    report = cli._run_cli_scan(settings, None, None, profile="local-review")
    assert not list(repo.iterdir())
    location = application_dir() / "accounts" / A
    assert (location / "nervstack.duckdb").is_file()
    if os.name == "posix":
        for entry in [application_dir(), *application_dir().rglob("*")]:
            assert entry.stat().st_mode & 0o777 == (0o700 if entry.is_dir() else 0o600)
    connect(guided)
    assert guided.get(HISTORY + "/" + report.scan_id).json()["lookback_days"] == 8
    old = guided.headers["X-NervStack-Connection"]
    body = connect(guided, "another")
    assert guided.get(HISTORY, headers={"X-NervStack-Connection": old}).status_code == 403
    assert guided.get(HISTORY).json()["scans"] == []
    assert guided.get(HISTORY + "/" + report.scan_id).status_code == 404
    second = guided.post(ANALYZE, json=body).json()
    assert second["account"] == B
    assert second["finding_count"] == 3
    assert (application_dir() / "accounts" / B / "nervstack.duckdb").is_file()
    assert (B, "ListBuckets", "us-east-1") in provider.calls
    first = CliRunner().invoke(cli.app, ["report", "--account", A, "--json"])
    assert [r["scan_id"] for r in json.loads(first.stdout)["scan_trend"]] == [report.scan_id]
    body = connect(guided)
    provider.account = B
    assert guided.post(ANALYZE, json=body).status_code == 403
    assert provider.calls[-1][1] == "GetCallerIdentity"


@pytest.mark.parametrize(
    ("code", "hint"),
    [
        ("ExpiredToken", "expired"),
        ("AccessDenied", "IAM"),
        ("ThrottlingException", "throttled"),
        ("InvalidClientTokenId", "credentials"),
    ],
)
def test_failed_connection_cannot_reuse_identity(guided, provider, code, hint):
    old = connect(guided)
    provider.errors["GetCallerIdentity"] = code
    failure = guided.post(CONNECT, json={"profile": "another", "confirm": True})
    assert (
        failure.status_code >= 400 and hint in failure.text and provider.private not in failure.text
    )
    assert guided.post(ANALYZE, json=old).status_code == 403
    assert guided.get(HISTORY).status_code == 403
    assert len(provider.calls) == 2


def test_failed_identity_recheck_revokes_history_and_analysis(guided, provider):
    body = connect(guided)
    provider.errors["GetCallerIdentity"] = "AccessDenied"
    failure = guided.post(ANALYZE, json=body)
    assert failure.status_code == 403 and "IAM" in failure.json()["detail"]
    assert guided.get(HISTORY).status_code == 403
    assert guided.post(ANALYZE, json=body).status_code == 403
    assert [operation for _, operation, _ in provider.calls] == ["GetCallerIdentity"] * 2
    provider.errors.clear()
    connect(guided, "another")
    assert guided.get(HISTORY).json() == {"account": B, "scans": []}


def test_optional_provider_error_is_private(guided, provider, monkeypatch):
    failure = MissingDependencyException(msg=provider.private)
    monkeypatch.setattr(aws, "_profile_session", Mock(side_effect=failure))
    response = guided.post(CONNECT, json={"profile": "local-review", "confirm": True})
    assert response.status_code == 422 and "optional" in response.text
    assert provider.private not in response.text and not provider.calls


def configure_profile(provider, monkeypatch, name, settings):
    config = provider.profiles.with_name("config")
    config.write_text(f"[profile {name}]\n{settings}\n")
    config.chmod(0o600)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    return config


@pytest.mark.parametrize(
    ("failure", "status", "message", "advice"),
    [
        (sdk_errors.NoCredentialsError(), 422, "missing", "session token"),
        (sdk_errors.LoginRefreshRequired(), 422, "expired", "aws login --profile"),
        (sdk_errors.UnauthorizedSSOTokenError(), 422, "SSO", "aws sso login --profile"),
        (sdk_errors.LoginInsufficientPermissions(), 403, "IAM", ""),
        (sdk_errors.EndpointConnectionError(endpoint_url="private-endpoint"), 502, "network", ""),
        (FileNotFoundError("private-helper"), 422, "credential helper", ""),
    ],
)
def test_login_guidance_and_reconnect(
    guided, provider, monkeypatch, failure, status, message, advice
):
    old = connect(guided)
    with monkeypatch.context() as patch:
        patch.setattr(aws, "_profile_session", Mock(side_effect=failure))
        response = guided.post(CONNECT, json={"profile": "another", "confirm": True})
    assert response.status_code == status
    assert message in response.json()["detail"]
    assert advice in response.json()["guidance"]
    assert "private-" not in response.text and provider.private not in response.text
    assert guided.get(HISTORY).status_code == 403
    assert guided.post(ANALYZE, json=old).status_code == 403
    assert len(provider.calls) == 1
    connect(guided, "another")
    assert guided.get(HISTORY).json() == {"account": B, "scans": []}
    assert provider.calls[-1] == (B, "GetCallerIdentity", "us-east-1")


def test_rejected_profile_selection_revokes_previous_authorization(guided, provider):
    old = connect(guided)
    assert guided.post(CONNECT, json={"profile": "../other", "confirm": True}).status_code == 422
    assert guided.get(HISTORY).status_code == 403
    assert guided.post(ANALYZE, json=old).status_code == 403
    assert len(provider.calls) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("key", ["AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"])
@pytest.mark.parametrize("mode", [0o775, 0o707])
def test_untrusted_profile_ancestor_blocks_discovery_and_recheck(
    guided, provider, tmp_path, monkeypatch, key, mode
):
    # The unsafe component is below a private directory, well above the file.
    ancestor = tmp_path / "private" / "shared"
    parent = ancestor / "settings" / "aws"
    parent.mkdir(parents=True)
    ancestor.parent.chmod(0o700)
    ancestor.chmod(0o700)
    parent.parent.chmod(0o700)
    parent.chmod(0o700)
    path = parent / "profiles"
    if key == "AWS_CONFIG_FILE":
        path.write_text("[profile local-review]\nregion = us-east-1\n")
    else:
        provider.profiles.rename(path)
    path.chmod(0o600)
    monkeypatch.setenv(key, str(path))
    body = connect(guided)
    ancestor.chmod(mode)
    with monkeypatch.context() as patch:
        sdk = Mock(side_effect=AssertionError("Untrusted configuration reached the SDK"))
        patch.setattr(aws, "ConfigSession", sdk)
        response = guided.get("/api/session")
        assert "profiles" not in response.json()
        assert "parent" in response.json()["profile_guidance"]
        assert str(ancestor) not in response.text and provider.private not in response.text
        assert guided.post(ANALYZE, json=body).status_code == 422
        assert guided.get(HISTORY).status_code == 403
        # A missing profile file must not bypass checks on its existing ancestors.
        path.unlink()
        assert "profile_error" in guided.get("/api/session").json()
        assert guided.post(CONNECT, json={"profile": None, "confirm": True}).status_code == 422
        sdk.assert_not_called()
    assert stat.S_IMODE(ancestor.stat().st_mode) == mode
    assert provider.calls == [(A, "GetCallerIdentity", "us-east-1")]


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_profile_below_sticky_system_directory_needs_existing_trusted_child(
    provider, tmp_path, monkeypatch
):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    parent = shared / "private"
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(parent / "credentials"))
    original = Path.lstat

    def system_owner(self):
        info = original(self)
        if self != shared:
            return info
        fields = list(info)
        fields[stat.ST_UID] = 0
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", system_owner)
    with pytest.raises(aws.AuthenticationError):
        aws.profile_names()
    parent.mkdir(mode=0o700)
    provider.profiles.rename(parent / "credentials")
    assert "local-review" in aws.profile_names()
    assert not provider.calls


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
@pytest.mark.parametrize("component", ["ancestor", "parent", "credentials"])
def test_untrusted_profile_owner(provider, tmp_path, monkeypatch, component):
    ancestor = tmp_path / "ancestor"
    parent = ancestor / "parent"
    ancestor.mkdir(mode=0o700)
    parent.mkdir(mode=0o700)
    path = parent / "credentials"
    provider.profiles.rename(path)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(path))
    assert "local-review" in aws.profile_names()
    original = Path.stat

    def foreign_owner(self, *args, **kwargs):
        info = original(self, *args, **kwargs)
        if self.name != component or not self.is_relative_to(tmp_path):
            return info
        fields = list(info)
        fields[stat.ST_UID] = 123456789
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "stat", foreign_owner)
    monkeypatch.setattr(Path, "lstat", lambda self: self.stat(follow_symlinks=False))
    with pytest.raises(aws.AuthenticationError):
        aws.profile_names()
    assert not provider.calls


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
@pytest.mark.parametrize("link", ["ancestor", "hardlink"])
def test_profile_links_are_rejected(provider, tmp_path, monkeypatch, link):
    alias = tmp_path / "alias"
    if link == "ancestor":
        alias.symlink_to(provider.profiles.parent, target_is_directory=True)
        path = alias / provider.profiles.name
    else:
        alias.hardlink_to(provider.profiles)
        path = alias
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(path))
    with pytest.raises(aws.AuthenticationError):
        aws.profile_names()
    assert not provider.calls


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_untrusted_custom_aws_paths_never_suggest_changing_default(guided, provider):
    path = provider.profiles
    for target, mode, hint in ((path, 0o660, "0600"), (path.parent, 0o775, "0700")):
        original = target.stat().st_mode & 0o777
        target.chmod(mode)
        response = guided.get("/api/session")
        assert "profiles" not in response.json()
        assert hint in response.json()["profile_guidance"]
        assert "~/.aws" not in response.text and str(path) not in response.text
        assert guided.post(CONNECT, json={"profile": None, "confirm": True}).status_code == 422
        assert target.stat().st_mode & 0o777 == mode
        target.chmod(original)
    assert "local-review" in guided.get("/api/session").json()["profiles"]
    assert not provider.calls


def test_console_login_extra_and_recovery(guided, provider, monkeypatch):
    configure_profile(
        provider, monkeypatch, "console", f"login_session = arn:aws:iam::{A}:user/test"
    )
    request = {"profile": "console", "confirm": True}
    with monkeypatch.context() as patch:
        patch.setattr(credentials, "EC", None)
        response = guided.post(CONNECT, json=request)
        assert response.status_code == 422 and "optional" in response.json()["detail"]
        assert f"botocore[crt]=={aws.botocore.__version__}" in response.json()["guidance"]
        assert "aws login --profile" in response.json()["guidance"]
        assert not provider.calls
    # Exercise SDK selection with a synthetic cached session, never the user's cache.
    if credentials.EC is None:
        monkeypatch.setattr(credentials, "EC", object())
    cached = Mock(side_effect=sdk_errors.LoginTokenLoadError(error_msg=provider.private))
    monkeypatch.setattr(credentials.LoginCredentialFetcher, "load_cached_credentials", cached)
    response = guided.post(CONNECT, json=request)
    assert response.status_code == 422 and "aws login --profile" in response.json()["guidance"]
    assert provider.private not in response.text and not provider.calls
    cached.side_effect = None
    cached.return_value = {
        "access_key": "first",
        "secret_key": provider.private,
        "token": provider.private,
        "expiry_time": "2099-01-01T00:00:00Z",
        "account_id": A,
    }
    connect(guided, "console")
    assert provider.calls == [(A, "GetCallerIdentity", "us-east-1")]


@pytest.mark.parametrize("profile", ["role", "sso"])
def test_sdk_role_and_sso_profiles_use_only_the_selected_identity(
    guided, provider, monkeypatch, profile
):
    if profile == "role":
        settings = f"role_arn = arn:aws:iam::{B}:role/Review\nsource_profile = local-review"
        fetcher = credentials.AssumeRoleCredentialFetcher
    else:
        settings = (
            f"sso_account_id = {B}\nsso_role_name = Review\nsso_session = review\n"
            "[sso-session review]\nsso_start_url = https://example.invalid/start\n"
            "sso_region = us-east-1"
        )
        fetcher = credentials.SSOCredentialFetcher
    configure_profile(provider, monkeypatch, profile, settings)
    fetch = Mock(
        return_value={
            "Credentials": {
                "AccessKeyId": "second",
                "SecretAccessKey": provider.private,
                "SessionToken": provider.private,
                "Expiration": "2099-01-01T00:00:00Z",
            }
        }
    )
    monkeypatch.setattr(fetcher, "_get_credentials", fetch)
    assert profile in guided.get("/api/session").json()["profiles"]
    fetch.assert_not_called()
    connect(guided, profile)
    fetch.assert_called_once()
    assert guided.get(HISTORY).json()["account"] == B
    assert provider.calls == [(B, "GetCallerIdentity", "us-east-1")]


def test_trusted_process_profile_resolves_only_after_consent(guided, provider, monkeypatch):
    # Substitute process creation, preserving the SDK's parsing of its temporary credentials.
    command = "aws configure export-credentials --profile source --format process"
    configure_profile(provider, monkeypatch, "team-sdk", f"credential_process = {command}")
    child = Mock(returncode=0)
    output = {
        "Version": 1,
        "AccessKeyId": "first",
        "SecretAccessKey": provider.private,
        "SessionToken": provider.private,
        "Expiration": "2099-01-01T00:00:00Z",
    }
    child.communicate.return_value = (json.dumps(output).encode(), b"")
    spawn = Mock(return_value=child)
    init = credentials.ProcessProvider.__init__

    def substitute(self, *args, **kwargs):
        init(self, *args, **kwargs)
        self._popen = spawn

    monkeypatch.setattr(credentials.ProcessProvider, "__init__", substitute)
    options = guided.get("/api/session")
    assert "team-sdk" in options.json()["profiles"] and command not in options.text
    spawn.assert_not_called()
    body = connect(guided, "team-sdk")
    assert spawn.call_count == 1
    assert spawn.call_args.args[0] == command.split() and not spawn.call_args.kwargs.get("shell")
    assert guided.get(HISTORY).json()["account"] == A
    assert spawn.call_count == 1
    result = guided.post(ANALYZE, json=body)
    assert result.status_code == 200 and result.json()["account"] == A
    assert spawn.call_count == 2
    assert provider.private not in result.text and command not in result.text


def test_configured_process_requires_consent_and_redacts_failure(
    guided, provider, monkeypatch, caplog
):
    config = provider.profiles.with_name("config")
    config.write_text("[profile process]\ncredential_process = offline-fixture\n")
    config.chmod(0o600)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))

    def fail_process(*args, **kwargs):
        logging.getLogger("botocore.credentials").warning(provider.private)
        raise CredentialRetrievalError(provider="custom-process", error_msg=provider.private)

    process = Mock(side_effect=fail_process)
    monkeypatch.setattr("botocore.credentials.ProcessProvider._retrieve_credentials_using", process)
    options = guided.get("/api/session")
    assert "process" in options.json()["profiles"]
    assert "offline-fixture" not in options.text
    process.assert_not_called()
    response = guided.post(CONNECT, json={"profile": "process", "confirm": True})
    process.assert_called_once()
    assert response.status_code == 422 and "credentials" in response.text
    assert provider.private not in response.text + caplog.text and not provider.calls


def test_static_profile_takes_precedence_over_ambient_credentials(guided, provider, monkeypatch):
    provider.profiles.write_text(
        f"[standard]\naws_access_key_id = second\naws_secret_access_key = {provider.private}\n"
    )
    provider.token = None
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "first")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", provider.private)
    monkeypatch.setenv("AWS_SESSION_TOKEN", provider.private)
    connect(guided, "standard")
    assert guided.get(HISTORY).json() == {"account": B, "scans": []}
    assert provider.calls == [(B, "GetCallerIdentity", "us-east-1")]


def test_explicit_profile_never_falls_through(guided, provider, monkeypatch):
    config = provider.profiles.with_name("config")
    config.write_text("[profile empty]\nregion = us-east-1\n")
    config.chmod(0o600)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "first")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", provider.private)
    monkeypatch.setenv("AWS_SESSION_TOKEN", provider.private)
    fallback = Mock(side_effect=AssertionError("Unexpected fallback"))
    monkeypatch.setattr("botocore.credentials.InstanceMetadataProvider.load", fallback)
    response = guided.post(CONNECT, json={"profile": "empty", "confirm": True})
    assert response.status_code == 422 and not provider.calls
    fallback.assert_not_called()
    assert guided.post(CONNECT, json={"profile": None, "confirm": True}).json()["account"] == A


def test_moved_account_database_is_rejected(guided, provider):
    report = guided.post(ANALYZE, json=connect(guided)).json()
    accounts = application_dir() / "accounts"
    (accounts / A).rename(accounts / B)
    body = connect(guided, "another")
    for path in (HISTORY, HISTORY + "/" + report["scan_id"]):
        response = guided.get(path)
        assert response.status_code == 422 and "account mismatch" in response.text
        assert A not in response.text
    provider.calls.clear()
    assert guided.post(ANALYZE, json=body).status_code == 422
    assert provider.calls == [(B, "GetCallerIdentity", "eu-west-1")]


def test_ambiguous_regions_and_page_limit(guided, provider, monkeypatch):
    body = connect(guided)
    body["regions"].append("us-east-1")
    # Same IDs in two regions must never share metrics, actions or saved history.
    response = guided.post(ANALYZE, json=body)
    assert response.status_code == 422 and "one region" in response.text
    assert guided.get(HISTORY).json()["scans"] == []
    assert all(call[1] != "GetMetricData" for call in provider.calls)

    def pages():
        yield {"items": [], "NextToken": "more"}
        pytest.fail("Requested an additional page")

    monkeypatch.setattr(aws, "MAX_PAGES", 1)
    client = Mock()
    client.get_paginator.return_value.paginate.return_value = pages()
    with pytest.raises(aws.ProviderError, match="page limit"):
        list(paginate_sync(client, "list", "items"))


def test_connect_and_duplicate_rejected_during_analysis(guided, provider, monkeypatch):
    started, release = Event(), Event()
    original = server._execute_scan

    async def pause(*args, **kwargs):
        started.set()
        assert release.wait(10)
        return await original(*args, **kwargs)

    body = connect(guided)
    monkeypatch.setattr(server, "_execute_scan", pause)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(guided.post, ANALYZE, json=body)
        try:
            assert started.wait(10)
            assert guided.post(ANALYZE, json=body).status_code == 409
            assert (
                guided.post(CONNECT, json={"profile": "another", "confirm": True}).status_code
                == 409
            )
        finally:
            release.set()
        assert first.result(timeout=15).json()["account"] == A
    assert {call[0] for call in provider.calls} == {A}
    assert sum(call[1] == "DescribeInstances" for call in provider.calls) == 1
    assert len(guided.get(HISTORY).json()["scans"]) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_wrong_storage_owner(tmp_path, monkeypatch):
    root = tmp_path / "owned"
    root.mkdir(mode=0o700)
    settings = Settings(data_dir=root)
    monkeypatch.setattr(os, "geteuid", Mock(return_value=root.stat().st_uid + 1))
    with pytest.raises(PathError):
        managed_storage(settings, A)
    assert not list(root.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_reopened_database_and_cli_keep_journal_private(monkeypatch, tmp_path):
    settings = managed_storage(Settings(demo_mode=True), "demo")
    previous = os.umask(0o002)
    try:
        for number in (1, 2):
            with FinOpsLakehouse(settings) as lake:
                lake.ingest_report(ScanReport(scan_id=f"offline-{number}"))
                journal = settings.duckdb_path.with_suffix(".duckdb.wal")
                assert journal.stat().st_mode & 0o777 == 0o600

        def startup(*args, **kwargs):
            probe = tmp_path / "created-by-server"
            probe.touch()
            assert probe.stat().st_mode & 0o777 == 0o600

        monkeypatch.setattr(cli, "_show_token", Mock())
        monkeypatch.setattr("uvicorn.Server.run", startup)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        result = CliRunner().invoke(cli.app, ["start", "--no-browser", "--port", str(port)])
        assert result.exit_code == 0, result.exception
        assert os.umask(0o002) == 0o002
    finally:
        os.umask(previous)


def test_partial_empty_and_bounded_history(guided, provider):
    body = connect(guided)
    provider.count = 0
    empty = guided.post(ANALYZE, json=body).json()
    assert empty["finding_count"] == 0 and empty["inventory_complete"]
    provider.count = 53
    provider.instance = True
    provider.errors["DescribeDBInstances"] = "ThrottlingException"
    result = guided.post(ANALYZE, json={**body, "ticket": empty["ticket"]}).json()
    assert result["finding_count"] == 54 and len(result["offenders"]) == 50
    assert result["evidence_counts"]["protected"] == 1
    assert not result["inventory_complete"] and result["telemetry_gaps"] == 1
    assert "throttled" in str(result["collection_notes"])
    assert provider.private not in str(result)
    saved = guided.get(HISTORY + "/" + result["scan_id"]).json()
    assert saved["collection_notes"] == result["collection_notes"]
    assert saved["inventory_complete"] is False and saved["telemetry_gaps"] == 1


def test_budget_and_expiry_abort_scan(guided, provider, monkeypatch):
    body = connect(guided)
    provider.errors["DescribeVolumes"] = "ExpiredToken"
    failure = guided.post(ANALYZE, json=body)
    assert failure.status_code == 422 and "expired" in failure.text
    assert guided.get(HISTORY).status_code == 403
    assert guided.post(ANALYZE, json=body).status_code == 403
    provider.errors.clear()
    body = connect(guided)
    monkeypatch.setattr(aws, "MAX_REQUESTS", 2)
    assert "limit" in guided.post(ANALYZE, json=body).text
    assert guided.get(HISTORY).json()["scans"] == []
    assert not (application_dir() / "demo").exists()


def test_storage_defaults_and_unsafe_roots(tmp_path, monkeypatch):
    assert Settings().data_dir == application_dir()
    monkeypatch.delenv("XDG_DATA_HOME")
    if os.name == "posix" and cli.sys.platform != "darwin":
        assert application_dir() == tmp_path / ".local/share/nervstack"
    root = tmp_path / "unsafe"
    root.mkdir()
    root.chmod(0o777)
    monkeypatch.setenv("XDG_DATA_HOME", str(root))
    if os.name == "posix" and cli.sys.platform != "darwin":
        with pytest.raises(PathError):
            managed_storage(Settings(), A)
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    monkeypatch.setenv("NERVSTACK_DATA_DIR", str(alias))
    with pytest.raises(PathError):
        managed_storage(Settings(), A)
    monkeypatch.delenv("NERVSTACK_DATA_DIR")
    monkeypatch.setenv("XDG_DATA_HOME", "relative")
    get_settings.cache_clear()
    if cli.sys.platform.startswith("linux"):
        assert CliRunner().invoke(cli.app, ["storage"]).exit_code == 1


def test_start_rebinds_after_completed_loopback_connection(monkeypatch):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        address = reservation.getsockname()
    tokens = []

    def exchange(server, *, sockets):
        (listener,) = sockets
        assert listener.getsockname() == address
        assert server.config.host == address[0]
        listener.settimeout(3)
        with pytest.raises(OSError), socket.create_server(address):
            pytest.fail("A second listener shared the dashboard port")
        with socket.create_connection(address, timeout=3) as client:
            accepted, _ = listener.accept()
            with accepted:
                accepted.settimeout(3)
                accepted.sendall(b"x")
                # Close the server end first to exercise TIME_WAIT on the dashboard port.
                accepted.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b"x" and client.recv(1) == b""
                client.shutdown(socket.SHUT_WR)
                assert accepted.recv(1) == b""

    monkeypatch.setattr(cli, "_show_token", tokens.append)
    monkeypatch.setattr("uvicorn.Server.run", exchange)
    for _ in range(2):
        result = CliRunner().invoke(cli.app, ["start", "--no-browser", "--port", str(address[1])])
        assert result.exit_code == 0, result.output
    assert len(tokens) == 2 and tokens[0] != tokens[1]


def test_occupied_port_is_safe(monkeypatch):
    show = Mock()
    monkeypatch.setattr(cli, "_show_token", show)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        result = CliRunner().invoke(cli.app, ["start", "--port", str(listener.getsockname()[1])])
    assert result.exit_code == 1 and "port" in result.output
    show.assert_not_called()


def visit(page, view):
    target = page.locator(f'nav [data-view="{view}"]')
    assert target.is_enabled()
    target.click()
    assert page.locator("nav [aria-current=page]").count() == 1
    assert target.get_attribute("aria-current") == "page"
    assert page.is_visible("#" + view)
    assert page.inner_text("h1") == target.inner_text()
    assert page.locator("h1").evaluate("el => el === document.activeElement")


def check_empty_views(page, action):
    visit(page, "findings")
    assert "No analysis" in page.inner_text("#findings")
    assert action in page.inner_text("#findings")
    assert not page.is_visible("#filters")
    visit(page, "proposals")
    assert "evidence" in page.inner_text("#proposals")
    assert "Terraform workspace" in page.inner_text("#proposals")
    assert not page.is_visible("#btn-pr")
    visit(page, "history")


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_profile_recovery_and_three_modes_browser(tmp_path, monkeypatch, provider):
    """Only temporary files, in-process HTTP and the SDK substitute are available."""
    playwright = pytest.importorskip("playwright.sync_api")
    home = tmp_path / ".aws"
    home.mkdir()
    home.chmod(0o775)
    provider.profiles.rename(home / "credentials")
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE")
    monkeypatch.delenv("AWS_CONFIG_FILE")
    stored = Settings(data_dir=tmp_path / "stored")
    with FinOpsLakehouse(stored):
        pass
    monkeypatch.setenv("NERVSTACK_LIVE_REPORT_DIR", str(stored.data_dir))
    token = secrets.token_urlsafe(32)
    app = server.create_app(guided=True, session_token=token)
    errors = []
    calls = []

    def respond(route):
        request = route.request
        assert request.url.startswith(URL + "/")
        path = request.url.removeprefix(URL)
        headers = {}
        if path.startswith("/api/"):
            calls.append((request.method, path))
            assert request.headers.get("authorization") == "Bearer " + token
            headers["authorization"] = request.headers["authorization"]
            if request.method == "POST":
                assert path == CONNECT
                headers["content-type"] = "application/json"
        response = client.request(request.method, path, headers=headers, content=request.post_data)
        return route.fulfill(
            status=response.status_code, headers=dict(response.headers), body=response.content
        )

    with TestClient(app, base_url=URL) as client, playwright.sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome")
        page = browser.new_page()
        page.set_default_timeout(8000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", respond)
        page.goto(URL)
        page.fill("#token", token)
        page.press("#token", "Enter")
        page.wait_for_selector("#profile-note.error")
        assert "other users can write" in page.inner_text("#profile-note")
        assert "chmod 700 ~/.aws" in page.inner_text("#profile-guidance")
        assert str(tmp_path) not in page.content() and "local-review" not in page.content()
        assert page.is_disabled("#connect") and page.is_disabled("#profile")
        assert home.stat().st_mode & 0o777 == 0o775
        check_empty_views(page, "Connect AWS")
        page.click("#home")
        assert page.is_visible("#profile-help")
        assert calls == [("GET", "/api/session")] and not provider.calls

        home.chmod(0o700)
        page.click("#retry-profiles")
        page.wait_for_selector("#connect:enabled")
        assert not page.is_visible("#profile-help") and not provider.calls
        page.select_option("#profile", "local-review")
        (home / "credentials").rename(home / "offline")
        page.click("#retry-profiles")
        page.wait_for_selector("#retry-profiles:enabled")
        assert "unavailable" in page.inner_text("#profile-note") and page.is_disabled("#connect")
        (home / "offline").rename(home / "credentials")
        page.click("#retry-profiles")
        page.wait_for_selector("#connect:enabled")
        assert page.input_value("#profile") == "local-review" and not provider.calls
        for failure, message, hint in [
            (MissingDependencyException(msg=provider.private), "optional", "botocore[crt]"),
            (sdk_errors.LoginRefreshRequired(), "expired", "aws login --profile"),
            (sdk_errors.UnauthorizedSSOTokenError(), "SSO", "aws sso login --profile"),
            (sdk_errors.NoCredentialsError(), "missing", "session token"),
            (sdk_errors.LoginInsufficientPermissions(), "IAM", ""),
            (sdk_errors.EndpointConnectionError(endpoint_url=provider.private), "network", ""),
        ]:
            with monkeypatch.context() as patch:
                patch.setattr(aws, "_profile_session", Mock(side_effect=failure))
                page.click("#connect")
                page.wait_for_selector("#status-text.error")
                assert message in page.inner_text("#status-text")
                assert hint in page.text_content("#profile-guidance")
                assert page.is_visible("#profile-help") == bool(hint)
                assert not page.is_visible("#identity") and not page.is_visible("#analyze")
                assert page.input_value("#profile") == "local-review"
                assert provider.private not in page.content()
        page.click("#connect")
        page.wait_for_selector("#identity")
        assert A in page.inner_text("#identity")
        assert not page.is_visible("#profile-help") and not page.text_content("#status-text")
        assert provider.calls == [(A, "GetCallerIdentity", "us-east-1")]

        page.click("#mode-external")
        page.wait_for_selector("#status-text.error")
        check_empty_views(page, "stored CLI report")
        page.wait_for_selector("#records .empty")
        assert "No historical scans" in page.inner_text("#records")
        assert A not in page.text_content("body")
        with FinOpsLakehouse(stored) as lake:
            lake.ingest_report(ScanReport(scan_id="archive", account_mode="live"))
        page.click("#refresh")
        page.click("#records button")
        page.wait_for_selector("#results")
        visit(page, "findings")
        assert "No findings returned" in page.inner_text("#rows")
        visit(page, "proposals")
        assert "Historical evidence only" in page.inner_text("#review")
        assert "sufficient evidence" in page.inner_text("#review")
        page.press("#home", "Enter")
        assert page.get_attribute("#mode-external", "aria-pressed") == "true"
        assert page.is_visible("#results") and "No provider refresh" in page.inner_text("#stored")
        page.click("#mode-demo")
        check_empty_views(page, "Run Synthetic Demo")
        page.wait_for_selector("#records .empty")
        page.click("#mode-live")
        check_empty_views(page, "Connect AWS")
        assert not page.text_content("#identity") and not page.is_visible("#refresh")
        assert all(path != HISTORY and not path.startswith(HISTORY + "?") for _, path in calls)
        assert provider.calls == [(A, "GetCallerIdentity", "us-east-1")] and not errors
        browser.close()


def test_first_run_browser(provider, tmp_path, monkeypatch):
    """Launch the real CLI and loopback server. Only AWS transport is substituted."""
    import uvicorn

    playwright = pytest.importorskip("playwright.sync_api")
    repo = tmp_path / "repo"
    repo.mkdir()
    repo.chmod(0o775)
    monkeypatch.chdir(repo)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    ready = Event()
    startup = uvicorn.Server.startup
    running = []
    tokens = []
    errors = []
    requests = []

    async def capture(server, sockets):
        running.append(server)
        await startup(server, sockets=sockets)
        ready.set()

    monkeypatch.setattr(uvicorn.Server, "startup", capture)
    monkeypatch.setattr(cli, "_show_token", tokens.append)
    with ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(
            cli.app, ["start", "--no-browser", "--port", str(port)], standalone_mode=False
        )
        try:
            assert ready.wait(10) and len(tokens) == 1
            assert "NERVSTACK_API_TOKEN" not in os.environ and not provider.calls
            with playwright.sync_playwright() as driver:
                browser = driver.chromium.launch(channel="chrome")
                page = browser.new_page()
                page.set_default_timeout(10000)
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("request", lambda req: requests.append(req.url))
                page.route(
                    "**/*",
                    lambda route: (
                        route.continue_()
                        if route.request.url.startswith(url + "/")
                        else route.abort()
                    ),
                )
                page.goto(url)
                assert page.locator("nav button:enabled").count() == 0
                page.fill("#token", tokens[0])
                page.press("#token", "Enter")
                page.wait_for_selector("#connect")
                assert page.get_attribute("#mode-live", "aria-pressed") == "true"
                assert not page.is_visible("#btn-scan") and not provider.calls
                page.set_viewport_size({"width": 375, "height": 812})
                page.click("#theme")
                assert page.get_attribute("#theme", "aria-pressed") == "true"
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.select_option("#profile", "local-review")
                before = list(requests)
                check_empty_views(page, "Connect AWS")
                assert "Connect AWS" in page.inner_text("#records")
                assert not page.is_visible("#refresh")
                visit(page, "overview")
                assert page.input_value("#profile") == "local-review"
                assert requests == before and not provider.calls
                assert "credential process" in page.inner_text("#connect-step")
                assert "read-only IAM role" in page.inner_text("#connect-step")
                page.click("#connect")
                page.wait_for_selector("#identity")
                assert A in page.inner_text("#identity") and "Review" in page.inner_text(
                    "#identity"
                )
                page.click("#region-list summary")
                page.uncheck('#regions input[value="us-east-1"]')
                assert page.is_disabled("#analyze")
                page.check('#regions input[value="eu-west-1"]')
                page.fill("#days", "9")
                check_empty_views(page, "Run Analysis")
                page.wait_for_selector("#records .empty")
                assert "No historical scans" in page.inner_text("#records")
                brand = page.get_by_role("button", name="NervStack Overview")
                brand.press("Enter")
                assert page.is_visible("#overview") and page.is_visible("#identity")
                assert page.get_attribute('nav [data-view="overview"]', "aria-current") == "page"
                assert page.get_attribute("#theme", "aria-pressed") == "true"
                assert page.input_value("#days") == "9"
                assert "eu-west-1" in page.inner_text("#selection")
                assert "charges may apply" in page.inner_text("#scope")
                assert len(provider.calls) == 1
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.set_viewport_size({"width": 1280, "height": 840})
                page.click("#theme")
                page.click("#analyze")
                page.wait_for_selector("#results")
                assert "collected" in page.inner_text("#stored")
                assert page.inner_text("#kpi-count") == "3"
                assert page.inner_text("#kpi-savings") == "$0.00"
                assert "Modeled cost of findings" in page.inner_text("#overview")
                assert "attached gp3 volumes" in page.inner_text("#cost-scope")
                page.set_viewport_size({"width": 375, "height": 812})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.set_viewport_size({"width": 1280, "height": 840})
                page.locator("#top button").first.click()
                assert "Ownership" in page.inner_text("#details")
                page.keyboard.press("Escape")
                calls = list(provider.calls)
                visit(page, "findings")
                page.fill("#query", "vol-0")
                assert page.locator("#rows tbody tr").count() == 1
                page.click(".identity .mark")
                assert page.is_visible("#results") and page.inner_text("#kpi-count") == "3"
                assert page.get_attribute("#mode-live", "aria-pressed") == "true"
                visit(page, "findings")
                assert page.input_value("#query") == "vol-0"
                visit(page, "proposals")
                assert "Inventory-only" in page.inner_text("#review")
                assert "sufficient evidence" in page.inner_text("#review")
                brand.press("Space")
                assert page.is_visible("#results") and page.is_visible("#identity")
                assert A in page.inner_text("#identity")
                visit(page, "history")
                page.wait_for_selector("#records button")
                assert A in page.inner_text("#history-mode")
                assert not page.is_visible("#stored")
                page.click("#refresh")
                page.click("#records button")
                page.wait_for_selector("#results")
                assert "No provider refresh" in page.inner_text("#stored")
                assert "eu-west-1" in page.inner_text("#stored") and "9 days" in page.inner_text(
                    "#stored"
                )
                page.click('nav [data-view="proposals"]')
                assert page.is_disabled("#btn-pr")
                page.click('nav [data-view="overview"]')
                page.click("#disconnect")
                assert A not in page.text_content("body") and not page.text_content("#rows")
                assert not page.is_visible("#analyze")
                assert provider.calls == calls
                assert requests.count(url + "/") == 1
                check_empty_views(page, "Connect AWS")
                assert A not in page.text_content("body") and "Connect AWS" in page.inner_text(
                    "#records"
                )
                brand.click()
                provider.errors["GetCallerIdentity"] = "ExpiredToken"
                page.select_option("#profile", "another")
                page.click("#connect")
                page.wait_for_selector("#status-text.error")
                assert "expired" in page.inner_text("#status-text")
                assert not page.is_visible("#results") and not page.is_visible("#btn-scan")
                provider.errors.clear()
                page.select_option("#profile", "another")
                page.click("#connect")
                page.wait_for_selector("#identity")
                provider.errors["DescribeVolumes"] = "ExpiredToken"
                page.click("#analyze")
                page.wait_for_selector("#status-text.error")
                assert "Reconnect" in page.inner_text("#status-text")
                assert page.input_value("#profile") == "another"
                assert page.is_visible("#connect") and not page.is_visible("#analyze")
                assert not page.is_visible("#results") and not page.is_visible("#btn-scan")
                assert B not in page.text_content("body")
                page.click("#mode-demo")
                assert page.is_enabled("#btn-scan") and not page.text_content("#identity")
                failed_calls = list(provider.calls)
                check_empty_views(page, "Run Synthetic Demo")
                page.wait_for_selector("#records .empty")
                assert "No historical scans" in page.inner_text("#records")
                brand.click()
                assert page.get_attribute("#mode-demo", "aria-pressed") == "true"
                assert provider.calls == failed_calls
                page.click("#mode-live")
                assert not page.is_visible("#analyze")
                page.click("#session")
                assert not page.text_content("#profile")
                assert not page.input_value("#token")
                assert not errors and all(request.startswith(url + "/") for request in requests)
                assert not any(tokens[0] in request for request in requests)
                assert provider.private not in page.content()
                browser.close()
        finally:
            if running:
                running[0].should_exit = True
            worker.result(timeout=15)
    assert not list(repo.iterdir())


def test_untrusted_profile_configuration_and_server_gate(provider, monkeypatch):
    token = secrets.token_urlsafe(32)
    with TestClient(
        server.create_app(session_token=token),
        base_url=URL,
        headers={"Authorization": "Bearer " + token},
    ) as client:
        assert (
            client.post(CONNECT, json={"profile": "local-review", "confirm": True}).status_code
            == 403
        )
        assert not client.get("/api/session").json()["guided"]
    alias = provider.profiles.parent / "link"
    alias.symlink_to(provider.profiles)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(alias))
    with pytest.raises(aws.ProviderError):
        aws.profile_names()
    assert not provider.calls


def test_guided_telemetry_failure_and_history(guided, provider):
    provider.instance = True
    provider.errors["GetMetricData"] = "AccessDenied"
    response = guided.post(ANALYZE, json=connect(guided))
    assert response.status_code == 200 and provider.private not in response.text
    data = response.json()
    saved = guided.get(HISTORY + "/" + data["scan_id"]).json()
    assert saved["telemetry_gaps"] == data["telemetry_gaps"] == 1
    for report in (data, saved):
        (cpu,) = (r for r in report["offenders"] if r["resource_type"] == "ec2_instance")
        assert cpu["telemetry_quality"]["reason"] == "permission_denied"
        assert cpu["telemetry_quality"]["coverage"] is None
        evidence = cpu["workload_evidence"]
        assert evidence["required_count"] == 3 and evidence["sufficient_count"] == 0
        assert evidence["joint_quiet_hours"] is None
        assert all(q["reason"] == "permission_denied" for q in evidence["metrics"])
        assert cpu["evidence_status"] == "insufficient"


def test_guided_primary_only_is_one_gap(guided, provider, monkeypatch):
    from datetime import timedelta

    from nervstack.scanners import cloudwatch

    provider.instance = True
    create = cloudwatch.create_boto_client

    def build(service, region):
        client = create(service, region)

        def respond(**request):
            queries = request["MetricDataQueries"]
            assert [q["MetricStat"]["Metric"]["MetricName"] for q in queries] == [
                "CPUUtilization",
                "NetworkIn",
                "NetworkOut",
            ]
            start = request["StartTime"]
            hours = (request["EndTime"] - start) // timedelta(hours=1)
            return {
                "MetricDataResults": [
                    {
                        "Id": queries[0]["Id"],
                        "StatusCode": "Complete",
                        "Timestamps": [start + timedelta(hours=i) for i in range(hours)],
                        "Values": [0] * hours,
                    }
                ]
            }

        client.get_metric_data = respond
        return client

    monkeypatch.setattr(cloudwatch, "create_boto_client", build)
    data = guided.post(ANALYZE, json=connect(guided)).json()
    saved = guided.get(HISTORY + "/" + data["scan_id"]).json()
    for report in (data, saved):
        assert report["telemetry_gaps"] == 1
        (cpu,) = (r for r in report["offenders"] if r["resource_type"] == "ec2_instance")
        assert cpu["telemetry_quality"]["suitable"]
        combined = cpu["workload_evidence"]
        assert combined["insufficient_metrics"] == ["NetworkIn", "NetworkOut"]
        assert cpu["seasonal_evidence"]["state"] == "insufficient_evidence"
        assert cpu["seasonal_evidence"]["periods"] == []
        assert combined["sufficient_count"] == 1 and combined["joint_quiet_hours"] is None
        assert cpu["workload_pattern"] == "unknown" and cpu["evidence_status"] == "insufficient"
        assert "2 insufficient signals" in str(report["collection_notes"])


def test_cloudwatch_modeled_budget_stops_publication(guided, provider, monkeypatch):
    from nervstack.scanners import cloudwatch

    provider.instance = True
    create = cloudwatch.create_boto_client

    def at_limit(service, region):
        monkeypatch.setattr(aws, "MAX_REQUESTS", aws.modeled_requests())
        return create(service, region)

    monkeypatch.setattr(cloudwatch, "create_boto_client", at_limit)
    response = guided.post(ANALYZE, json=connect(guided))
    assert response.status_code == 422 and "request limit" in response.text
    assert all(call[1] != "GetMetricData" for call in provider.calls)
    assert guided.get(HISTORY).json()["scans"] == []
