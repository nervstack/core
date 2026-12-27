"""Offline regression tests for the application AWS boundary and example IAM policy."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import secrets
from pathlib import Path
from threading import Barrier, Lock
from types import SimpleNamespace
from unittest.mock import Mock

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError
from botocore.httpsession import URLLib3Session
from botocore.stub import ANY, Stubber
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from nervstack import aws_runtime
from nervstack.api.server import create_app
from nervstack.aws_runtime import (
    READ_ONLY_OPERATIONS,
    AWSExecutionPool,
    AWSReadOnlyViolation,
    AWSScanInProgress,
    create_boto_client,
)
from nervstack.cli import app
from nervstack.config import Settings
from nervstack.demo import seed_moto
from nervstack.scanners import base
from nervstack.scanners.commitments import CommitmentAdvisor
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import ResourceType

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch, isolated_operator) -> Mock:
    for name in list(os.environ):
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    send = Mock(side_effect=AssertionError("Unexpected SDK transport"))
    monkeypatch.setattr(URLLib3Session, "send", send)
    return send


@pytest.mark.parametrize(
    ("service", "method", "operation"),
    [
        ("ec2", "terminate_instances", "TerminateInstances"),
        ("ec2", "modify_instance_attribute", "ModifyInstanceAttribute"),
        ("ec2", "delete_volume", "DeleteVolume"),
        ("ec2", "delete_nat_gateway", "DeleteNatGateway"),
        ("ec2", "describe_tags", "DescribeTags"),  # allowed only on ELBv2
        ("ec2", "describe_regions", "DescribeRegions"),
        ("rds", "delete_db_instance", "DeleteDBInstance"),
        ("elbv2", "modify_load_balancer_attributes", "ModifyLoadBalancerAttributes"),
        ("s3", "put_bucket_lifecycle_configuration", "PutBucketLifecycleConfiguration"),
        ("s3", "get_object", "GetObject"),
        ("cloudwatch", "put_metric_data", "PutMetricData"),
        ("pricing", "get_attribute_values", "GetAttributeValues"),
        ("ce", "get_cost_and_usage", "GetCostAndUsage"),
        ("cost-optimization-hub", "update_preferences", "UpdatePreferences"),
        ("sts", "assume_role", "AssumeRole"),
    ],
)
def test_rejection_precedes_stubs_serialization_and_retries(
    service: str, method: str, operation: str, offline: Mock
) -> None:
    client = base.create_boto_client(service, "us-west-2")
    reached = Mock(return_value=None)
    for event in ("before-parameter-build", "before-call", "before-send", "needs-retry"):
        client.meta.events.register(event, reached)
    with Stubber(client), pytest.raises(AWSReadOnlyViolation) as caught:
        getattr(client, method)(Payload={"request": "private-request", "token": "private-token"})
    assert (caught.value.service, caught.value.operation) == (service, operation)
    assert str(caught.value) == f"NervStack read-only policy blocked {service}:{operation}"
    reached.assert_not_called()
    offline.assert_not_called()


@pytest.mark.parametrize("service", ["unknown-service", "secretsmanager", "ssm", "iam"])
def test_unknown_service_rejected_before_sdk_construction(service: str) -> None:
    session = Mock()
    with pytest.raises(AWSReadOnlyViolation, match=f"{service}:CreateClient"):
        create_boto_client(service, session=session)
    session.client.assert_not_called()


def test_future_operation_and_settings_cannot_expand_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NERVSTACK_DEMO_MODE", "true")
    monkeypatch.setenv("NERVSTACK_READ_ONLY", "false")
    monkeypatch.setenv("NERVSTACK_ALLOWED_OPERATIONS", '["ec2:DescribeFutureData"]')
    assert Settings().demo_mode
    with pytest.raises(TypeError):
        READ_ONLY_OPERATIONS["ec2"] = frozenset({"DescribeFutureData"})
    assert isinstance(READ_ONLY_OPERATIONS["ec2"], frozenset)
    client = create_boto_client("ec2", "us-east-1")
    future = SimpleNamespace(service_model=client.meta.service_model, name="DescribeFutureData")
    with pytest.raises(AWSReadOnlyViolation, match="ec2:DescribeFutureData"):
        client.meta.events.emit(
            "provide-client-params.ec2.DescribeFutureData", model=future, params={}
        )


def test_paginator_waiter_and_presigning_cannot_bypass_guard(offline: Mock) -> None:
    s3 = create_boto_client("s3", "us-east-1")
    with pytest.raises(AWSReadOnlyViolation, match="s3:ListObjectsV2"):
        list(s3.get_paginator("list_objects_v2").paginate(Bucket="example-bucket"))
    with pytest.raises(AWSReadOnlyViolation, match="s3:HeadBucket"):
        s3.get_waiter("bucket_exists").wait(Bucket="example-bucket")
    with pytest.raises(AWSReadOnlyViolation, match="s3:PutObject"):
        s3.generate_presigned_url("put_object", Params={"Bucket": "example-bucket", "Key": "k"})
    offline.assert_not_called()


def test_explicit_session_pagination_and_sdk_errors() -> None:
    session = boto3.Session(region_name="eu-west-1")
    ec2 = create_boto_client("ec2", session=session)
    assert ec2.meta.region_name == "eu-west-1"
    assert ec2.meta.config.retries["mode"] == "adaptive"
    with Stubber(ec2) as stub:
        first = {"Volumes": [{"VolumeId": "vol-a"}], "NextToken": "next"}
        stub.add_response("describe_volumes", first, {})
        stub.add_response(
            "describe_volumes", {"Volumes": [{"VolumeId": "vol-b"}]}, {"NextToken": "next"}
        )
        stub.add_client_error("describe_addresses", service_error_code="UnauthorizedOperation")
        volumes = base.paginate_sync(ec2, "describe_volumes", "Volumes")
        assert [v["VolumeId"] for v in volumes] == ["vol-a", "vol-b"]
        with pytest.raises(ClientError) as error:
            ec2.describe_addresses()
        assert aws_runtime.is_access_denied(error.value)
        stub.assert_no_pending_responses()


async def test_concurrent_regional_reads_respect_the_runner_limit() -> None:
    regions = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1"]
    clients = [base.create_boto_client("ec2", region) for region in regions]
    runner = base.AsyncScanRunner(max_workers=4, max_concurrency=2)
    pair = Barrier(2, timeout=5)
    lock = Lock()
    active = peak = 0

    def read(client):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            with Stubber(client) as stub:
                stub.add_response("describe_addresses", {"Addresses": []})
                pair.wait()
                assert client.describe_addresses()["Addresses"] == []
                return client.meta.region_name
        finally:
            with lock:
                active -= 1

    try:
        results = await asyncio.gather(*(runner.run_blocking(read, c) for c in clients))
        assert results == regions
        assert peak == 2
    finally:
        runner.shutdown()


def test_elbv2_resolves_registered_targets() -> None:
    client = base.create_boto_client("elbv2", "us-east-1")
    scanner = NetworkS3Scanner(settings=Settings(demo_mode=True))
    with Stubber(client) as stub:
        stub.add_response(
            "describe_target_groups",
            {"TargetGroups": [{"TargetGroupArn": "test-group"}]},
            {"LoadBalancerArn": "test-lb"},
        )
        stub.add_response(
            "describe_target_health",
            {"TargetHealthDescriptions": [{"Target": {"Id": "i-test"}}]},
            {"TargetGroupArn": "test-group"},
        )
        assert scanner._count_registered_targets(client, "test-lb") == 1
        stub.assert_no_pending_responses()


def test_authorized_calls_still_retry_offline(offline: Mock) -> None:
    client = base.create_boto_client("ec2", "us-east-1")
    responses = iter(
        [
            (
                503,
                b"<Response><Errors><Error><Code>ServiceUnavailable</Code></Error></Errors></Response>",
            ),
            (200, b"<DescribeAddressesResponse><addressesSet/></DescribeAddressesResponse>"),
        ]
    )

    def fake_response(request, **kwargs):
        status, body = next(responses)
        raw = Mock()
        raw.stream.return_value = [body]
        return AWSResponse(request.url, status, {}, raw)

    client.meta.events.register("before-send", fake_response)
    assert client.describe_addresses()["ResponseMetadata"]["RetryAttempts"] == 1
    offline.assert_not_called()


@pytest.mark.parametrize("pool_type", [base.AsyncScanRunner, AWSExecutionPool])
async def test_policy_errors_propagate_out_of_tolerant_workers(pool_type) -> None:
    runner = pool_type(max_workers=1, max_concurrency=1)
    run = runner.run_blocking if isinstance(runner, base.AsyncScanRunner) else runner.run
    client = create_boto_client("ec2", "us-east-1")
    try:
        with pytest.raises(AWSReadOnlyViolation, match="ec2:StopInstances"):
            await runner.gather_tolerant(
                [("east", run(client.stop_instances, InstanceIds=["i-00000000000000001"]))]
            )
        assert not runner.warnings
    finally:
        runner.shutdown()


def test_guarded_pricing_commitment_and_identity_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    pricing = create_boto_client("pricing", "us-east-1")
    ce = create_boto_client("ce", "us-east-1")
    hub = create_boto_client("cost-optimization-hub", "us-west-2")
    sts = create_boto_client("sts", "us-west-2")
    clients = {
        ("pricing", "us-east-1"): pricing,
        ("ce", "us-east-1"): ce,
        ("cost-optimization-hub", "us-west-2"): hub,
    }

    def lookup(service_name, region_name, config):
        return clients[service_name, region_name]

    monkeypatch.setattr(aws_runtime, "create_boto_client", lookup)
    with (
        Stubber(pricing) as prices,
        Stubber(ce) as plans,
        Stubber(hub) as recs,
        Stubber(sts) as identity,
    ):
        dimension = {"pricePerUnit": {"USD": "0.123"}, "unit": "Hrs"}
        terms = {"OnDemand": {"test": {"priceDimensions": {"hour": dimension}}}}
        for code in ("AmazonEC2", "AmazonRDS"):
            prices.add_response(
                "get_products",
                {"PriceList": [json.dumps({"terms": terms})]},
                {"ServiceCode": code, "Filters": ANY, "FormatVersion": "aws_v1", "MaxResults": 10},
            )
        catalog = base.PricingCatalog(use_disk_cache=False)
        for resource in (ResourceType.EC2_INSTANCE, ResourceType.RDS_INSTANCE):
            assert catalog.get_hourly_rate(resource, "us-west-2", "test.large") == 0.123
        plans.add_response(
            "get_savings_plans_coverage",
            {"SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "71.5"}}]},
        )
        recs.add_response("list_recommendations", {"items": [{}]}, {"maxResults": 25})
        advice = CommitmentAdvisor().analyze([], [], primary_region="us-west-2")
        assert advice["savings_plans_coverage_pct"] == 71.5
        assert advice["coh_recommendations_count"] == 1
        identity.add_response("get_caller_identity", {"Account": "000000000000"})
        assert sts.get_caller_identity()["Account"] == "000000000000"
        for stub in (prices, plans, recs, identity):
            stub.assert_no_pending_responses()


def test_fixture_writes_require_offline_moto_and_scans_remain_guarded(
    monkeypatch: pytest.MonkeyPatch, offline: Mock
) -> None:
    session = boto3.Session(region_name="eu-west-1")
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", session)
    monkeypatch.setenv("AWS_PROFILE", "missing-profile")
    before = dict(os.environ)
    with pytest.raises(RuntimeError, match="offline Moto"):
        seed_moto._seed_aws_resources(42)
    publisher = Mock()
    with pytest.raises(RuntimeError, match="offline Moto"):
        seed_moto._publish_metric_series(publisher, "AWS/EC2", "InstanceId", Mock())
    publisher.put_metric_data.assert_not_called()
    with seed_moto.synthetic_aws() as seeded:
        assert boto3.DEFAULT_SESSION is not session
        with pytest.raises(RuntimeError, match="offline Moto"):
            seed_moto._seed_aws_resources(42)
        client = base.create_boto_client("ec2", "us-east-1")
        instance_id = seeded.zombie_instance_ids[0]
        with pytest.raises(AWSReadOnlyViolation, match="ec2:TerminateInstances"):
            client.terminate_instances(InstanceIds=[instance_id])
        result = client.describe_instances(InstanceIds=[instance_id])
        assert result["Reservations"][0]["Instances"][0]["State"]["Name"] == "running"
        with pytest.raises(RuntimeError, match="Demo is offline"):
            URLLib3Session().send(Mock())
        with pytest.raises(AWSScanInProgress), seed_moto.synthetic_aws():
            pytest.fail("Overlapping fixture provisioning")
        with pytest.raises(AWSScanInProgress), aws_runtime.exclusive_aws_access():
            pytest.fail("Overlapping identity check")
    assert dict(os.environ) == before
    assert boto3.DEFAULT_SESSION is session
    assert URLLib3Session.send is offline
    offline.assert_not_called()


def test_demo_refuses_external_moto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(seed_moto.settings, "TEST_SERVER_MODE", True)
    with pytest.raises(RuntimeError, match="in-process Moto"), seed_moto.synthetic_aws():
        pytest.fail("External demo transport enabled")


def test_cli_and_api_stop_on_policy_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden_call(self, client, region):
        return client.delete_db_instance(DBInstanceIdentifier="private-resource")

    monkeypatch.setattr(RDSScanner, "_fetch_db_instances", forbidden_call)
    before = dict(os.environ)
    message = "NervStack read-only policy blocked rds:DeleteDBInstance"
    result = CliRunner().invoke(app, ["scan", "--demo", "--data-dir", str(tmp_path)])
    assert result.exit_code == 1
    assert message in result.output
    assert "private-resource" not in result.output
    assert dict(os.environ) == before

    monkeypatch.chdir(tmp_path)
    body = {"demo": True}
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("NERVSTACK_API_TOKEN", token)
    monkeypatch.setenv("NERVSTACK_DATA_DIR", str(tmp_path / "data"))
    with TestClient(
        create_app(), base_url="http://127.0.0.1:8000", headers={"Authorization": f"Bearer {token}"}
    ) as client:
        response = client.post("/api/scans", json=body)
        assert response.status_code == 403
        assert response.json() == {"detail": message}
        with aws_runtime.exclusive_aws_access():
            response = client.post("/api/scans", json=body)
            assert response.status_code == 409
    assert not list(tmp_path.rglob("*.duckdb"))


def test_sdk_construction_stays_in_runtime_and_fixture_seeder() -> None:
    """Inspect imports and calls, including aliases and local imports."""
    src = ROOT / "src/nervstack"
    violations = []
    for path in src.rglob("*.py"):
        relative = path.relative_to(src).as_posix()
        if relative == "aws_runtime.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        fixture_nodes = set()
        if relative == "demo/seed_moto.py":
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and node.name == "_seed_aws_resources":
                    fixture_nodes.update(ast.walk(node))
        for node in ast.walk(tree):
            if node in fixture_nodes:
                continue
            if isinstance(node, ast.Import):
                if any(name.name.split(".")[0] in {"boto3", "botocore"} for name in node.names):
                    if relative != "demo/seed_moto.py":
                        violations.append((relative, node.lineno))
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in {"boto3", "botocore"} and node.module not in {
                    "botocore.exceptions",
                    "botocore.config",
                    "botocore.client",
                    "botocore.httpsession",
                }:
                    violations.append((relative, node.lineno))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {
                    "client",
                    "resource",
                    "Session",
                    "get_session",
                    "create_client",
                }:
                    violations.append((relative, node.lineno))
    assert not violations


def test_example_iam_policy_matches_modeled_operations() -> None:
    path = ROOT / "deploy/aws-readonly-audit-policy.json"
    policy = json.loads(path.read_text(encoding="utf-8"))
    assert policy["Version"] == "2012-10-17"
    # GetCallerIdentity requires no IAM grant. These S3 actions differ from the SDK names.
    s3_actions = {
        "ListBuckets": "ListAllMyBuckets",
        "GetBucketLifecycleConfiguration": "GetLifecycleConfiguration",
        "ListMultipartUploads": "ListBucketMultipartUploads",
        "ListParts": "ListMultipartUploadParts",
    }
    expected = set()
    for service, operations in READ_ONLY_OPERATIONS.items():
        client = create_boto_client(service, "us-east-1")
        assert operations.issubset(client.meta.service_model.operation_names)
        for operation in operations:
            if (service, operation) == ("sts", "GetCallerIdentity"):
                continue
            prefix = "elasticloadbalancing" if service == "elbv2" else service
            action = s3_actions.get(operation, operation) if service == "s3" else operation
            expected.add(f"{prefix}:{action}")

    actual = set()
    for statement in policy["Statement"]:
        assert statement["Effect"] == "Allow"
        assert not {"NotAction", "NotResource", "Principal"} & statement.keys()
        for action in statement["Action"]:
            assert action not in actual
            actual.add(action)
            if action.startswith("s3:") and action != "s3:ListAllMyBuckets":
                resource = (
                    "arn:aws:s3:::*/*"
                    if action == "s3:ListMultipartUploadParts"
                    else "arn:aws:s3:::*"
                )
                assert statement["Resource"] == resource
                assert statement["Condition"] == {
                    "StringEquals": {"s3:ResourceAccount": "${aws:PrincipalAccount}"}
                }
            else:
                assert statement["Resource"] == "*"
    assert actual == expected
