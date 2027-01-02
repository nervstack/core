"""Local HTTP boundary and offline dashboard regressions."""

from __future__ import annotations

import json
import os
import secrets
from collections import Counter
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import duckdb
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from nervstack import cli
from nervstack.api import server
from nervstack.demo import SAMPLE_INFRA
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.ml.detector import WorkloadDetector
from nervstack.providers import aws as aws_provider
from nervstack.schemas import ResourceFinding, ScanReport, TerraformPatch
from nervstack.storage.lakehouse import FinOpsLakehouse

URL = "http://127.0.0.1:8000"
PREVIEW = "/api/patches/preview"
SCANS = "/api/scans"
LIVE = "/api/live-reports"
LATEST = LIVE + "/latest"


@pytest.fixture
def token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.chdir(tmp_path)
    value = secrets.token_urlsafe(32)
    monkeypatch.setenv("NERVSTACK_API_TOKEN", value)
    monkeypatch.setenv("NERVSTACK_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NERVSTACK_EXPORT_DIR", str(tmp_path / "bundle"))
    monkeypatch.delenv("NERVSTACK_TF_DIR", raising=False)
    monkeypatch.delenv("NERVSTACK_API_ALLOW_LIVE", raising=False)
    return value


def client_for(token: str) -> TestClient:
    return TestClient(
        server.create_app(), base_url=URL, headers={"Authorization": f"Bearer {token}"}
    )


@pytest.fixture
def client(token: str) -> Iterator[TestClient]:
    with client_for(token) as client:
        yield client


@pytest.fixture
def no_work(monkeypatch: pytest.MonkeyPatch) -> Mock:
    unexpected = Mock(side_effect=AssertionError("Rejected request performed work"))
    for name in ("_execute_scan", "FinOpsLakehouse", "_write_pr_bundle", "_preview_report"):
        monkeypatch.setattr(server, name, unexpected)
    return unexpected


def test_health_and_dashboard_html(client: TestClient, token: str, no_work: Mock) -> None:
    health = client.get("/health")
    assert health.json() == {"status": "ok", "service": "nervstack"}
    page = client.get("/")
    assert page.status_code == 200 and "NervStack" in page.text
    assert 'type="password"' in page.text and 'autocomplete="off"' in page.text
    assert "onclick" not in page.text and "style=" not in page.text
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe" not in csp and "frame-ancestors 'none'" in csp
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["referrer-policy"] == "no-referrer"
    assert "/dashboard.css" in page.text and ":root" in client.get("/dashboard.css").text
    script = client.get("/dashboard.js")
    assert "/dashboard.js" in page.text and script.headers["content-type"].startswith(
        "text/javascript"
    )
    js = script.text
    assert token not in page.text + js + health.text
    assert 'Authorization: "Bearer "' in js and "export: true" in js and PREVIEW in js
    assert js.count("runScan(") == 1 and 'addEventListener("click", runScan)' in js
    assert "response.status === 410" in js and "Cached evidence expired" in js
    assert "row.evidence_status" in js and "row.rationale" in js
    assert "textContent" in js and "replaceChildren" in js
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "localStorage",
        "sessionStorage",
        "/api/patches/apply",
        "apply:",
        "output_dir",
        "eval(",
    ):
        assert forbidden not in js
    assert js.index("!response.ok") < js.index("await response.json()") < js.index("success(data)")
    for option in (
        'mode: "same-origin"',
        'redirect: "error"',
        'cache: "no-store"',
        'credentials: "omit"',
    ):
        assert option in js
    assert 'addEventListener("pagehide", lock)' in js
    assert "demo: true, lookback_days: 14" in js
    assert "demo: false" not in js
    for message in (
        "Authentication failed",
        "Scan failed",
        "Preview unavailable",
        "Bundle export failed",
    ):
        assert message in js
    no_work.assert_not_called()


def test_dashboard_identity(client: TestClient, no_work: Mock):
    page = client.get("/")
    assert "<title>NervStack — Local Workspace</title>" in page.text
    assert "Community Alpha" not in page.text
    assert "Proof before delete." in page.text and "v0.1.0" in page.text
    assert page.text.count("https://") == 1
    assert 'href="https://github.com/nervstack/core" target="_blank"' in page.text
    assert 'rel="noopener noreferrer" referrerpolicy="no-referrer"' in page.text
    assert 'rel="icon" type="image/svg+xml" href="/favicon.svg"' in page.text
    icon = client.get("/favicon.svg")
    assert icon.headers["content-type"] == "image/svg+xml"
    assert icon.text.split(' d="')[1].split('"')[0] in page.text
    assert "#176b62" in icon.text
    assert page.headers["content-security-policy"].endswith(f"; img-src {URL}/favicon.svg")
    assert "img-src" not in icon.headers["content-security-policy"]
    no_work.assert_not_called()


def test_preview_openapi(client: TestClient) -> None:
    for endpoint in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(endpoint).status_code == 404
    spec = server.app.openapi()
    assert "/api/patches/apply" not in spec["paths"]
    operation = spec["paths"][PREVIEW]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["$ref"] == "#/components/schemas/PatchPreviewRequest"
    models = spec["components"]["schemas"]
    assert "PatchApplyRequest" not in models
    assert set(models["PatchPreviewRequest"]["properties"]) == {"scan_id", "demo", "export"}
    assert models["PatchPreviewRequest"]["required"] == ["scan_id"]
    assert models["PatchPreviewRequest"]["additionalProperties"] is False


@pytest.mark.parametrize("bad", [None, "", "short", "a" * 64, "hello world" * 5, "é" * 50])
def test_insecure_config_fails_closed(
    bad: str | None, monkeypatch: pytest.MonkeyPatch, token: str, no_work: Mock
) -> None:
    if bad is None:
        monkeypatch.delenv("NERVSTACK_API_TOKEN")
        Path(".env").write_text("NERVSTACK_API_TOKEN=" + token)
    else:
        monkeypatch.setenv("NERVSTACK_API_TOKEN", bad)
    with client_for(token) as client:
        assert client.post(SCANS, json={}).status_code == 503
        assert client.get("/health").status_code == 200
    result = CliRunner().invoke(cli.app, ["serve"])
    assert result.exit_code == 1 and token not in result.output
    no_work.assert_not_called()


def test_launcher(token: str, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock()
    monkeypatch.setattr("uvicorn.run", run)
    result = CliRunner().invoke(cli.app, ["serve", "--port", "8765"])
    assert result.exit_code == 0 and token not in result.output
    assert run.call_args.kwargs["host"] == "127.0.0.1"
    assert run.call_args.kwargs["port"] == 8765 and run.call_args.kwargs["workers"] == 1
    assert not run.call_args.kwargs["access_log"] and not run.call_args.kwargs["proxy_headers"]
    assert token not in repr(server.APISettings()) + server.APISettings().model_dump_json()


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", SCANS),
        ("POST", SCANS),
        ("GET", SCANS + "/scan-one"),
        ("POST", PREVIEW),
        ("GET", LIVE),
        ("GET", LATEST),
        ("GET", LIVE + "/scans/scan-one"),
    ],
)
def test_auth_before_parsing_or_access(
    method: str, path: str, token: str, no_work: Mock, tmp_path: Path
) -> None:
    application = server.create_app()
    application.state.local.reports = no_work
    with TestClient(application, base_url=URL) as client:
        for value in (
            "",
            token,
            "Basic " + token,
            "Bearer  " + token,
            "Bearer " + secrets.token_hex(32),
        ):
            headers = {"Authorization": value} if value else {}
            response = client.request(method, path, headers=headers, content=b"{")
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == "Bearer"
            assert response.headers["cache-control"] == "no-store" and token not in response.text
        duplicate = [("authorization", "Bearer " + token)] * 2
        assert client.request(method, path, headers=duplicate).status_code == 401
    assert not no_work.mock_calls and not list(tmp_path.iterdir())


def test_network_boundary(client: TestClient, no_work: Mock) -> None:
    for host in ("example.invalid", "localhost:9000", "127.0.0.1:8000.example.invalid"):
        headers = {"host": host, "x-forwarded-host": "127.0.0.1:8000", "origin": URL}
        assert client.post(SCANS, headers=headers, json={}).status_code == 400
        assert client.get("/", headers=headers).status_code == 400
    for origin in ("null", "https://127.0.0.1:8000", "http://localhost:8000", URL + ".invalid"):
        assert client.post(SCANS, headers={"origin": origin}, json={}).status_code == 403
    for key, value in (("origin", URL), ("host", "127.0.0.1:8000")):
        assert client.get(SCANS, headers=[(key, value)] * 2).status_code in {400, 403}
    for address in (URL, "http://localhost:8000"):
        result = client.get(address + "/", headers={"origin": address})
        assert result.status_code == 200 and "access-control-allow-origin" not in result.headers
    no_work.assert_not_called()


def test_mutation_requests_fail_before_work(
    client: TestClient,
    tmp_path: Path,
    no_work: Mock,
    token: str,
) -> None:
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    source = tmp_path / "main.tf"
    source.write_bytes(original)
    assert client.post("/api/patches/apply", json={"apply": True}).status_code == 404
    for field in (
        "apply",
        "execute",
        "tf_dir",
        "data_dir",
        "output_dir",
        "duckdb_path",
        "parquet_dir",
        "policy",
        "api_allow_live",
        "live_report_dir",
        "unknown",
    ):
        for endpoint, body in ((PREVIEW, {"scan_id": "scan-one"}), (SCANS, {})):
            assert client.post(endpoint, params={field: "x"}, json=body).status_code == 422
            response = client.post(endpoint, json={**body, field: token})
            assert response.status_code == 422 and token not in response.text
        for endpoint in (SCANS, SCANS + "/scan-one"):
            assert client.get(endpoint, params={field: "x"}).status_code == 422
    for endpoint in (SCANS, PREVIEW):
        for apply in (True, False):
            assert client.post(endpoint, json={"apply": apply}).status_code == 422
    for query in ("limit=2&limit=3", "demo=yes", "limit=0", "limit=201"):
        assert client.get(SCANS + "?" + query).status_code == 422
    invalid_body: Mapping[str, object]
    for invalid_body in (
        {"demo": 0},
        {"export": "yes"},
        {"lookback_days": "14"},
        {"regions": []},
        {"regions": ["../x"]},
        {"regions": ["us-east-1"] * 2},
    ):
        assert client.post(SCANS, json=invalid_body).status_code == 422
    assert (
        client.post(
            SCANS,
            content=b'{"demo":false,"demo":true}',
            headers={"content-type": "application/json"},
        ).status_code
        == 422
    )
    assert client.post(SCANS, content=b"x" * 16385).status_code == 413
    assert client.request("GET", SCANS, json={"data_dir": "."}).status_code == 422
    assert client.post(PREVIEW, json={}).status_code == 422
    assert client.post(PREVIEW, json={"scan_id": "missing"}).status_code == 404
    assert client.get(SCANS + "/bad$id").status_code == 422
    assert client.post(SCANS, json={"demo": False}).status_code == 403
    assert client.get(SCANS + "?demo=false").status_code == 403
    no_work.assert_not_called()
    assert list(tmp_path.iterdir()) == [source] and source.read_bytes() == original


def test_scan_lifecycle_and_cached_preview(token: str, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = Path("infra")
    workspace.mkdir()
    monkeypatch.setenv("NERVSTACK_TF_DIR", str(workspace))
    source = workspace / "main.tf"
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    source.write_bytes(original)
    bundle = Path("bundle")
    with client_for(token) as client:
        scan = client.post(
            SCANS, json={"lookback_days": 14, "export": True}, headers={"origin": URL}
        )
        assert scan.status_code == 200, scan.text
        assert scan.headers["cache-control"] == "no-store" and token not in scan.text
        data = scan.json()
        scan_id = data["scan_id"]
        assert data["patches"] == [] and len(data["offenders"]) == 10
        assert data["total_potential_savings_usd"] == 0 and data["account_mode"] == "demo"
        assert source.read_bytes() == original
        assert json.loads((bundle / "patches.json").read_text()) == []
        assert (bundle / "remediation.patch").exists() and (bundle / "PR_SUMMARY.md").exists()
        assert [row["scan_id"] for row in client.get(SCANS).json()["scans"]] == [scan_id]
        detail = client.get(f"{SCANS}/{scan_id}?limit=1").json()
        assert detail["patches"] == [] and len(detail["offenders"]) == 1
        rows = client.get(f"{SCANS}/{scan_id}").json()["offenders"]
        assert rows == data["offenders"]
        assert detail["dependencies"] == data["dependencies"]
        assert data["dependencies"]["state"] == "partial"
        assert data["dependencies"]["discovered"] > len(rows)
        assert data["dependencies"]["unresolved"] == 2
        assert all("node_id" in row["dependencies"] for row in rows)
        assert any(row["dependencies"]["direct"] for row in rows)
        assert "nodes" not in data and "edges" not in data
        assert data["telemetry_gaps"] == 0
        evidence = [r["workload_evidence"] for r in rows]
        assert sum(e["sufficient_count"] for e in evidence) == 17
        assert sum(e["sufficient"] for e in evidence) == 5
        assert sum(r["workload_pattern"] == "zombie" for r in rows) == 1
        for name in ("NetworkIn", "ReadIOPS", "BytesInFromDestination"):
            assert any(name in e["activity_signals"] for e in evidence)
        quality = [r["telemetry_quality"] for r in rows]
        assert sum(q["suitable"] and q["valid"] == 336 for q in quality) == 5
        assert sum(q["state"] == "not_applicable" for q in quality) == 5
        assert data["total_monthly_spend_usd"] == 1260.99
        trend = client.get(SCANS).json()["scans"][0]
        assert trend["protected_count"] == 3 and trend["insufficient_count"] == 3
        assert sum(row["evidence_status"] == "observed" for row in rows) == 4
        assert all(row["workload_pattern"] != "periodic_batch" for row in rows)
        (batch,) = [r for r in rows if r["seasonal_evidence"]["state"] == "possible_recurrence"]
        assert batch["evidence_status"] == "protected" and batch["workload_pattern"] == "healthy"
        weekly = batch["seasonal_evidence"]["periods"][1]
        assert weekly["recurring_metrics"] == ["CPUUtilization"]
        assert weekly["complete_cycles"] == 2 and weekly["minimum_cycles"] == 3
        assert batch["estimated_monthly_savings_usd"] == 0
        assert all(row["rationale"] and row["recommended_action"] == "no_action" for row in rows)
        snapshots = [r for r in rows if r["resource_type"] == "ebs_snapshot"]
        assert len(snapshots) == 2 and all(r["evidence_status"] == "protected" for r in snapshots)
        assert client.get(SCANS + "/scan-does-not-exist").status_code == 404

        unexpected = Mock(side_effect=AssertionError("Preview started another scan"))
        monkeypatch.setattr(server, "_execute_scan", unexpected)
        body = {"scan_id": scan_id, "export": True}
        (bundle / "patches.json").unlink()
        response = client.post(PREVIEW, json=body)
        assert isinstance(client.app, server.FastAPI)
        assert response.json() == {
            "scan_id": scan_id,
            "patch_count": 0,
            "patches": data["patches"],
            "scan_started_at": client.app.state.local.reports[True, scan_id].started_at.isoformat(),
            "provider_evidence_refreshed": False,
        }
        assert json.loads((bundle / "patches.json").read_text()) == data["patches"]
        assert not (bundle / "remediation.patch").read_bytes()
        assert "For review only" in (bundle / "PR_SUMMARY.md").read_text()
        assert all(token not in f.read_text() for f in bundle.iterdir())
        patches = [TerraformPatch.model_validate(p) for p in data["patches"]]
        rendered = TerraformPatchEngine(workspace).preview_patched_files(patches)
        assert rendered == {}
        assert source.read_bytes() == original

        bundle.rename("previous")
        bundle.mkdir(mode=0o700)
        (bundle / "PR_SUMMARY.md").symlink_to(source.absolute())
        assert client.post(PREVIEW, json=body).status_code == 422
        assert client.post(SCANS, json={"export": True}).status_code == 422
        assert not (bundle / "patches.json").exists() and source.read_bytes() == original
        (bundle / "PR_SUMMARY.md").unlink()
        for invalid in (original + b"\nprivate_value = {", b"\xff"):
            source.write_bytes(invalid)
            error = client.post(PREVIEW, json=body)
            assert error.status_code == 422 and "private_value" not in error.text
            assert not list(bundle.iterdir()) and source.read_bytes() == invalid
        unexpected.assert_not_called()

    # History persists across restarts, but a fresh process cannot preview cached proposals.
    with client_for(token) as fresh:
        assert fresh.get(f"{SCANS}/{scan_id}").status_code == 200
        assert fresh.post(PREVIEW, json=body).status_code == 404
    workspace.rename("renamed")
    monkeypatch.setenv("NERVSTACK_TF_DIR", "renamed")
    with client_for(token) as other:
        assert other.get(SCANS).json()["scans"] == []
        assert other.get(f"{SCANS}/{scan_id}").status_code == 404
        assert other.post(PREVIEW, json=body).status_code == 404


def test_api_demo_defaults(client: TestClient, monkeypatch) -> None:
    handoff = Mock(wraps=aws_provider.for_analysis)
    monkeypatch.setattr(aws_provider, "for_analysis", handoff)
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    response = client.post(SCANS, json={})
    assert response.status_code == 200 and response.json()["account_mode"] == "demo"
    handoff.assert_called_once()
    inventory, telemetry, scope, *_ = handoff.call_args.args
    assert inventory.scope == telemetry.scope == scope == aws_provider.DEMO
    assert len(inventory.items) == 10 and len(telemetry.items) == 17
    data = response.json()
    scan_id = data["scan_id"]
    assert data["total_monthly_spend_usd"] == 1260.99
    assert data["total_potential_savings_usd"] == 0
    assert sum(item["resource_count"] for item in data["waste_by_service"]) == 10
    assert Counter(row["evidence_status"] for row in data["verdicts"]) == {
        "protected": 3,
        "insufficient": 3,
        "observed": 4,
    }
    preview = client.post(PREVIEW, json={"scan_id": scan_id})
    assert preview.status_code == 200 and preview.json()["patch_count"] == 0
    assert not Path("bundle").exists()
    assert (SAMPLE_INFRA / "main.tf").read_bytes() == original


def test_live_opt_in_and_cache_context(token: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NERVSTACK_API_ALLOW_LIVE", "true")
    Path("infra").mkdir()
    monkeypatch.setenv("NERVSTACK_TF_DIR", "infra")
    monkeypatch.setattr(server, "_CACHE_LIMIT", 2)

    async def synthetic(settings, tf_dir):
        assert tf_dir == Path("infra").absolute()
        mode = "demo" if settings.demo_mode else "live"
        report = ScanReport(scan_id=f"scan-{secrets.token_hex(16)}", account_mode=mode)
        report.completed_at = report.started_at
        with FinOpsLakehouse(settings) as lake:
            lake.ingest_report(report)
        return report, {}

    run = AsyncMock(side_effect=synthetic)
    monkeypatch.setattr(server, "_execute_scan", run)
    with client_for(token) as client:
        assert client.get(LIVE).status_code == client.get(LATEST).status_code == 403
        first = client.post(SCANS, json={}).json()["scan_id"]
        live = client.post(SCANS, json={"demo": False}).json()["scan_id"]
        assert live != first
        assert client.get(SCANS).json()["scans"][0]["scan_id"] == first
        assert client.get(SCANS + "?demo=false").json()["scans"][0]["scan_id"] == live
        assert client.get(f"{SCANS}/{live}").status_code == 404
        assert client.post(PREVIEW, json={"scan_id": live}).status_code == 404
        assert client.post(PREVIEW, json={"scan_id": live, "demo": False}).status_code == 200
        assert client.post(SCANS, json={}).status_code == 200
        assert client.post(PREVIEW, json={"scan_id": first}).status_code == 404
        assert client.get(f"{SCANS}/{first}").status_code == 200
        assert run.await_count == 3


def test_busy_and_sanitized_failure(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    with server._operation_lock:
        assert client.post(SCANS, json={}).status_code == 409
        assert client.get(SCANS).status_code == 409
        assert client.post(PREVIEW, json={"scan_id": "scan-one"}).status_code == 409
    monkeypatch.setattr(server, "_execute_scan", AsyncMock(side_effect=RuntimeError(token)))
    result = client.post(SCANS, json={})
    assert result.status_code == 500 and token not in result.text
    assert result.headers["cache-control"] == "no-store" and not server._operation_lock.locked()


@pytest.mark.parametrize(
    "name,location",
    [
        ("NERVSTACK_TF_DIR", "."),
        ("NERVSTACK_DATA_DIR", "bundle/data"),
        ("NERVSTACK_EXPORT_DIR", "data/export"),
        ("NERVSTACK_PARQUET_DIR", "other"),
        ("NERVSTACK_DUCKDB_PATH", "other.db"),
        ("NERVSTACK_API_ALLOW_LIVE", "true"),
    ],
)
def test_invalid_roots_and_missing_live_workspace(
    token: str,
    monkeypatch: pytest.MonkeyPatch,
    no_work: Mock,
    tmp_path: Path,
    name: str,
    location: str,
) -> None:
    monkeypatch.setenv(name, location)
    with client_for(token) as client:
        assert client.post(SCANS, json={}).status_code == 503
        assert client.get(SCANS).status_code == 503
    no_work.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_workspace_change_requires_restart(
    token: str, monkeypatch: pytest.MonkeyPatch, no_work: Mock
) -> None:
    Path("infra").mkdir()
    monkeypatch.setenv("NERVSTACK_TF_DIR", "infra")
    with client_for(token) as client:
        Path("infra").rename("old")
        Path("infra").mkdir()
        assert client.post(SCANS, json={}).status_code == 422
        assert client.get(SCANS).status_code == 422
    no_work.assert_not_called()


@pytest.fixture
def cached_volume(token, monkeypatch, gp2_volume):
    """A reviewable proposal whose inventory took two minutes to collect."""
    workspace = Path("infra")
    workspace.mkdir()
    monkeypatch.setenv("NERVSTACK_TF_DIR", str(workspace))
    (workspace / "main.tf").write_text(
        'resource "aws_ebs_volume" "data" {\n'
        '  availability_zone = "us-east-1a"\n  size = 100\n  type = "gp2"\n'
        '  tags = { Name = "app-data-gp2" }\n}\n'
    )
    start = datetime(2026, 11, 17, 10, 0, tzinfo=UTC)
    gp2_volume.discovered_at = start + timedelta(minutes=1)
    monkeypatch.setattr(server, "utc_now", lambda: start + timedelta(minutes=3))
    findings, verdicts = WorkloadDetector().analyze_findings([gp2_volume], {})
    patches = TerraformPatchEngine(workspace).generate_patches(findings, verdicts)
    report = ScanReport(
        scan_id="cached",
        started_at=start,
        completed_at=start + timedelta(minutes=2),
        findings=findings,
        verdicts=verdicts,
        patches=patches,
    )
    with client_for(token) as client:
        local = client.app.state.local
        local.remember(True, report)
        with FinOpsLakehouse(settings=local.settings(True)) as lake:
            lake.ingest_report(report)
        yield client, report


def test_dashboard_history_scope(cached_volume):
    client, report = cached_volume
    (record,) = client.get(f"{SCANS}?demo=true&limit=20").json()["scans"]
    assert record["scan_id"] == report.scan_id
    assert (
        record["protected_count"] == record["insufficient_count"] == record["unverified_count"] == 0
    )
    detail = client.get(f"{SCANS}/{report.scan_id}?demo=true&limit=50").json()
    assert detail["historical"] and not detail["provider_evidence_refreshed"]
    assert "verdicts" not in detail and "total_monthly_spend_usd" not in detail
    assert detail["offenders"][0]["evidence_status"] == "eligible"
    assert detail["patches"][0]["action_type"] == "upgrade_gp3"


def test_dashboard_browser(cached_volume, token):
    """Optional Playwright regression using real served assets and a controlled gp3 result."""
    playwright = pytest.importorskip("playwright.sync_api")
    client, report = cached_volume
    detail = client.get(f"{SCANS}/{report.scan_id}?demo=true&limit=50").json()
    patch = report.patches[0].model_dump(mode="json")
    patch["unified_diff"] += "\n+<b>literal diff</b>"
    scan = {
        "account_mode": "demo",
        "scan_id": report.scan_id,
        "offenders": detail["offenders"],
        "waste_by_service": detail["waste_by_service"],
        "verdicts": [v.model_dump(mode="json") for v in report.verdicts],
        "patches": [patch],
        "incomplete_inventory": ["synthetic scope"],
        "total_monthly_spend_usd": None,
        "total_potential_savings_usd": patch["monthly_savings_usd"],
    }
    calls = []
    rejection = 422

    def respond(route):
        request = route.request
        path = request.url.removeprefix(URL)
        calls.append(path)
        if path in {"/", "/dashboard.css", "/dashboard.js", "/favicon.svg"}:
            response = client.get(path)
            return route.fulfill(body=response.content, headers=dict(response.headers))
        if (
            not path.startswith("/api/")
            or request.headers.get("authorization") != f"Bearer {token}"
        ):
            return route.fulfill(status=401)
        if path == SCANS:
            assert request.post_data_json == {"demo": True, "lookback_days": 14}
            return route.fulfill(json=scan)
        if path == PREVIEW:
            assert request.post_data_json == {
                "scan_id": report.scan_id,
                "demo": True,
                "export": True,
            }
            return route.fulfill(status=rejection)
        return route.fulfill(json=client.get(path).json())

    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome")
        page = browser.new_page()
        page.route("**/*", respond)
        page.goto(URL)
        assert page.is_disabled("#btn-scan")
        github = page.get_by_role("link", name="GitHub (opens in a new tab)")
        github.focus()
        assert github.get_attribute("href") == "https://github.com/nervstack/core"
        assert not page.is_visible("#session")
        page.fill("#token", token)
        page.press("#token", "Enter")
        page.click("#btn-scan")
        page.wait_for_selector("#warning")
        assert page.inner_text("#kpi-spend") == "—"
        assert "Modeled cost of findings" in page.inner_text("#overview")
        assert "attached gp3 volumes" in page.inner_text("#cost-scope")
        page.click('nav [data-view="findings"]')
        before = len(calls)
        page.fill("#query", "missing")
        assert "No matching findings" in page.inner_text("#rows")
        page.fill("#query", "APP-DATA")
        page.press("#rows button", "Enter")
        assert "Eligible for review" in page.inner_text("dialog")
        assert "Telemetry not applicable" in page.inner_text("dialog")
        assert "Dependency history unverified" in page.inner_text("dialog")
        context = dict(
            state="partial",
            incoming=0,
            outgoing=0,
            direct=[],
            registrations=[],
            unresolved=1,
            limitations=["<b>literal</b>"],
        )
        inspect = "d => investigate({...current.offenders[0], dependencies:d})"
        page.evaluate(inspect, context)
        assert "No relationships observed in this collection." in page.inner_text("dialog")
        assert "<b>literal</b>" in page.inner_text("dialog")
        assert not page.locator("dialog b").count()
        page.evaluate(
            inspect,
            context
            | dict(
                incoming=1,
                direct=[
                    dict(
                        direction="incoming",
                        relation="attached_volume",
                        node_id="opaque",
                        kind="ec2_instance",
                        resolution="referenced",
                    )
                ],
            ),
        )
        assert "attached volume" in page.inner_text("dialog")
        assert "referenced, undiscovered" in page.inner_text("dialog")
        from nervstack.ml.seasonality import assess_seasonality
        from tests.test_multi_metric import END, RDS, group, resource

        row = resource(RDS)
        for days, label in (
            (7, "insufficient seasonal history"),
            (14, "possible recurrence"),
            (21, "observed recurrence"),
        ):
            signals = group(row, days)
            signals["WriteIOPS"].values[::168] = [1] * (days // 7)
            _, seasonal = assess_seasonality(row, signals, END, days)
            page.evaluate(
                "s => investigate({...current.offenders[0], seasonal_evidence:s})",
                seasonal.projection(),
            )
            text = page.inner_text("dialog")
            assert (
                f"Weekly · {label}" in text and f"{days // 7} complete cycles, 3 required" in text
            )
            if days >= 14:
                assert f"WriteIOPS · {days // 7} cycles matched" in text
        page.evaluate("() => investigate({...current.offenders[0], seasonal_evidence:null})")
        assert "Seasonal history unverified" in page.inner_text("dialog")
        for state, valid, text in (
            ("partial", 167, "167 of 168"),
            ("unavailable", None, "Coverage unknown"),
        ):
            page.evaluate(
                """q => investigate({...current.offenders[0],
                   workload_evidence:null, telemetry_quality:q})""",
                dict(state=state, valid=valid, expected=168, reason="<b>literal</b>"),
            )
            assert text in page.inner_text("dialog")
            assert "<b>literal</b>" in page.inner_text("dialog")
            assert "Multi-metric history unverified" in page.inner_text("dialog")
        page.evaluate("""() => investigate({...current.offenders[0], workload_evidence:{
            state:"insufficient", sufficient_count:2, required_count:3,
            explanation:"NetworkOut unavailable", metrics:[
              {metric_name:"NetworkOut", unit:"Bytes", state:"unavailable",
               valid:null, expected:168, reason:"permission_denied"},
              {metric_name:"NetworkIn", unit:"Bytes", state:"sufficient",
               valid:168, expected:168, suitable:true}
            ]}})""")
        text = page.inner_text("dialog")
        assert "Combined telemetry insufficient" in text and "2 of 3 sufficient" in text
        assert "NetworkOut (Bytes)" in text and "permission denied" in text
        assert "Coverage unknown" in text and "168 of 168 valid hours" in text
        page.evaluate("""() => investigate({...current.offenders[0], workload_evidence:{
            state:"sufficient", sufficient_count:3, required_count:3,
            explanation:"Activity observed on NetworkIn.", joint_quiet_hours:167,
            metrics:[]}, rationale:"Traffic blocks a low-activity conclusion."})""")
        text = page.inner_text("dialog")
        assert "Activity observed on NetworkIn" in text and "Joint quiet hours · 167" in text
        assert "Traffic blocks a low-activity conclusion" in text
        page.keyboard.press("Escape")
        assert page.locator("#rows button").evaluate("el => el === document.activeElement")
        page.click("#home")
        assert (
            page.is_visible("#results")
            and page.get_attribute("#mode-demo", "aria-pressed") == "true"
        )
        page.click('nav [data-view="findings"]')
        assert page.input_value("#query") == "APP-DATA"
        page.click('nav [data-view="proposals"]')
        assert page.is_visible("#proposal") and page.is_enabled("#btn-pr")
        page.click('nav [data-view="overview"]')
        assert page.is_visible("#results")
        assert len(calls) == before
        page.click('nav [data-view="history"]')
        page.click("#records button")
        page.wait_for_selector("dialog[open]")
        assert "Historical scan" in page.inner_text("dialog")
        assert not page.is_visible("#btn-pr")
        page.keyboard.press("Escape")
        assert all(path.startswith("/") for path in calls)
        assert github.get_attribute("href") == "https://github.com/nervstack/core"
        assert page.inner_text("#auth-state") == "Authenticated"
        page.get_by_role("button", name="Lock workspace").press("Enter")
        assert page.inner_text("#auth-state") == "API locked"
        assert not page.input_value("#token") and page.is_disabled("#btn-pr")
        assert page.inner_text("#kpi-spend") == "—"
        page.fill("#token", token)
        page.press("#token", "Enter")
        page.click("#btn-scan")
        page.wait_for_selector("#warning")
        for rejection in [422, 410, 404, 401]:
            page.click('nav [data-view="proposals"]')
            page.wait_for_selector("pre")
            assert (
                "<b>literal diff</b>" in page.inner_text("pre")
                and not page.locator("pre b").count()
            )
            page.click("#btn-pr")
            page.wait_for_selector("pre", state="detached")
            assert page.is_disabled("#btn-pr")
            if rejection != 401:
                page.click("#btn-scan")
                page.wait_for_selector("#warning")
        assert page.is_disabled("#btn-scan") and not page.input_value("#token")
        browser.close()


def test_cache_cannot_override_policy_or_protection(cached_volume):
    client, report = cached_volume
    assert client.post(PREVIEW, json={"scan_id": "cached"}).json()["patch_count"] == 1
    policy = Path(".nervstack.yaml")
    policy.write_text("excluded_name_prefixes: [app-]")
    request = {"scan_id": "cached", "export": True}
    assert client.post(PREVIEW, json=request).status_code == 422
    policy.write_text("{}")
    report.verdicts[0].evidence_status = "unverified"
    assert client.post(PREVIEW, json=request).status_code == 422
    assert not Path("bundle").exists()


def test_reused_scan_id_cannot_export_old_cached_proposal(cached_volume):
    client, report = cached_volume
    with FinOpsLakehouse(client.app.state.local.settings(True)) as lake:
        assert lake.matches_preview(report)
        lake.ingest_report(
            report.model_copy(update={"findings": [], "verdicts": [], "patches": []})
        )
        assert not lake.get_patches_for_scan(report.scan_id)
        assert lake._conn.execute("SELECT count(*) FROM terraform_patches").fetchone() == (0,)
    response = client.post(PREVIEW, json={"scan_id": report.scan_id, "export": True})
    assert response.status_code == 422 and not Path("bundle").exists()


def test_cached_preview_rejects_ambiguous_policy(cached_volume):
    client, report = cached_volume
    Path(".nervstack.yaml").write_text(
        "excluded_name_prefixes: [app-]\nexcluded_name_prefixes: []\n", encoding="utf-8"
    )
    response = client.post(PREVIEW, json={"scan_id": report.scan_id, "export": True})
    assert response.status_code == 422
    assert "Invalid local policy configuration" in response.json()["detail"]
    assert not Path("bundle").exists()


@pytest.mark.parametrize("export", [False, True])
def test_cached_preview_expiry_is_fixed_at_scan_start(cached_volume, monkeypatch, export):
    client, report = cached_volume
    unexpected = AsyncMock(side_effect=AssertionError("Preview started another scan"))
    monkeypatch.setattr(server, "_execute_scan", unexpected)
    expires = report.started_at + timedelta(minutes=15)
    clock = Mock(return_value=expires - timedelta(microseconds=1))
    monkeypatch.setattr(server, "utc_now", clock)
    body = {"scan_id": report.scan_id}
    fresh = client.post(PREVIEW, json=body)
    assert fresh.status_code == 200 and fresh.json()["patch_count"] == 1
    assert fresh.json()["provider_evidence_refreshed"] is False
    clock.return_value = expires
    expired = client.post(PREVIEW, json={**body, "export": export})
    assert expired.status_code == 410 and "Run a new scan" in expired.json()["detail"]
    assert not Path("bundle").exists()
    assert client.get(f"{SCANS}/{report.scan_id}").status_code == 200
    unexpected.assert_not_called()


def test_expiry_during_local_recheck_prevents_export(cached_volume, monkeypatch):
    client, report = cached_volume
    expires = report.started_at + timedelta(minutes=15)
    clock = Mock(side_effect=[expires - timedelta(seconds=1), expires])
    monkeypatch.setattr(server, "utc_now", clock)
    response = client.post(PREVIEW, json={"scan_id": report.scan_id, "export": True})
    assert response.status_code == 410 and not Path("bundle").exists()


@pytest.mark.parametrize("invalid", ["future", "incomplete", "old_finding"])
def test_unverifiable_cached_timestamps(cached_volume, invalid):
    client, report = cached_volume
    if invalid == "future":
        report.completed_at = report.started_at + timedelta(days=1)
    elif invalid == "incomplete":
        report.completed_at = None
    else:
        report.findings[0].discovered_at = report.started_at - timedelta(days=1)
    response = client.post(PREVIEW, json={"scan_id": report.scan_id, "export": True})
    assert response.status_code == 410 and not Path("bundle").exists()


def test_slow_initial_preview_cannot_export_expired_evidence(cached_volume, monkeypatch):
    client, report = cached_volume
    monkeypatch.setattr(server, "utc_now", lambda: report.started_at + timedelta(minutes=15))
    monkeypatch.setattr(server, "_execute_scan", AsyncMock(return_value=(report, {})))
    response = client.post(SCANS, json={"demo": True, "export": True})
    assert response.status_code == 410 and not Path("bundle").exists()
    detail = client.get(f"{SCANS}/{report.scan_id}").json()
    assert detail["historical"] is True and detail["provider_evidence_refreshed"] is False


@pytest.mark.parametrize("change", ["guidance", "zone", "policy"])
def test_bundle_revalidates_proposal_context(cached_volume, change):
    from nervstack.cli import ExportError, _write_pr_bundle

    client, report = cached_volume
    if change == "guidance":
        report.patches[0].rollback_steps = ["unverified guidance"]
    elif change == "zone":
        report.findings[0].metadata.update(
            availability_zone="us-east-1b", instance_zone="us-east-1b"
        )
    else:
        Path(".nervstack.yaml").write_text("excluded_name_prefixes: [app-]")
    with pytest.raises(ExportError):
        _write_pr_bundle(Path("bundle"), report, report.patches, {})
    assert not Path("bundle").exists()
    assert client.post(PREVIEW, json={"scan_id": "cached", "export": True}).status_code == 422


@pytest.fixture
def stored_reports(token, tmp_path, monkeypatch):
    """Synthetic observations persisted through the same lakehouse as CLI --data-dir."""
    settings = cli._build_settings(data_dir=tmp_path / "saved")
    start = datetime(2026, 7, 3, 12, 34, 56, tzinfo=UTC)

    def report(scan_id, days, size):
        at = start + timedelta(days=days)
        inventory = [
            ResourceFinding(
                resource_id=f"stored-{i:02}",
                name="<b>stored</b>" if i == 0 else None,
                resource_type="ebs_snapshot" if i == size - 1 else "ebs_volume",
                region="us-east-1",
                state="available",
                monthly_cost_usd=1 if i == size - 1 else 2,
                estimated_monthly_savings_usd=0,
                discovered_at=at,
                metadata={"private": "fixture-only"},
            )
            for i in range(size)
        ]
        if size > 50:
            inventory[-1].metadata["inventory_complete"] = False
        findings, verdicts = WorkloadDetector().analyze_findings(inventory, {})
        return ScanReport(
            scan_id=scan_id,
            account_mode="live",
            started_at=at,
            completed_at=at,
            regions=["us-east-1"],
            findings=findings,
            verdicts=verdicts,
        )

    with FinOpsLakehouse(settings) as lake:
        lake.ingest_report(report("empty", -2, 0))
        lake.ingest_report(report("large", -1, 56))
        lake.ingest_report(report("saved", 0, 3))
        # A newer demo must never win latest, appear in history or resolve by ID.
        lake.ingest_report(ScanReport(scan_id="demo-only", started_at=start + timedelta(days=1)))
    monkeypatch.setenv("NERVSTACK_LIVE_REPORT_DIR", str(settings.data_dir))
    return settings


def test_stored_reports_read_only(stored_reports, token, monkeypatch):
    db = stored_reports.duckdb_path
    # The original CLI format predates scan-level completeness metadata.
    with duckdb.connect(str(db)) as conn:
        conn.execute("DROP TABLE scan_context")
        # The current detector writes resource summaries even for structural kinds.
        # Reproduce a legacy database without that field, retaining private attributes.
        conn.execute("""
            UPDATE findings SET metadata_json =
                json_merge_patch(metadata_json, '{"_telemetry_quality":null}')
        """)
    before = db.read_bytes(), db.stat().st_mtime_ns
    unexpected = Mock(side_effect=AssertionError("Stored report performed work"))
    monkeypatch.setattr(FinOpsLakehouse, "initialize_schema", unexpected)
    monkeypatch.setattr(server, "_execute_scan", unexpected)
    monkeypatch.setattr(server, "_preview_report", unexpected)
    monkeypatch.setattr("boto3.session.Session.client", unexpected)
    monkeypatch.setattr("botocore.client.BaseClient._make_api_call", unexpected)
    connect = Mock(wraps=duckdb.connect)
    monkeypatch.setattr(duckdb, "connect", connect)

    with client_for(token) as client:
        for url in (LIVE, LATEST, LIVE + "/scans/saved"):
            assert client.get(url, headers={"Authorization": "Bearer wrong"}).status_code == 401
            for query in ("demo=false", "demo=true", "data_dir=x", "limit=1&limit=2", "limit=0"):
                assert client.get(url + "?" + query).status_code == 422
            assert client.post(url, json={}).status_code == 405
            assert client.delete(url).status_code == 405
        assert client.get(LIVE + "?limit=21").status_code == 422
        assert client.get(LATEST + "?limit=51").status_code == 422
        assert client.get(LIVE + "/scans/bad$id").status_code == 422
        with server._operation_lock:
            assert client.get(LATEST).status_code == 409
        connect.assert_not_called()
        response = client.get(LATEST)
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        data = response.json()
        assert data["historical"] and not data["provider_evidence_refreshed"]
        assert data["scan_id"] == "saved" and data["account_mode"] == "live"
        assert datetime.fromisoformat(data["started_at"]) == datetime(
            2026, 7, 3, 12, 34, 56, tzinfo=UTC
        )
        assert data["inventory_complete"] is data["lookback_days"] is None
        assert "warnings" not in data and "fixture-only" not in response.text
        assert data["finding_count"] == len(data["offenders"]) == 3
        assert data["dependencies"]["state"] == "unverified"
        assert all(r["telemetry_quality"]["state"] == "unverified" for r in data["offenders"])
        assert data["total_monthly_spend_usd"] == 5
        assert data["evidence_counts"] == {
            "protected": 1,
            "insufficient": 2,
            "observed": 0,
            "unverified": 0,
            "eligible": 0,
        }
        assert data["total_potential_savings_usd"] == data["patch_count"] == 0
        assert all(
            r["rationale"] and r["recommended_action"] == "no_action" for r in data["offenders"]
        )
        assert client.get(LATEST).json() == data
        history = client.get(LIVE + "?limit=2").json()["scans"]
        assert [s["scan_id"] for s in history] == ["large", "saved"]
        assert all(s["account_mode"] == "live" for s in history)
        assert client.get(LIVE + "/scans/demo-only").status_code == 404
        assert client.get(SCANS + "?demo=false").status_code == 403
        assert client.post(SCANS, json={"demo": False}).status_code == 403
        assert client.post(PREVIEW, json={"demo": False, "scan_id": "saved"}).status_code == 403
        assert client.post(PREVIEW, json={"scan_id": "saved"}).status_code == 404
        assert not client.app.state.local.reports
        with client.app.state.local.open_live_report() as reader:
            assert reader._conn.execute("""
                SELECT current_setting('access_mode'), current_setting('enable_external_access'),
                    current_setting('temp_directory')
            """).fetchone() == ("read_only", False, "")
            with pytest.raises(duckdb.Error):
                reader._conn.execute("CREATE TABLE forbidden(id INTEGER)")
    assert all(call.kwargs["read_only"] for call in connect.call_args_list)
    unexpected.assert_not_called()
    assert (db.read_bytes(), db.stat().st_mtime_ns) == before
    assert list(db.parent.iterdir()) == [db]
    assert not Path("data").exists() and not Path("bundle").exists()


def test_old_cli_inspection_preserves_original_database(stored_reports):
    db = stored_reports.duckdb_path
    with duckdb.connect(str(db)) as conn:
        conn.execute("DROP TABLE scan_context")
        conn.execute("ALTER TABLE verdicts DROP COLUMN evidence_status")
    before = db.read_bytes(), db.stat().st_mtime_ns
    result = CliRunner().invoke(
        cli.app, ["report", "--data-dir", str(db.parent), "--scan-id", "saved", "--json"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["selected_scan"]["lookback_days"] is None
    assert data["selected_scan"]["inventory_complete"] is None
    assert data["selected_scan"]["unverified_count"] == 3
    assert all(r["recommended_action"] == "no_action" for r in data["top_offenders"])
    assert (db.read_bytes(), db.stat().st_mtime_ns) == before


def test_stored_report_aggregates_and_isolation(stored_reports, token):
    with FinOpsLakehouse(stored_reports) as lake:
        # Even if stale persisted amounts are present, blocked rows must stay at zero.
        lake._conn.execute("UPDATE scans SET total_potential_savings_usd = 100")
        lake._conn.execute("UPDATE findings SET estimated_monthly_savings_usd = 1")
    with client_for(token) as client:
        assert client.get(SCANS).json()["scans"] == []
        assert client.get(SCANS + "/saved").status_code == 404
        large = client.get(LIVE + "/scans/large").json()
        assert len(large["offenders"]) == 50 and large["finding_count"] == 56
        assert all(r["evidence_status"] == "insufficient" for r in large["offenders"])
        assert all(r["telemetry_quality"]["state"] == "not_applicable" for r in large["offenders"])
        assert large["evidence_counts"]["insufficient"] == 55
        assert large["evidence_counts"]["protected"] == 1
        assert large["inventory_complete"] is False
        assert large["total_monthly_spend_usd"] == 111
        assert sum(s["resource_count"] for s in large["waste_by_service"]) == 56
        assert large["total_potential_savings_usd"] == 0
        assert all(r["estimated_monthly_savings_usd"] == 0 for r in large["offenders"])
        assert all(s["total_potential_savings_usd"] == 0 for s in client.get(LIVE).json()["scans"])
        assert len(client.get(LATEST + "?limit=1").json()["offenders"]) == 1
        empty = client.get(LIVE + "/scans/empty").json()
        assert empty["offenders"] == empty["waste_by_service"] == []
        assert empty["finding_count"] == sum(empty["evidence_counts"].values()) == 0
        assert empty["inventory_complete"] is None


def test_recorded_proposals_are_counts_only(stored_reports, cached_volume, token, monkeypatch):
    _, report = cached_volume
    saved = report.model_copy(update={"scan_id": "live-gp3", "account_mode": "live"})
    with FinOpsLakehouse(stored_reports) as lake:
        lake.ingest_report(saved)
    monkeypatch.setenv("NERVSTACK_API_ALLOW_LIVE", "true")
    with client_for(token) as client:
        response = client.get(LIVE + "/scans/live-gp3")
        data = response.json()
        assert data["patch_count"] == data["evidence_counts"]["eligible"] == 1
        assert data["total_potential_savings_usd"] == 1.88
        assert "patches" not in data and "unified_diff" not in response.text
        assert data["inventory_complete"] is None
        assert client.get(SCANS + "?demo=false").json()["scans"] == []
        body = {"scan_id": "live-gp3", "demo": False, "export": True}
        assert client.post(PREVIEW, json=body).status_code == 404
        assert not Path("bundle").exists()


def test_demo_only_database_never_falls_back_to_demo(stored_reports, token):
    with duckdb.connect(str(stored_reports.duckdb_path)) as conn:
        conn.execute("UPDATE scans SET account_mode = 'demo'")
    with client_for(token) as client:
        assert client.get(LIVE).json() == {"scans": []}
        assert client.get(LATEST).status_code == 404
        assert client.get(LIVE + "/scans/saved").status_code == 404


@pytest.mark.parametrize(
    "bad",
    [
        "absent",
        "missing-db",
        "shared",
        "shared-db",
        "link",
        "hardlink",
        "redirect",
        "wal",
        "overlap-data",
        "overlap-workspace",
        "overlap-export",
        "blank",
    ],
)
def test_unsafe_report_root(token, tmp_path, monkeypatch, bad):
    root = tmp_path / "saved"
    db = root / "nervstack.duckdb"
    if bad != "absent":
        root.mkdir(mode=0o700)
        if bad != "missing-db":
            db.touch(mode=0o600)
    if bad in ("shared", "shared-db"):
        if os.name != "posix":
            pytest.skip("POSIX permission checks")
        (root if bad == "shared" else db).chmod(0o755)
    elif bad in ("link", "hardlink"):
        other = db.rename(tmp_path / "original")
        (db.symlink_to if bad == "link" else db.hardlink_to)(other)
    elif bad == "redirect":
        root.symlink_to(root.rename(tmp_path / "original"))
    elif bad == "wal":
        db.with_suffix(".duckdb.wal").touch()
    elif bad.startswith("overlap"):
        key = {"overlap-data": "DATA", "overlap-workspace": "TF", "overlap-export": "EXPORT"}[bad]
        monkeypatch.setenv(f"NERVSTACK_{key}_DIR", str(root))
    monkeypatch.setenv("NERVSTACK_LIVE_REPORT_DIR", "" if bad == "blank" else str(root))
    connect = Mock()
    monkeypatch.setattr(duckdb, "connect", connect)
    with client_for(token) as client:
        assert client.get(LATEST).status_code == 503
    connect.assert_not_called()
    if bad in ("absent", "missing-db"):
        assert not db.exists()


def test_report_rechecks_paths_and_rejects_incompatible_db(stored_reports, token):
    db = stored_reports.duckdb_path
    with client_for(token) as client:
        original = db.rename(db.with_name("original"))
        assert client.get(LATEST).status_code == 422 and not db.exists()
        db.symlink_to(original)
        assert client.get(LIVE).status_code == 422
        db.unlink()
        original.rename(db)
        with duckdb.connect(str(db)) as conn:
            conn.execute("ALTER TABLE verdicts DROP COLUMN evidence_status")
        before = db.read_bytes()
        for path in (LIVE, LATEST):
            response = client.get(path)
            assert response.status_code == 422
            assert str(db) not in response.text
        assert db.read_bytes() == before
        db.write_bytes(b"invalid database")
        assert client.get(LATEST).status_code == 422 and db.read_bytes() == b"invalid database"


def test_stored_report_browser(stored_reports, token):
    """Serve the dashboard and its authenticated GET responses entirely through TestClient."""
    playwright = pytest.importorskip("playwright.sync_api")
    calls = []
    errors = []

    def respond(route):
        request = route.request
        path = request.url.removeprefix(URL)
        assert path.startswith("/") and request.method == "GET"
        if path.startswith("/api/"):
            calls.append(path)
            assert request.headers.get("authorization") == f"Bearer {token}"
        response = client.get(path)
        return route.fulfill(
            status=response.status_code, body=response.content, headers=dict(response.headers)
        )

    with client_for(token) as client, playwright.sync_playwright() as driver:
        browser = driver.chromium.launch(channel="chrome")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", respond)
        page.goto(URL)
        assert page.is_disabled("#mode-live")
        page.fill("#token", token)
        page.press("#token", "Enter")
        page.click("#mode-live")
        page.wait_for_selector("#results")
        assert "No provider refresh" in page.inner_text("#stored")
        assert "2026-07-03 12:34:56 UTC" in page.inner_text("#timing")
        assert "completeness unavailable" in page.inner_text("#warning")
        assert page.inner_text("#kpi-spend") == "$5.00"
        assert "AWS billing for total account spend" in page.inner_text("#cost-scope")
        assert page.inner_text("#kpi-savings") == "$0.00"
        assert page.inner_text("#kpi-patches") == "0"
        assert page.inner_text("#kpi-count") == "3"
        assert page.inner_text("#legend button:has-text('Insufficient') strong") == "2"
        assert page.inner_text("#legend button:has-text('Protected') strong") == "1"
        assert "EBS snapshot" in page.inner_text("#services")
        assert page.is_disabled("#btn-scan") and page.is_disabled("#btn-pr")
        page.click("#scan-info")
        assert "scan findings only" in page.inner_text("dialog")
        assert "all scanned resources" not in page.inner_text("dialog")
        assert "Unavailable" in page.inner_text("dialog") and "14 days" not in page.inner_text(
            "body"
        )
        page.keyboard.press("Escape")
        page.click("#top button >> nth=0")
        assert "<b>stored</b>" in page.inner_text("dialog") and not page.locator("dialog b").count()
        assert "Ownership" in page.inner_text("#details")
        page.keyboard.press("Escape")
        page.click('nav [data-view="proposals"]')
        assert "Historical evidence only" in page.inner_text("#review")
        assert not page.is_visible("#btn-pr") and not page.locator("pre").count()
        page.click("#reload")
        page.wait_for_selector("#results")
        page.click('nav [data-view="history"]')
        page.wait_for_selector("#records button")
        page.click("#refresh")
        page.wait_for_selector("#records button")
        assert page.locator("#records button").count() == 3
        assert "Modeled cost of findings/mo" in page.inner_text("#records")
        page.locator("#records button").nth(1).click()
        page.wait_for_selector("#results")
        assert "Partial inventory" in page.inner_text("#warning")
        assert page.inner_text("#kpi-count") == "56"
        assert page.inner_text("#kpi-spend") == "$111.00"
        page.click("#scan-info")
        assert "Costs include all findings" in page.inner_text("dialog")
        page.keyboard.press("Escape")
        assert page.inner_text("#legend button:has-text('Insufficient') strong") == "55"
        page.click('nav [data-view="findings"]')
        assert page.locator("#rows tbody tr").count() == 50
        page.click('nav [data-view="history"]')
        page.locator("#records button").last.click()
        page.wait_for_selector("#results")
        assert page.inner_text("#kpi-count") == "0"
        assert "No findings returned" in page.inner_text("#top")
        page.click("#reload")
        page.wait_for_selector("#results")
        page.click('nav [data-view="findings"]')
        page.fill("#query", "stored-02")
        page.select_option("#sort", "name")
        # Delay parsing after the response arrives, even if AbortController aborts the fetch.
        page.evaluate("""() => {
          const original = window.fetch;
          window.fetch = async (...args) => {
            const response = await original(...args);
            const data = await response.json();
            response.json = () => new Promise(resolve => {
              window.release = () => resolve(data);
              document.body.dataset.delayed = "true";
            });
            return response;
          };
        }""")
        page.click('nav [data-view="history"]')
        page.wait_for_selector("body[data-delayed]")
        page.press("#home", "Enter")
        page.evaluate("() => { window.release(); delete document.body.dataset.delayed; }")
        assert page.is_visible("#results") and not page.text_content("#records")
        assert page.input_value("#query") == "stored-02"
        page.click("#mode-demo")
        assert page.is_enabled("#btn-scan") and page.is_disabled("#btn-pr")
        assert not page.input_value("#query") and page.input_value("#sort") == "cost"
        assert "stored-02" not in page.text_content("body")
        for selector in ("#details", "#records", "#rows", "#warning", "#timing", "#review"):
            assert not page.text_content(selector)

        for reset in ("#mode-demo", "#session"):
            page.click("#mode-live")
            page.wait_for_selector("body[data-delayed]")
            page.click(reset)
            page.evaluate("() => { window.release(); delete document.body.dataset.delayed; }")
            assert page.inner_text("#kpi-spend") == "—"
            assert not page.text_content("#rows") and not page.text_content("#details")
            assert page.get_attribute("#mode-demo", "aria-pressed") == "true"
        assert not page.input_value("#token") and page.is_disabled("#mode-live")
        assert calls[0] == "/api/session"
        assert all(path.startswith(LIVE) for path in calls[1:])
        assert not errors
        browser.close()


def test_external_multi_metric_history(stored_reports, token):
    from tests.test_multi_metric import END, RDS, group, resource

    row = resource(RDS)
    signals = group(row)
    signals["WriteIOPS"].values[-1] = 0.5
    metrics = {row.resource_id: signals}
    findings, verdicts = WorkloadDetector().analyze_findings(
        [row], metrics, observation_time=END, lookback_days=7
    )
    scan = ScanReport(
        scan_id="external",
        account_mode="live",
        started_at=END,
        completed_at=END,
        lookback_days=7,
        findings=findings,
        verdicts=verdicts,
        telemetry_gaps=0,
    )
    with FinOpsLakehouse(stored_reports) as lake:
        lake.ingest_report(scan, metrics)
    with client_for(token) as client:
        response = client.get(LIVE + "/scans/external")
        assert response.status_code == 200
        data = response.json()
        assert data["historical"] and not data["provider_evidence_refreshed"]
        (stored,) = data["offenders"]
        assert stored["workload_evidence"]["activity_signals"] == ["WriteIOPS"]
        assert stored["workload_evidence"]["joint_quiet_hours"] == 167
        assert stored["seasonal_evidence"]["state"] == "insufficient_history"
        assert data["telemetry_gaps"] == 0
        assert stored["metadata"] is None and stored["recommended_action"] == "no_action"
        assert client.post(PREVIEW, json={"scan_id": "external", "demo": False}).status_code == 403


def test_external_dependency_projection(stored_reports, token):
    from tests.test_dependencies import LIVE as scope
    from tests.test_dependencies import ROOT, inputs, instance, report

    data = inputs(instance(("/dev/xvda", ROOT)))
    scan = report(data)
    with FinOpsLakehouse(stored_reports) as lake:
        lake.ingest_report(scan, dependencies=data)
    with client_for(token) as client:
        response = client.get(LIVE + "/scans/saved")
        assert response.status_code == 200
        payload = response.json()
        assert payload["dependencies"]["observed"] == 4
        (row,) = payload["offenders"]
        assert row["metadata"] is None and row["dependencies"]["outgoing"] == 3
        assert ROOT not in response.text and scope.authority not in response.text
        assert "/dev/xvda" not in response.text and "forged" not in response.text
        assert client.post(PREVIEW, json={"scan_id": "saved", "demo": False}).status_code == 403
