"""Local HTTP boundary and offline dashboard regressions."""

from __future__ import annotations

import json
import secrets
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from nervstack import cli
from nervstack.api import server
from nervstack.demo import SAMPLE_INFRA
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.schemas import ScanReport, TerraformPatch
from nervstack.storage.lakehouse import FinOpsLakehouse

URL = "http://127.0.0.1:8000"
PREVIEW = "/api/patches/preview"
SCANS = "/api/scans"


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
    [("GET", SCANS), ("POST", SCANS), ("GET", SCANS + "/scan-one"), ("POST", PREVIEW)],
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
    for body in (
        {"demo": 0},
        {"export": "yes"},
        {"lookback_days": "14"},
        {"regions": []},
        {"regions": ["../x"]},
        {"regions": ["us-east-1"] * 2},
    ):
        assert client.post(SCANS, json=body).status_code == 422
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
        assert data["total_monthly_spend_usd"] == 1260.99
        trend = client.get(SCANS).json()["scans"][0]
        assert trend["protected_count"] == 3 and trend["insufficient_count"] == 3
        assert sum(row["evidence_status"] == "observed" for row in rows) == 4
        assert sum(row["workload_pattern"] == "periodic_batch" for row in rows) == 1
        assert all(row["rationale"] and row["recommended_action"] == "no_action" for row in rows)
        snapshots = [r for r in rows if r["resource_type"] == "ebs_snapshot"]
        assert len(snapshots) == 2 and all(r["evidence_status"] == "protected" for r in snapshots)
        assert client.get(SCANS + "/scan-does-not-exist").status_code == 404

        unexpected = Mock(side_effect=AssertionError("Preview started another scan"))
        monkeypatch.setattr(server, "_execute_scan", unexpected)
        body = {"scan_id": scan_id, "export": True}
        (bundle / "patches.json").unlink()
        response = client.post(PREVIEW, json=body)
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


def test_api_demo_defaults(client: TestClient) -> None:
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    response = client.post(SCANS, json={})
    assert response.status_code == 200 and response.json()["account_mode"] == "demo"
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
    from nervstack.ml.detector import WorkloadDetector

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
        page.click('nav [data-view="findings"]')
        before = len(calls)
        page.fill("#query", "missing")
        assert "No matching findings" in page.inner_text("#rows")
        page.fill("#query", "APP-DATA")
        page.press("#rows button", "Enter")
        assert "Eligible for review" in page.inner_text("dialog")
        page.keyboard.press("Escape")
        assert page.locator("#rows button").evaluate("el => el === document.activeElement")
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
