"""FastAPI backend and dashboard integration tests for NervStack."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import hcl2
import pytest
from fastapi.testclient import TestClient

from nervstack.api import server
from nervstack.api.server import app
from nervstack.demo import SAMPLE_INFRA
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.schemas import TerraformPatch

client = TestClient(app)


def test_health_and_dashboard_html() -> None:
    """Verify /health probe and interactive dashboard HTML rendering."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "nervstack", "vendor": "InfraNerv"}

    page = client.get("/")
    assert page.status_code == 200
    assert "NervStack" in page.text
    assert "runScan(true)" in page.text
    assert "/api/patches/preview" in page.text
    assert "/api/patches/apply" not in page.text
    assert "apply:" not in page.text
    export = page.text.split("async function exportBundle()", 1)[1]
    assert export.index("if (!res.ok)") < export.index("Exported")
    assert "Bundle export failed" in export


def test_preview_openapi() -> None:
    spec = client.get("/openapi.json").json()
    assert "/api/patches/apply" not in spec["paths"]
    operation = spec["paths"]["/api/patches/preview"]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["$ref"] == "#/components/schemas/PatchPreviewRequest"
    models = spec["components"]["schemas"]
    assert "PatchApplyRequest" not in models
    assert "apply" not in models["PatchPreviewRequest"]["properties"]
    assert models["PatchPreviewRequest"]["additionalProperties"] is False


def test_mutation_requests_fail_before_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    source = tmp_path / "main.tf"
    source.write_bytes(original)
    unexpected = Mock(side_effect=AssertionError("Rejected requests must perform no work"))
    cache = server._REPORT_CACHE.copy()
    for name in (
        "_terraform_dir",
        "_build_settings",
        "_execute_scan",
        "FinOpsLakehouse",
        "_write_pr_bundle",
    ):
        monkeypatch.setattr(server, name, unexpected)
    body = {"demo": True, "tf_dir": ".", "data_dir": "lake", "output_dir": "bundle"}
    retired = client.post("/api/patches/apply", json={**body, "apply": True})
    assert retired.status_code == 404
    for endpoint in ("/api/patches/preview", "/api/scans"):
        assert client.post(endpoint, params={"apply": True}, json=body).status_code == 422
        for field in ({"apply": True}, {"apply": False}, {"execute": True}):
            response = client.post(endpoint, json={**body, **field})
            assert response.status_code == 422
            assert response.json()["detail"][0]["type"] == "extra_forbidden"
    unexpected.assert_not_called()
    assert server._REPORT_CACHE == cache
    assert list(tmp_path.iterdir()) == [source]
    assert source.read_bytes() == original


def test_scan_lifecycle_and_cached_preview(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check scan history, detail, proposal rendering and explicit cached export."""
    data_dir = tmp_path / "lake"
    pr_dir = tmp_path / "pr_bundle"
    tf_copy_dir = tmp_path / "infra"
    tf_copy_dir.mkdir()
    target_tf = tf_copy_dir / "main.tf"
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    target_tf.write_bytes(original)

    scan_resp = client.post(
        "/api/scans",
        json={
            "demo": True,
            "lookback_days": 14,
            "tf_dir": str(tf_copy_dir),
            "data_dir": str(data_dir),
            "output_dir": str(pr_dir),
        },
    )
    assert scan_resp.status_code == 200, scan_resp.text
    scan_data = scan_resp.json()
    scan_id = scan_data["scan_id"]
    assert len(scan_data["patches"]) == 8
    assert len(scan_data["offenders"]) == 10
    assert target_tf.read_bytes() == original
    assert scan_data["total_potential_savings_usd"] > 1200.0

    # Verify PR dry-run bundle artifacts were written
    assert (pr_dir / "patches.json").exists()
    assert (pr_dir / "remediation.patch").exists()
    assert (pr_dir / "PR_SUMMARY.md").exists()
    assert len(json.loads((pr_dir / "patches.json").read_text(encoding="utf-8"))) == 8

    # Verify list & detail endpoints
    list_resp = client.get("/api/scans", params={"data_dir": str(data_dir)})
    assert list_resp.status_code == 200
    assert any(row["scan_id"] == scan_id for row in list_resp.json()["scans"])

    detail_resp = client.get(f"/api/scans/{scan_id}", params={"data_dir": str(data_dir)})
    assert detail_resp.status_code == 200
    assert len(detail_resp.json()["patches"]) == 8

    missing_resp = client.get("/api/scans/scan-does-not-exist", params={"data_dir": str(data_dir)})
    assert missing_resp.status_code == 404

    scan = Mock(side_effect=AssertionError("Cache hit started another scan"))
    monkeypatch.setattr(server, "_execute_scan", scan)
    bundle = tmp_path / "preview"
    body = {
        "scan_id": scan_id,
        "demo": True,
        "tf_dir": str(tf_copy_dir),
        "data_dir": str(data_dir),
        "output_dir": str(bundle),
    }
    response = client.post("/api/patches/preview", json=body)
    assert response.status_code == 200, response.text
    assert response.json() == {
        "scan_id": scan_id,
        "patch_count": 8,
        "patches": scan_data["patches"],
    }
    assert json.loads((bundle / "patches.json").read_text()) == scan_data["patches"]
    assert "+removed {" in (bundle / "remediation.patch").read_text()
    assert "For review only" in (bundle / "PR_SUMMARY.md").read_text()
    patches = [TerraformPatch.model_validate(p) for p in response.json()["patches"]]
    rendered = TerraformPatchEngine(tf_copy_dir).preview_patched_files(patches)
    assert "removed" in hcl2.loads(rendered["infra/main.tf"])
    assert target_tf.read_bytes() == original

    failed = tmp_path / "failed"
    failed.mkdir()
    (failed / "PR_SUMMARY.md").symlink_to(target_tf)
    refused = client.post("/api/patches/preview", json={**body, "output_dir": str(failed)})
    assert refused.status_code == 422
    assert "links" in refused.json()["detail"]
    assert not (failed / "patches.json").exists()
    assert target_tf.read_bytes() == original
    scan.assert_not_called()


def test_api_demo_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Preview packaged Terraform, then preview against a renamed fixture copy."""
    monkeypatch.chdir(tmp_path)
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    response = client.post("/api/patches/preview", json={"demo": True, "data_dir": str(tmp_path)})
    assert response.status_code == 200
    assert response.json()["patch_count"] == 8
    assert server._REPORT_CACHE[response.json()["scan_id"]].account_mode == "demo"
    assert (SAMPLE_INFRA / "main.tf").read_bytes() == original

    copy = tmp_path / "renamed"
    copy.mkdir()
    source = copy / "main.tf"
    source.write_bytes(original)
    body = {"demo": True, "scan_id": response.json()["scan_id"], "tf_dir": str(copy)}
    preview = client.post("/api/patches/preview", json=body)
    assert preview.status_code == 200
    assert preview.json() == response.json()
    assert source.read_bytes() == original

    for invalid in (original + b"\nprivate_value = {", b"\xff"):
        source.write_bytes(invalid)
        error = client.post("/api/patches/preview", json={**body, "output_dir": "failed"})
        assert error.status_code == 422
        assert "private_value" not in error.text
        assert not (tmp_path / "failed").exists()
        assert source.read_bytes() == invalid
