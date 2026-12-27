"""FastAPI backend and dashboard integration tests for CloudReaper by InfraNerv."""

from __future__ import annotations

import json
from pathlib import Path

import hcl2
import pytest
from fastapi.testclient import TestClient

from cloudreaper.api.server import app
from cloudreaper.demo import SAMPLE_INFRA

client = TestClient(app)


def test_health_and_dashboard_html() -> None:
    """Verify /health probe and interactive dashboard HTML rendering."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "cloudreaper", "vendor": "InfraNerv"}

    page = client.get("/")
    assert page.status_code == 200
    assert "CloudReaper by InfraNerv" in page.text
    assert "runScan(true)" in page.text


def test_scan_lifecycle_and_patch_apply_endpoints(tmp_path: Path) -> None:
    """Verify POST /api/scans, GET /api/scans/{id}, 404 handling, and POST /api/patches/apply."""
    data_dir = tmp_path / "lake"
    pr_dir = tmp_path / "pr_bundle"
    tf_copy_dir = tmp_path / "infra"
    tf_copy_dir.mkdir()
    target_tf = tf_copy_dir / "main.tf"
    target_tf.write_text(
        (SAMPLE_INFRA / "main.tf").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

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

    # Apply patches in-place and confirm AST validity with python-hcl2
    apply_resp = client.post(
        "/api/patches/apply",
        json={
            "scan_id": scan_id,
            "demo": True,
            "tf_dir": str(tf_copy_dir),
            "data_dir": str(data_dir),
            "apply": True,
        },
    )
    assert apply_resp.status_code == 200, apply_resp.text
    apply_data = apply_resp.json()
    assert apply_data["applied"] is True
    assert apply_data["patch_count"] == 8
    parsed_hcl = hcl2.loads(target_tf.read_text(encoding="utf-8"))
    assert "removed" in parsed_hcl


def test_api_demo_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Preview packaged Terraform without permitting implicit writes to it."""
    monkeypatch.chdir(tmp_path)
    response = client.post("/api/scans", json={"demo": True, "data_dir": str(tmp_path)})
    assert response.status_code == 200
    assert response.json()["account_mode"] == "demo"
    assert len(response.json()["patches"]) == 8
    refused = client.post("/api/patches/apply", json={"demo": True, "apply": True})
    assert refused.status_code == 422
    assert "writable fixture copy" in refused.json()["detail"]

    copy = tmp_path / "renamed"
    copy.mkdir()
    (copy / "main.tf").write_bytes((SAMPLE_INFRA / "main.tf").read_bytes())
    preview = client.post(
        "/api/patches/apply",
        json={"demo": True, "scan_id": response.json()["scan_id"], "tf_dir": str(copy)},
    )
    assert preview.status_code == 200
    assert preview.json()["patch_count"] == 8
    assert preview.json()["applied_files"] == []
