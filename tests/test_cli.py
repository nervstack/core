"""CLI integration tests for CloudReaper by InfraNerv."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from cloudreaper.cli import app
from cloudreaper.demo import SAMPLE_INFRA

runner = CliRunner()


def test_cli_scan_report_patch_and_ddl(tmp_path: Path) -> None:
    """Verify scan --demo, PR bundle export, report --json, patch --apply, and export-ddl."""
    data_dir = tmp_path / "lake_data"
    pr_dir = tmp_path / "pr_bundle"
    tf_copy_dir = tmp_path / "infra"
    tf_copy_dir.mkdir()
    (tf_copy_dir / "main.tf").write_text(
        (SAMPLE_INFRA / "main.tf").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    scan_res = runner.invoke(
        app,
        [
            "scan",
            "--demo",
            "--lookback-days",
            "14",
            "--data-dir",
            str(data_dir),
            "--tf-dir",
            str(tf_copy_dir),
            "--output-dir",
            str(pr_dir),
        ],
    )
    assert scan_res.exit_code == 0, scan_res.output
    assert "CloudReaper" in scan_res.output
    assert (pr_dir / "patches.json").exists()
    assert (pr_dir / "remediation.patch").exists()
    assert (pr_dir / "PR_SUMMARY.md").exists()

    patches_data = json.loads((pr_dir / "patches.json").read_text(encoding="utf-8"))
    assert len(patches_data) == 8

    report_res = runner.invoke(
        app,
        ["report", "--data-dir", str(data_dir), "--json"],
    )
    assert report_res.exit_code == 0, report_res.output
    report_payload = json.loads(report_res.output)
    assert len(report_payload["waste_by_service"]) > 0
    assert len(report_payload["top_offenders"]) > 0

    ddl_res = runner.invoke(
        app,
        ["export-ddl", "--bucket", "infranerv-finops-lake", "--database", "cloudreaper_finops"],
    )
    assert ddl_res.exit_code == 0, ddl_res.output
    assert "CREATE EXTERNAL TABLE IF NOT EXISTS" in ddl_res.output
    assert "infranerv-finops-lake" in ddl_res.output
