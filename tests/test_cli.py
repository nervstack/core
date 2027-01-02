"""CLI integration tests for NervStack."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from nervstack.cli import ExportError, _write_pr_bundle, app
from nervstack.demo import SAMPLE_INFRA
from nervstack.schemas import ScanReport

runner = CliRunner()


def test_cli_scan_report_patch_and_ddl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify demo scans, reports, proposal bundles and SQL text exports."""
    monkeypatch.chdir(tmp_path)
    data_dir = tmp_path / "lake_data"
    pr_dir = tmp_path / "pr_bundle"
    tf_copy_dir = tmp_path / "infra"
    tf_copy_dir.mkdir()
    source = tf_copy_dir / "main.tf"
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    source.write_bytes(original)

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
    assert "NervStack" in scan_res.output
    assert "Modeled cost of findings" in scan_res.output
    assert (pr_dir / "patches.json").exists()
    assert (pr_dir / "remediation.patch").exists()
    assert (pr_dir / "PR_SUMMARY.md").exists()

    patches_data = json.loads((pr_dir / "patches.json").read_text(encoding="utf-8"))
    assert patches_data == []
    assert "[protected]" in scan_res.output and "[insufficient]" in scan_res.output
    assert source.read_bytes() == original

    preview = runner.invoke(
        app, ["patch", "--demo", "--tf-dir", str(tf_copy_dir), "--output-dir", "preview"]
    )
    assert preview.exit_code == 0, preview.output
    assert "No eligible Terraform proposals" in preview.output
    bundle = tmp_path / "preview"
    assert json.loads((bundle / "patches.json").read_text()) == []
    assert not (bundle / "remediation.patch").read_bytes()
    summary = (bundle / "PR_SUMMARY.md").read_text()
    assert "Synthetic demo" in summary and "For review only" in summary
    assert "Savings are estimates" in summary
    assert source.read_bytes() == original

    report_res = runner.invoke(
        app,
        ["report", "--data-dir", str(data_dir), "--json"],
    )
    assert report_res.exit_code == 0, report_res.output
    report_payload = json.loads(report_res.output)
    assert len(report_payload["waste_by_service"]) > 0
    assert len(report_payload["top_offenders"]) == 10
    seasons = [r["seasonal_evidence"] for r in report_payload["top_offenders"]]
    assert sum(s["state"] == "possible_recurrence" for s in seasons) == 1
    assert "Weekly possible recurrence" in " ".join(scan_res.output.split())
    assert report_payload["selected_scan"]["telemetry_gaps"] == 0
    assert all(
        row["evidence_status"] and row["rationale"] for row in report_payload["top_offenders"]
    )
    assert report_payload["scan_trend"][0]["total_potential_savings_usd"] == 0
    assert report_payload["selected_scan"]["total_monthly_spend_usd"] == 1260.99
    printed = runner.invoke(app, ["report", "--data-dir", str(data_dir), "--limit", "1"])
    assert printed.exit_code == 0, printed.output
    assert "Seasonality" in printed.output or "complete cycles" in " ".join(printed.output.split())
    for text in (scan_res.output, printed.output, report_payload["cost_scope"], summary):
        assert "scan findings only" in text
        assert "attached gp3 volumes" in text and "AWS billing for total account spend" in text
        assert "Monthly Spend" not in text

    ddl_res = runner.invoke(
        app,
        ["export-ddl", "--bucket", "nervstack-finops-lake", "--database", "nervstack_finops"],
    )
    assert ddl_res.exit_code == 0, ddl_res.output
    assert "CREATE EXTERNAL TABLE IF NOT EXISTS" in ddl_res.output
    assert "nervstack-finops-lake" in ddl_res.output

    ddl_file = tmp_path / "sql" / "lake.sql"
    exported = runner.invoke(app, ["export-ddl", "--output", str(ddl_file)])
    assert exported.exit_code == 0
    assert "CREATE EXTERNAL TABLE IF NOT EXISTS" in ddl_file.read_text()


@pytest.mark.parametrize("alias", ["main.tf", "MAIN.TF.JSON", "vars.tfvars", "symlink", "hardlink"])
def test_ddl_rejects_terraform_destinations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, alias: str
) -> None:
    monkeypatch.chdir(tmp_path)
    destination = tmp_path / alias
    source = tmp_path / "source.tf" if alias in {"symlink", "hardlink"} else destination
    original = b"# original\r\n"
    source.write_bytes(original)
    if alias == "symlink":
        destination.symlink_to(source)
    elif alias == "hardlink":
        destination.hardlink_to(source)

    result = runner.invoke(app, ["export-ddl", "--output", str(destination)])
    assert result.exit_code == 1
    assert "export" in result.output.lower()
    assert source.read_bytes() == original
    assert destination.samefile(source)


@pytest.mark.parametrize("name", ["patches.json", "remediation.patch", "PR_SUMMARY.md"])
@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_bundle_preflights_every_member(tmp_path: Path, name: str, link: str) -> None:
    source = tmp_path / "main.tf"
    original = b"# unchanged\r\n"
    source.write_bytes(original)
    bundle = tmp_path / "bundle"
    bundle.mkdir(mode=0o700)
    alias = bundle / name
    if link == "symlink":
        alias.symlink_to(source)
    else:
        alias.hardlink_to(source)
    with pytest.raises(ExportError, match="links"):
        _write_pr_bundle(bundle, ScanReport(scan_id="scan-test"), [], {})
    assert source.read_bytes() == original
    assert list(bundle.iterdir()) == [alias]
    assert alias.samefile(source)


def test_existing_regular_bundle_can_be_refreshed(tmp_path: Path) -> None:
    report = ScanReport(scan_id="scan-test", account_mode="live")
    summary = tmp_path / "PR_SUMMARY.md"
    summary.write_text("old summary")
    _write_pr_bundle(tmp_path, report, [], {})
    content = summary.read_text()
    assert "For review only" in content and "Savings are estimates" in content
    assert "Synthetic demo" not in content
    assert json.loads((tmp_path / "patches.json").read_text()) == []
    assert (tmp_path / "remediation.patch").read_bytes() == b""


def test_bundle_rejects_source_path_and_staging_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = ScanReport(scan_id="scan-test")
    source = tmp_path / "main.tf"
    original = b"# original\r\n"
    source.write_bytes(original)
    with pytest.raises(ExportError, match="Terraform"):
        _write_pr_bundle(source, report, [], {})

    bundle = tmp_path / "bundle"
    bundle.mkdir(mode=0o700)
    prior = bundle / "patches.json"
    prior.write_bytes(b"[]")
    write = Path.write_text

    def fail_summary(path: Path, content: str, **kwargs: str) -> int:
        if path.name == "PR_SUMMARY.md":
            raise OSError("private path")
        return write(path, content, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_summary)
    with pytest.raises(ExportError, match="Cannot export") as error:
        _write_pr_bundle(bundle, report, [], {})
    assert "private path" not in str(error.value)
    assert list(bundle.iterdir()) == [prior]
    assert prior.read_bytes() == b"[]"
    assert source.read_bytes() == original


def test_live_workspace_must_be_explicit(tmp_path, monkeypatch):
    from nervstack.cli import _terraform_dir

    monkeypatch.chdir(tmp_path)
    Path("demo/sample_infra").mkdir(parents=True)
    assert _terraform_dir(None, False) is None
    assert _terraform_dir(None, True) == SAMPLE_INFRA


def test_duplicate_regions_rejected_before_collection(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from nervstack.demo import seed_moto

    monkeypatch.chdir(tmp_path)
    seed = Mock()
    monkeypatch.setattr(seed_moto, "synthetic_aws", seed)
    result = runner.invoke(app, ["scan", "--demo", "--regions", "us-east-1,us-east-1"])
    assert result.exit_code == 1 and "duplicates" in result.output
    seed.assert_not_called()
    assert not list(tmp_path.iterdir())
