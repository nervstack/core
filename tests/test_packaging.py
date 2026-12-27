"""Installed entry points, assets and offline demo defaults."""

from __future__ import annotations

import json
import os
import socket
from importlib.metadata import distribution
from pathlib import Path
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from nervstack import cli
from nervstack.api.server import app as api
from nervstack.cli import app
from nervstack.config import Settings
from nervstack.demo import SAMPLE_INFRA
from nervstack.policy import NervStackPolicy


def test_installed_entry_points() -> None:
    package = distribution("nervstack")
    (cli,) = package.entry_points.select(group="console_scripts", name="nervstack")
    assert cli.load() is app
    assert package.version == api.version
    assert package.metadata["License-Expression"] == "Apache-2.0"
    assert set(package.metadata.get_all("License-File", [])) == {"LICENSE", "NOTICE"}


def test_settings_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLOUDREAPER_DUCKDB_PATH", "data/old.duckdb")
    monkeypatch.setenv("NERVSTACK_MAX_CONCURRENCY", "3")
    Path(".env").write_text("NERVSTACK_MAX_WORKER_THREADS=4\n", encoding="utf-8")
    settings = Settings()
    assert (settings.max_concurrency, settings.max_worker_threads) == (3, 4)
    assert settings.data_dir == Path("data/nervstack")
    assert settings.duckdb_path == settings.data_dir / "nervstack.duckdb"
    assert settings.parquet_dir == settings.data_dir / "lake"


def test_workspace_policy_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    defaults = NervStackPolicy.load()
    assert defaults.excluded_tags["NervStackIgnore"] == defaults.excluded_tags["ReaperIgnore"]
    legacy = Path(".cloudreaper.yaml")
    original = "excluded_name_prefixes: [keep-]\n"
    legacy.write_text(original, encoding="utf-8")
    assert NervStackPolicy.load().excluded_name_prefixes == ["keep-"]
    runner = CliRunner()
    result = runner.invoke(app, ["policy-check", "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["excluded_name_prefixes"] == ["keep-"]
    Path(".nervstack.yaml").write_text("excluded_name_prefixes: [new-]\n", encoding="utf-8")
    assert NervStackPolicy.load().excluded_name_prefixes == ["new-"]
    assert NervStackPolicy.load(legacy).excluded_name_prefixes == ["keep-"]
    assert legacy.read_text(encoding="utf-8") == original


def test_demo_outside_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run with no usable AWS configuration, no network and a shadowing local HCL file."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AWS_PROFILE", "missing-demo-profile")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://example.invalid")
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)

    def deny_network(*args: object) -> None:
        pytest.fail("Synthetic demo attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", deny_network)
    shadow = tmp_path / "sample_infra" / "main.tf"
    shadow.parent.mkdir()
    shadow.write_text("invalid HCL {{{", encoding="utf-8")
    cache = tmp_path / "pricing_cache.json"
    cache.write_text("{}", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(app, ["scan", "--demo", "--data-dir", ".", "--output-dir", "bundle"])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "Synthetic demo" in result.output
    assert cache.read_text(encoding="utf-8") == "{}"
    assert os.environ["AWS_PROFILE"] == "missing-demo-profile"
    assert "AWS_ACCESS_KEY_ID" not in os.environ
    bundle = tmp_path / "bundle"
    assert "Synthetic demo" in (bundle / "PR_SUMMARY.md").read_text(encoding="utf-8")
    patches = json.loads((bundle / "patches.json").read_text(encoding="utf-8"))
    assert len(patches) == 8
    assert {Path(p["target_file"]) for p in patches} == {Path("sample_infra/main.tf")}
    assert (tmp_path / "nervstack.duckdb").is_file()
    assert list((tmp_path / "lake").rglob("*.parquet"))


def test_cli_rejects_apply_before_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    before = (SAMPLE_INFRA / "main.tf").read_bytes()
    unexpected = Mock(side_effect=AssertionError("No scan, storage or export expected"))
    for name in ("_build_settings", "_execute_scan", "FinOpsLakehouse", "_write_pr_bundle"):
        monkeypatch.setattr(cli, name, unexpected)

    runner = CliRunner()
    help_result = runner.invoke(app, ["patch", "--help"])
    assert help_result.exit_code == 0
    assert "Preview" in help_result.output and "--apply" not in help_result.output
    for options in ([], ["--tf-dir", ".", "--output-dir", "bundle"]):
        result = runner.invoke(app, ["patch", "--demo", "--apply", *options])
        assert result.exit_code == 2
        assert "--apply" in result.output
    unexpected.assert_not_called()
    assert not list(tmp_path.iterdir())
    assert (SAMPLE_INFRA / "main.tf").read_bytes() == before
