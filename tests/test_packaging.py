"""Installed entry points, assets and offline demo defaults."""

from __future__ import annotations

import json
import os
import socket
from importlib.metadata import distribution
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cloudreaper.api.server import app as api
from cloudreaper.cli import app
from cloudreaper.demo import SAMPLE_INFRA


def test_installed_entry_points() -> None:
    package = distribution("cloudreaper")
    (cli,) = package.entry_points.select(group="console_scripts", name="cloudreaper")
    assert cli.load() is app
    assert package.version == api.version
    assert package.metadata["License-Expression"] == "Apache-2.0"
    assert set(package.metadata.get_all("License-File", [])) == {"LICENSE", "NOTICE"}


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
    assert (tmp_path / "cloudreaper.duckdb").is_file()
    assert list((tmp_path / "lake").rglob("*.parquet"))


def test_cli_rejects_writes_to_bundled_fixture() -> None:
    before = (SAMPLE_INFRA / "main.tf").read_bytes()
    result = CliRunner().invoke(app, ["patch", "--demo", "--apply"])
    assert result.exit_code == 2
    assert "writable copy" in result.output
    assert (SAMPLE_INFRA / "main.tf").read_bytes() == before
