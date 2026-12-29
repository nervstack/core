"""Installed entry points, assets and offline demo defaults."""

from __future__ import annotations

import json
import os
import socket
from importlib.metadata import distribution
from pathlib import Path
from unittest.mock import Mock

import pytest
from rich.text import Text
from typer.testing import CliRunner

from nervstack import cli
from nervstack.api.server import app as api
from nervstack.cli import app
from nervstack.config import Settings, application_dir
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
    assert settings.data_dir == application_dir() and settings.data_dir.is_absolute()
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
    assert patches == []
    assert "Protected recovery snapshot" in (bundle / "PR_SUMMARY.md").read_text()
    assert (tmp_path / "nervstack.duckdb").is_file()
    assert list((tmp_path / "lake").rglob("*.parquet"))


def test_version_is_offline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    unexpected = Mock(side_effect=AssertionError("Version should not initialize a scan"))
    monkeypatch.setattr(cli.aws, "create_boto_client", unexpected)
    monkeypatch.setattr(cli.aws, "live_access", unexpected)
    for name in ("get_settings", "FinOpsLakehouse"):
        monkeypatch.setattr(cli, name, unexpected)
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"nervstack {distribution('nervstack').version}"
    unexpected.assert_not_called()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("color", [False, True])
def test_cli_rejects_apply_before_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, color: bool
) -> None:
    # Rich may style the two hyphens separately on CI. Check the visible option name.
    monkeypatch.delenv("NO_COLOR", raising=False)
    if color:
        monkeypatch.setenv("FORCE_COLOR", "1")
    else:
        monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.chdir(tmp_path)
    before = (SAMPLE_INFRA / "main.tf").read_bytes()
    unexpected = Mock(side_effect=AssertionError("No scan, storage or export expected"))
    for name in ("_build_settings", "_execute_scan", "FinOpsLakehouse", "_write_pr_bundle"):
        monkeypatch.setattr(cli, name, unexpected)

    runner = CliRunner()
    help_result = runner.invoke(app, ["patch", "--help"])
    assert help_result.exit_code == 0
    help_text = Text.from_ansi(help_result.output).plain
    assert "Preview" in help_text and "--apply" not in help_text
    for options in ([], ["--tf-dir", ".", "--output-dir", "bundle"]):
        result = runner.invoke(app, ["patch", "--demo", "--apply", *options])
        assert result.exit_code == 2
        assert "--apply" in Text.from_ansi(result.output).plain
    unexpected.assert_not_called()
    assert not list(tmp_path.iterdir())
    assert (SAMPLE_INFRA / "main.tf").read_bytes() == before


def test_release_manifest_and_runtime_dependencies():
    import tomllib

    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text())
    manifest = set(project["tool"]["hatch"]["build"]["only-include"])
    assets = {
        "src/nervstack/dashboard/index.html",
        "src/nervstack/dashboard/dashboard.css",
        "src/nervstack/dashboard/favicon.svg",
        "src/nervstack/dashboard/dashboard.js",
        "src/nervstack/demo/sample_infra/main.tf",
    }
    sources = {p.relative_to(root).as_posix() for p in (root / "src/nervstack").rglob("*.py")}
    assert manifest == sources | assets
    context = (root / ".dockerignore").read_text().splitlines()
    assert context[1] == "**"
    assert set(context[2:]) == {
        "!" + path
        for path in manifest
        | {
            "README.md",
            "pyproject.toml",
            "LICENSE",
            "NOTICE",
            "constraints/linux.txt",
        }
    }
    pins = {}
    for line in (root / "constraints/linux.txt").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        item = Requirement(line)
        if item.marker and not item.marker.evaluate():
            continue
        key = canonicalize_name(item.name)
        (spec,) = item.specifier
        assert key not in pins and spec.operator == "==" and "*" not in spec.version
        pins[key] = spec.version
    runtime = project["project"]["dependencies"]
    extras = project["project"]["optional-dependencies"]
    for dependency in (
        runtime + extras["dev"] + extras["release"] + project["build-system"]["requires"]
    ):
        requirement = Requirement(dependency)
        assert pins[canonicalize_name(requirement.name)] in requirement.specifier
    assert not {"pytest", "ruff", "pip-audit", "twine", "pygithub", "hatchling"} & {
        Requirement(d).name for d in runtime
    }


def test_checker_requires_clean_output_and_release_metadata(tmp_path):
    from tools.check_release import metadata, verify

    (tmp_path / "stale.whl").touch()
    with pytest.raises(ValueError, match="only one"):
        verify(tmp_path)
    with pytest.raises(ValueError, match="identity"):
        metadata(b"Name: other\nVersion: 0.1.0\n")
