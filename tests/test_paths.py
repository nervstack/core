"""Synthetic fixtures for the read-only workspace and private writable roots."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from typer.testing import CliRunner

from nervstack import cli
from nervstack.config import Settings
from nervstack.demo import SAMPLE_INFRA, seed_moto
from nervstack.iac import terraform_patcher as patcher
from nervstack.paths import PathError, atomic_file, read_text, writable
from nervstack.policy import NervStackPolicy
from nervstack.providers import aws as aws_provider
from nervstack.scanners.base import AsyncScanRunner, PricingCatalog
from nervstack.schemas import MetricSeries, ResourceFinding, ResourceType, ScanReport, utc_now
from nervstack.storage import lakehouse
from nervstack.storage.lakehouse import FinOpsLakehouse


def report() -> ScanReport:
    finding = ResourceFinding(
        resource_id="i-test",
        region="us-east-1",
        resource_type=ResourceType.EC2_INSTANCE,
        monthly_cost_usd=2,
        estimated_monthly_savings_usd=1,
    )
    return ScanReport(scan_id="scan-test", findings=[finding])


def test_settings_override_is_consistent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "private"
    monkeypatch.setenv("NERVSTACK_DATA_DIR", str(root))
    settings = Settings()
    assert settings.duckdb_path == root / "nervstack.duckdb"
    assert settings.parquet_dir == root / "lake"
    with FinOpsLakehouse(settings) as lake:
        assert lake._conn.execute(
            "SELECT current_setting('enable_external_access')"
        ).fetchone() == (False,)
        assert lake._conn.execute("SELECT current_setting('temp_directory')").fetchone() == ("",)
    for key, path in (
        ("duckdb_path", tmp_path / "elsewhere.duckdb"),
        ("duckdb_path", root / "state.tf"),
        ("duckdb_path", root / "lake" / "bad.duckdb"),
        ("parquet_dir", tmp_path / "other"),
        ("parquet_dir", root / "pricing_cache.json"),
        ("parquet_dir", root),
    ):
        with pytest.raises(PathError):
            FinOpsLakehouse(settings.model_copy(update={key: path}))


@pytest.mark.parametrize(
    "member",
    [
        "nervstack.duckdb",
        "nervstack.duckdb.wal",
        "nervstack.duckdb.tmp",
        "nervstack.duckdb.wal.tmp",
        "pricing_cache.json",
        "lake",
        "lake/findings",
        "lake/metrics",
    ],
)
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_storage_refuses_unsafe_files_before_connect(
    tmp_path: Path, member: str, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "terraform.tfstate"
    source.write_bytes(b"unchanged")
    path = tmp_path / member
    path.parent.mkdir(exist_ok=True)
    if kind == "symlink":
        path.symlink_to(source)
    else:
        path.hardlink_to(source)
    connect = Mock()
    monkeypatch.setattr(lakehouse.duckdb, "connect", connect)
    with pytest.raises(PathError):
        FinOpsLakehouse(Settings(data_dir=tmp_path))
    connect.assert_not_called()
    assert source.read_bytes() == b"unchanged" and source.samefile(path)


def test_failed_initialization_closes_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    connection = Mock()
    connection.execute.side_effect = RuntimeError("initialization failed")
    monkeypatch.setattr(lakehouse.duckdb, "connect", Mock(return_value=connection))
    with pytest.raises(RuntimeError):
        FinOpsLakehouse(Settings(data_dir=tmp_path))
    connection.close.assert_called_once()


@pytest.mark.parametrize("location", ["date", "region", "parquet", "hardlink", "metric"])
def test_partition_preflight(tmp_path: Path, location: str) -> None:
    source = tmp_path / "untouched"
    source.write_bytes(b"original")
    scan = report()
    metrics = MetricSeries(
        resource_id="i-test",
        metric_name="CPUUtilization",
        unit="Percent",
        timestamps=[utc_now()],
        values=[1],
    )
    with FinOpsLakehouse(Settings(data_dir=tmp_path)) as lake:
        lake.ingest_report(scan, {"i-test": metrics})
        day = lake.parquet_dir / "findings" / f"scan_date={scan.started_at.date()}"
        region = day / "region=us-east-1"
        output = region / "data_0.parquet"
        dest = {
            "date": day,
            "region": region,
            "parquet": output,
            "hardlink": output,
            "metric": lake.parquet_dir / "metrics" / "metric_name=CPUUtilization",
        }[location]
        dest.parent.mkdir(parents=True)
        if location == "hardlink":
            dest.hardlink_to(source)
        else:
            dest.symlink_to(source)
        with pytest.raises(PathError):
            lake.export_parquet_lake(scan.scan_id)
        if location == "metric":
            assert not output.exists()
        assert source.read_bytes() == b"original"


def test_untrusted_partition_values(tmp_path: Path) -> None:
    scan = report()
    with FinOpsLakehouse(Settings(data_dir=tmp_path)) as lake:
        scan.findings[0].region = "../other"
        with pytest.raises(PathError):
            lake.ingest_report(scan)
        scan.findings[0].region = "us-east-1"
        series = MetricSeries(
            resource_id="i-test",
            metric_name="wrong/name",
            unit="Percent",
            timestamps=[utc_now()],
            values=[1],
        )
        with pytest.raises(PathError):
            lake.ingest_report(scan, {"i-test": series})
        assert not lake.has_scan(scan.scan_id)


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_private_permissions_and_replacements(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "new" / "data")
    with FinOpsLakehouse(settings) as lake:
        scan = report()
        lake.ingest_report(scan)
        lake.export_parquet_lake(scan.scan_id)
        lake.export_parquet_lake(scan.scan_id)
        for path in settings.data_dir.rglob("*"):
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
    catalog = PricingCatalog(settings.data_dir / "pricing_cache.json", enable_live_api=False)
    catalog.get_hourly_rate(ResourceType.EC2_INSTANCE, "us-east-1", "t3.micro")
    cli._write_pr_bundle(tmp_path / "review", scan, [], {})
    for path in tmp_path.rglob("*"):
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
    root = tmp_path / "public"
    root.mkdir()
    root.chmod(0o755)
    with pytest.raises(PathError):
        FinOpsLakehouse(Settings(data_dir=root))
    assert stat.S_IMODE(root.stat().st_mode) == 0o755
    assert not list(root.iterdir())


def test_pricing_cache_does_not_follow_or_reuse_links(tmp_path: Path) -> None:
    source = tmp_path / "main.tf"
    source.write_text("unchanged")
    path = tmp_path / "prices.json"
    old_temp = path.with_suffix(".tmp")
    old_temp.symlink_to(source)
    catalog = PricingCatalog(path, enable_live_api=False)
    catalog.get_hourly_rate(ResourceType.EC2_INSTANCE, "us-east-1", "t3.micro")
    assert old_temp.is_symlink() and path.is_file()
    path.unlink()
    path.hardlink_to(source)
    with pytest.raises(PathError):
        catalog._persist_disk_cache()
    with pytest.raises(PathError):
        PricingCatalog(path, enable_live_api=False)
    path.unlink()
    path.symlink_to(source)
    with pytest.raises(PathError):
        PricingCatalog(path, enable_live_api=False)
    assert source.read_text() == "unchanged"


async def test_scanner_cannot_downgrade_path_errors() -> None:
    runner = AsyncScanRunner()
    try:
        with pytest.raises(PathError):
            await runner.gather_tolerant([("region", AsyncMock(side_effect=PathError())())])
        assert not runner.warnings
    finally:
        runner.shutdown()


def test_atomic_cleanup_on_cancellation(tmp_path: Path) -> None:
    dest = tmp_path / "text"
    dest.write_bytes(b"original")
    with pytest.raises(KeyboardInterrupt), atomic_file(dest) as stream:
        stream.write(b"partial")
        raise KeyboardInterrupt
    assert dest.read_bytes() == b"original" and list(tmp_path.iterdir()) == [dest]


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_policy_and_source_links(
    tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "unrelated"
    source.write_bytes(b"organization: test")
    for name in (".env", ".nervstack.yaml", "main.tf"):
        link = tmp_path / name
        if kind == "symlink":
            link.symlink_to(source)
        else:
            link.hardlink_to(source)
    with pytest.raises(PathError):
        NervStackPolicy.load()
    with pytest.raises(PathError):
        Settings()
    with pytest.raises(patcher.TerraformPreviewError):
        patcher.TerraformPatchEngine(tmp_path).index_workspace()
    with pytest.raises(PathError):
        read_text(source, 1)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires named pipes")
def test_special_files(tmp_path: Path) -> None:
    for name in (
        "source.tf",
        ".nervstack.yaml",
        "nervstack.duckdb",
        "pricing_cache.json",
        "out.sql",
    ):
        os.mkfifo(tmp_path / name)
    with pytest.raises(patcher.TerraformPreviewError):
        patcher.TerraformPatchEngine(tmp_path).index_workspace()
    with pytest.raises(PathError):
        NervStackPolicy.load(tmp_path / ".nervstack.yaml")
    with pytest.raises(PathError):
        FinOpsLakehouse(Settings(data_dir=tmp_path))
    with pytest.raises(PathError):
        PricingCatalog(tmp_path / "pricing_cache.json", enable_live_api=False)
    with pytest.raises(cli.ExportError):
        cli._export_text(tmp_path, {"out.sql": "test"})


def test_workspace_confinement_and_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "infra"
    root.mkdir()
    (root / "main.tf").write_text('resource "aws_instance" "test" {}')
    for name in (".terraform", ".git", ".venv", "node_modules", "terraform.tfstate.d"):
        child = root / name
        child.mkdir()
        (child / "unused.tf").write_bytes(b"\xff")
    for name in ("terraform.tfstate", "private.tfvars", "irrelevant.txt"):
        (root / name).write_bytes(b"\xff")
    engine = patcher.TerraformPatchEngine(root)
    assert len(engine.index_workspace()) == 1
    for name in (
        "infra/../main.tf",
        "other/main.tf",
        str(root / "main.tf"),
        "infra/terraform.tfstate",
        "infra/.terraform/unused.tf",
        "infra/private.tfvars",
    ):
        with pytest.raises(FileNotFoundError):
            engine.resolve_patch_file(name)
    with monkeypatch.context() as patch:
        patch.setattr(patcher, "_MAX_SOURCE", 4)
        with pytest.raises(patcher.TerraformPreviewError):
            engine.index_workspace()
    monkeypatch.setattr(patcher, "_MAX_ENTRIES", 2)
    with pytest.raises(patcher.TerraformPreviewError):
        engine.index_workspace()


def test_parent_links_and_protected_destinations(tmp_path: Path) -> None:
    parent = tmp_path / "alias"
    parent.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(patcher.TerraformPreviewError):
        patcher.TerraformPatchEngine(parent)
    with pytest.raises(PathError):
        FinOpsLakehouse(Settings(data_dir=parent / "db"))
    with pytest.raises(cli.ExportError):
        cli._write_pr_bundle(parent / "bundle", report(), [], {})
    with pytest.raises(PathError):
        NervStackPolicy.load(parent / "policy.yaml")
    for path in (
        SAMPLE_INFRA / "bundle",
        tmp_path / "test.tfstate.backup",
        tmp_path / ".terraform" / "output",
        tmp_path / "alias" / ".." / "db",
    ):
        with pytest.raises(PathError):
            writable(path)
    assert list(tmp_path.iterdir()) == [parent]


def test_overlap_and_invalid_policy_fail_before_aws(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    seed = Mock(side_effect=AssertionError("Unexpected scan"))
    monkeypatch.setattr(seed_moto, "synthetic_aws", seed)
    runner = CliRunner()
    Path("infra").mkdir()
    base = ["scan", "--demo", "--tf-dir", "infra"]
    for options in (
        ["--data-dir", "infra/data"],
        ["--data-dir", "."],
        ["--output-dir", "infra/bundle"],
        ["--output-dir", "."],
    ):
        assert runner.invoke(cli.app, [*base, *options]).exit_code == 1
    result = runner.invoke(
        cli.app, ["doctor", "--demo", "--tf-dir", "infra", "--data-dir", "infra"]
    )
    assert result.exit_code == 1
    assert not list(Path("infra").iterdir())
    policy = Path(".nervstack.yaml")
    policy.write_text("a: &a [1, 2]\nb: *a\n")
    assert runner.invoke(cli.app, base).exit_code == 1
    policy.write_bytes(b"x" * (256 * 1024 + 1))
    assert runner.invoke(cli.app, base).exit_code == 1
    seed.assert_not_called()
    assert not Path("data").exists()


@pytest.mark.parametrize(
    "content",
    [
        'excluded_tags: {Hold: ["yes"]}\nexcluded_tags: {}',
        'excluded_tags: {Hold: ["yes"], Hold: []}',
        "blast_radius: {max_patches_per_run: 1, max_patches_per_run: 25}",
        "protected_environment: [test]",
        "blast_radius: {max_patch_per_run: 1}",
        "blast_radius: {max_monthly_cost_usd_per_patch: .inf}",
        "blast_radius: {max_patches_per_run: true}",
        "organization: !!python/str arbitrary",
        "version: 2",
        "false",
        "[]",
    ],
)
def test_ambiguous_policy_fails_before_collection(content, monkeypatch):
    Path(".nervstack.yaml").write_text(content, encoding="utf-8")
    seed = Mock(side_effect=AssertionError("Unexpected scan"))
    monkeypatch.setattr(seed_moto, "synthetic_aws", seed)
    for command in (["policy-check", "--json"], ["scan", "--demo"]):
        result = CliRunner().invoke(cli.app, command)
        assert result.exit_code == 1
        assert "Invalid local policy configuration" in result.output
        assert content not in result.output
    seed.assert_not_called()
    assert not Path("xdg").exists()


def test_scan_id_uniqueness_with_a_frozen_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "utc_now", Mock(return_value=utc_now()))
    monkeypatch.setattr(seed_moto, "_seed_aws_resources", Mock())
    for scanner in (
        aws_provider.EC2EBSScanner,
        aws_provider.NetworkS3Scanner,
        aws_provider.RDSScanner,
    ):
        monkeypatch.setattr(scanner, "scan_all_regions", AsyncMock(return_value=[]))
    settings = Settings(demo_mode=True, data_dir=tmp_path)
    first = cli._run_cli_scan(settings, None, None)
    second = cli._run_cli_scan(settings, None, None)
    assert first.scan_id != second.scan_id
    with FinOpsLakehouse(settings) as lake:
        assert lake.has_scan(first.scan_id) and lake.has_scan(second.scan_id)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_bundle_rejects_shared_directory(tmp_path):
    public = tmp_path / "shared"
    public.mkdir()
    public.chmod(0o755)
    with pytest.raises(cli.ExportError, match="private"):
        cli._write_pr_bundle(public, report(), [], {})
    assert not list(public.iterdir())
