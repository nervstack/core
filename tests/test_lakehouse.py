"""Unit and integration tests for the DuckDB and Hive-partitioned Parquet lakehouse."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import duckdb
import pytest

from nervstack.config import Settings
from nervstack.demo.seed_moto import SeededEnvironment, synthetic_aws
from nervstack.scanners.cloudwatch import CloudWatchMetricsFetcher
from nervstack.scanners.ec2_ebs import EC2EBSScanner
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import (
    ActionType,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    ScanReport,
    WorkloadPattern,
    utc_now,
)
from nervstack.storage.lakehouse import FinOpsLakehouse


@pytest.fixture
def lake_settings(tmp_path: Path) -> Settings:
    """Provide isolated Settings backed by a temporary DuckDB and Parquet lake."""
    return Settings(
        demo_mode=True,
        aws_regions=["us-east-1", "us-west-2"],
        data_dir=tmp_path,
        duckdb_path=tmp_path / "finops.duckdb",
        parquet_dir=tmp_path / "lake",
    )


@pytest.fixture
def seeded_aws() -> Iterator[SeededEnvironment]:
    """Spin up an isolated multi-region moto AWS environment per test."""
    with synthetic_aws() as env:
        yield env


def test_lakehouse_idempotent_upsert_and_verdict_join(
    seeded_aws: SeededEnvironment,
    lake_settings: Settings,
) -> None:
    """Verify idempotent PyArrow upserts, ML verdict joins, and metric retrieval."""

    async def _collect() -> tuple[list[ResourceFinding], dict[str, object]]:
        ec2, rds, net = await asyncio.gather(
            EC2EBSScanner(settings=lake_settings).scan_all_regions(),
            RDSScanner(settings=lake_settings).scan_all_regions(),
            NetworkS3Scanner(settings=lake_settings).scan_all_regions(),
        )
        findings = [*ec2, *rds, *net]
        metrics = await CloudWatchMetricsFetcher(settings=lake_settings).fetch_for_findings(
            findings, lookback_days=14, end_time=seeded_aws.metric_end
        )
        return findings, metrics  # type: ignore[return-value]

    findings, metrics = asyncio.run(_collect())
    started = utc_now()
    assert seeded_aws.total_metric_points_published == 17 * 336
    initial_report = ScanReport(
        scan_id="scan-2026-12-16-01",
        regions=lake_settings.aws_regions,
        started_at=started,
        completed_at=utc_now(),
        findings=findings,
    )

    with FinOpsLakehouse(settings=lake_settings) as lake:
        first_counts = lake.ingest_report(initial_report, metrics)  # type: ignore[arg-type]
        assert first_counts == {
            "findings": 10,
            "verdicts": 0,
            "metrics": seeded_aws.total_metric_points_published,
        }

        # Attach ML verdicts and re-ingest the same scan_id to verify idempotency
        zombie_id = seeded_aws.zombie_instance_ids[0]
        batch_id = seeded_aws.batch_instance_id
        updated_findings = [
            f.model_copy(update={"estimated_monthly_savings_usd": f.monthly_cost_usd})
            if f.resource_id == zombie_id
            else f
            for f in findings
        ]
        verdicts = [
            MLVerdict(
                resource_id=zombie_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.TERMINATE,
                confidence_score=0.97,
                weekly_autocorr=0.04,
                burst_ratio_p99_mean=1.4,
                idle_streak_hours=336,
                rationale="Sustained sub-2% CPU over 14 days with zero weekly periodicity.",
            ),
            MLVerdict(
                resource_id=batch_id,
                workload_pattern=WorkloadPattern.PERIODIC_BATCH,
                recommended_action=ActionType.SCHEDULE_STOP,
                confidence_score=0.94,
                weekly_autocorr=0.89,
                burst_ratio_p99_mean=22.5,
                idle_streak_hours=160,
                rationale="Weekly Sunday batch spike detected; termination blocked.",
            ),
        ]
        enriched_report = ScanReport(
            scan_id="scan-2026-12-16-01",
            regions=lake_settings.aws_regions,
            started_at=started,
            completed_at=utc_now(),
            findings=updated_findings,
            verdicts=verdicts,
        )
        second_counts = lake.ingest_report(enriched_report, metrics)  # type: ignore[arg-type]
        assert second_counts == {
            "findings": 10,
            "verdicts": 2,
            "metrics": seeded_aws.total_metric_points_published,
        }

        # Confirm service aggregation did not double-count resources
        summary = lake.get_waste_summary_by_service("scan-2026-12-16-01")
        total_resources = sum(row["resource_count"] for row in summary)
        assert total_resources == 10

        # Confirm top offenders left-joins ML verdicts
        offenders = lake.get_top_offenders("scan-2026-12-16-01", limit=10)
        by_id = {row["resource_id"]: row for row in offenders}
        assert by_id[zombie_id]["workload_pattern"] == "zombie"
        assert by_id[zombie_id]["recommended_action"] == "no_action"
        assert by_id[batch_id]["workload_pattern"] == "periodic_batch"
        assert by_id[batch_id]["seasonal_evidence"]["state"] == "unverified"
        assert by_id[batch_id]["recommended_action"] == "no_action"
        assert all(row["estimated_monthly_savings_usd"] == 0 for row in offenders)

        # Confirm metric series query returns ascending timestamps
        series = lake.get_metric_series_for_resource(batch_id, "scan-2026-12-16-01")
        assert series is not None
        assert len(series["values"]) == 336
        assert max(series["values"]) > 80.0


def test_lakehouse_hive_parquet_partitioning_roundtrip(lake_settings: Settings) -> None:
    """Verify ZSTD Hive-partitioned Parquet export can be queried with partition pruning."""
    now = utc_now()
    findings = [
        ResourceFinding(
            resource_id="i-east-1",
            resource_type=ResourceType.EC2_INSTANCE,
            cloud_provider="aws",
            region="us-east-1",
            monthly_cost_usd=100.0,
            estimated_monthly_savings_usd=100.0,
            discovered_at=now,
        ),
        ResourceFinding(
            resource_id="i-west-2",
            resource_type=ResourceType.EC2_INSTANCE,
            cloud_provider="aws",
            region="us-west-2",
            monthly_cost_usd=200.0,
            estimated_monthly_savings_usd=200.0,
            discovered_at=now,
        ),
    ]
    report = ScanReport(
        scan_id="parquet-roundtrip-01",
        regions=["us-east-1", "us-west-2"],
        started_at=now,
        completed_at=now,
        findings=findings,
    )

    with FinOpsLakehouse(settings=lake_settings) as lake:
        lake.ingest_report(report)
        paths = lake.export_parquet_lake("parquet-roundtrip-01")

    glob_pattern = str(paths["findings"] / "**" / "*.parquet")
    reader = duckdb.connect(":memory:")
    try:
        rows = reader.execute(
            f"""
            SELECT region, cloud_provider, COUNT(*), SUM(monthly_cost_usd)
            FROM read_parquet('{glob_pattern}', hive_partitioning=true)
            GROUP BY region, cloud_provider
            ORDER BY region ASC
            """  # noqa: S608
        ).fetchall()
    finally:
        reader.close()

    assert rows == [
        ("us-east-1", "aws", 1, 100.0),
        ("us-west-2", "aws", 1, 200.0),
    ]


def test_lakehouse_scan_trend_validation_and_athena_ddl(lake_settings: Settings) -> None:
    """Verify chronological scan trends, scan_id injection guard, and Athena DDL generation."""
    t1 = utc_now() - timedelta(days=1)
    t2 = utc_now()
    r1 = ScanReport(scan_id="scan-day-1", started_at=t1, completed_at=t1, findings=[])
    r2 = ScanReport(scan_id="scan-day-2", started_at=t2, completed_at=t2, findings=[])

    with FinOpsLakehouse(settings=lake_settings) as lake:
        lake.ingest_report(r1)
        lake.ingest_report(r2)

        trend = lake.get_scan_trend(limit=10)
        assert [row["scan_id"] for row in trend] == ["scan-day-1", "scan-day-2"]

        with pytest.raises(ValueError, match="Invalid scan_id"):
            lake.get_waste_summary_by_service("scan-01'; DROP TABLE scans;--")

        ddl = lake.generate_athena_ddl(s3_bucket="nervstack-finops-lake")
        assert "PARTITIONED BY (scan_date STRING, region STRING)" in ddl
        assert "s3://nervstack-finops-lake/findings/" in ddl
        assert "MSCK REPAIR TABLE nervstack_finops.findings;" in ddl


def test_legacy_rows_preserved_but_ineligible_in_reports_and_exports(lake_settings):
    scan = ScanReport(
        scan_id="prior",
        findings=[
            ResourceFinding(
                resource_id="snap-old",
                resource_type="ebs_snapshot",
                region="us-east-1",
                monthly_cost_usd=5,
                estimated_monthly_savings_usd=5,
            ),
        ],
    )
    with FinOpsLakehouse(lake_settings) as lake:
        lake.ingest_report(scan)
    with duckdb.connect(str(lake_settings.duckdb_path)) as db:
        db.execute("ALTER TABLE verdicts DROP COLUMN evidence_status")
        db.execute("""
            INSERT INTO verdicts VALUES (
                'prior','snap-old','zombie','delete',1,0,0,0,'Old deletion rationale'
            );
            UPDATE scans SET total_potential_savings_usd = 5;
            UPDATE findings SET estimated_monthly_savings_usd = 5;
            INSERT INTO terraform_patches VALUES (
                'prior','snap-old','old.tf','aws_ebs_snapshot.old',1,3,'delete',
                'original','obsolete','obsolete',5,'high','[]'
            )
        """)
    with FinOpsLakehouse(lake_settings) as lake:
        assert lake.get_scan_trend()[0]["unverified_count"] == 1
        assert lake.get_scan_trend()[0]["total_potential_savings_usd"] == 0
        assert lake.get_waste_summary_by_service()[0]["potential_savings_usd"] == 0
        assert lake.get_patches_for_scan() == []
        (row,) = lake.get_top_offenders()
        assert row["monthly_cost_usd"] == 5 and row["estimated_monthly_savings_usd"] == 0
        assert row["recommended_action"] == "no_action" and row["evidence_status"] == "unverified"
        assert "Historical" in row["rationale"]
        assert lake._conn.execute("SELECT recommended_action FROM verdicts").fetchone() == (
            "delete",
        )
        assert lake._conn.execute("SELECT COUNT(*) FROM terraform_patches").fetchone() == (1,)
        roots = lake.export_parquet_lake("prior")
        file = next(roots["findings"].rglob("*.parquet"))
        assert duckdb.sql(
            "SELECT estimated_monthly_savings_usd, recommended_action, evidence_status "
            "FROM read_parquet(?)",
            params=[str(file)],
        ).fetchall() == [(0, "no_action", "unverified")]


def test_reingestion_replaces_all_rows_and_rolls_back(lake_settings, gp2_volume):
    from nervstack.demo.seed_moto import build_hourly_series
    from nervstack.ml.detector import WorkloadDetector

    cpu = ResourceFinding(
        resource_id="i-cpu",
        resource_type="ec2_instance",
        region="us-east-1",
        monthly_cost_usd=10,
        estimated_monthly_savings_usd=0,
    )
    series = build_hourly_series("i-cpu", "CPUUtilization", "Percent", 720, "zero")
    metrics = {"i-cpu": series}
    rows, verdicts = WorkloadDetector().analyze_findings(
        [cpu, gp2_volume], metrics, observation_time=series.requested_end
    )
    original = ScanReport(scan_id="replace", findings=rows, verdicts=verdicts)
    replacement = original.model_copy(update={"findings": [cpu], "verdicts": []})
    with FinOpsLakehouse(lake_settings) as lake:
        lake.ingest_report(original, metrics)
        lake.ingest_report(original.model_copy(update={"scan_id": "other"}), metrics)
        # Duplicate timestamps fail during the last insert, after the old rows were deleted.
        invalid = series.model_copy(update={"timestamps": [series.timestamps[0]] * 720})
        with pytest.raises(duckdb.ConstraintException):
            lake.ingest_report(replacement, {"i-cpu": invalid})
        assert len(lake.get_top_offenders("replace")) == 2
        assert len(lake.get_metric_series_for_resource("i-cpu", "replace")["values"]) == 720
        assert lake.get_top_offenders("replace")[0]["estimated_monthly_savings_usd"] == 1.88
        with pytest.raises(ValueError, match="account mode"):
            lake.ingest_report(replacement.model_copy(update={"account_mode": "live"}))
        lake.ingest_report(replacement)
        (remaining,) = lake.get_top_offenders("replace")
        assert remaining["evidence_status"] == "unverified"
        assert remaining["estimated_monthly_savings_usd"] == 0
        assert lake.get_metric_series_for_resource("i-cpu", "replace") is None
        assert len(lake.get_top_offenders("other")) == 2
        assert len(lake.get_metric_series_for_resource("i-cpu", "other")["values"]) == 720


def test_ambiguous_metric_identity_never_merges(lake_settings):
    from nervstack.demo.seed_moto import build_hourly_series

    cpu = ResourceFinding(
        resource_id="i-shared",
        resource_type="ec2_instance",
        region="us-east-1",
        monthly_cost_usd=1,
        estimated_monthly_savings_usd=0,
    )
    other = cpu.model_copy(update={"region": "us-west-2"})
    scan = ScanReport(scan_id="identity", findings=[cpu, other])
    series = build_hourly_series("i-shared", "CPUUtilization", "Percent", 720, "zero")
    with FinOpsLakehouse(lake_settings) as lake:
        with pytest.raises(ValueError, match="Ambiguous"):
            lake.ingest_report(scan)
        scan.findings = [other]
        for key in ("i-shared", "i-unknown"):
            with pytest.raises(ValueError, match="identity"):
                lake.ingest_report(scan, {key: series})
        assert lake.get_scan_trend() == []


def test_metric_batches_are_bounded_and_roundtrip(lake_settings):
    from nervstack.demo.seed_moto import build_hourly_series

    series = build_hourly_series("i-base", "CPUUtilization", "Percent", 720, "zero")
    metrics = {f"i-{i}": series.model_copy(update={"resource_id": f"i-{i}"}) for i in range(100)}
    report = ScanReport(
        scan_id="large",
        findings=[
            ResourceFinding(
                resource_id=k,
                resource_type="ec2_instance",
                region="us-east-1",
                monthly_cost_usd=1,
                estimated_monthly_savings_usd=0,
            )
            for k in metrics
        ],
    )
    with FinOpsLakehouse(lake_settings) as lake:
        assert [len(b) for b in lake._metric_batches("large", metrics)] == [720] * 100
        assert lake.ingest_report(report, metrics)["metrics"] == 72000
        roots = lake.export_parquet_lake("large")
        import pyarrow.parquet as pq

        parquet = pq.ParquetFile(next(roots["metrics"].rglob("*.parquet")))
        assert parquet.metadata.num_rows == 72000
        assert parquet.metadata.num_row_groups >= 2
        assert len(lake.get_metric_series_for_resource("i-99")["values"]) == 720


@pytest.mark.parametrize("other_export", [False, True])
def test_dropped_parquet_partitions_after_reopen_and_retry(
    lake_settings, other_export, monkeypatch
):
    import pyarrow.parquet as pq

    from nervstack.demo.seed_moto import build_hourly_series

    series = build_hourly_series("i-original", "CPUUtilization", "Percent", 168, "zero")
    cpu = ResourceFinding(
        resource_id="i-original",
        resource_type="ec2_instance",
        region="us-east-1",
        monthly_cost_usd=10,
        estimated_monthly_savings_usd=0,
    )
    original = ScanReport(scan_id="replace", findings=[cpu])
    metrics = {cpu.resource_id: series}
    with FinOpsLakehouse(lake_settings) as lake:
        lake.ingest_report(original, metrics)
        roots = lake.export_parquet_lake("replace")
        if other_export:
            lake.ingest_report(original.model_copy(update={"scan_id": "other"}), metrics)
            lake.export_parquet_lake("other")
        lake.ingest_report(original.model_copy(update={"findings": []}))
        paths = [next(root.rglob("*.parquet")) for root in roots.values()]
        before = [p.read_bytes() for p in paths]
        if not other_export:
            with monkeypatch.context() as patch:

                def interrupted(*args, **kwargs):
                    raise OSError("interrupted")

                patch.setattr(pq, "ParquetWriter", interrupted)
                with pytest.raises(OSError, match="interrupted"):
                    lake.export_parquet_lake("replace")
            assert [p.read_bytes() for p in paths] == before
    with FinOpsLakehouse(lake_settings) as lake:
        lake.export_parquet_lake("replace")
        if other_export:
            assert [p.read_bytes() for p in paths] == before
        else:
            assert all(pq.read_metadata(path).num_rows == 0 for path in paths)
        assert lake._conn.execute("SELECT count(*) FROM replaced_partitions").fetchone() == (0,)
