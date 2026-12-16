"""Unit and integration tests for the DuckDB and Hive-partitioned Parquet lakehouse."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import duckdb
import pytest
from moto import mock_aws

from cloudreaper.config import Settings
from cloudreaper.scanners.cloudwatch import CloudWatchMetricsFetcher
from cloudreaper.scanners.ec2_ebs import EC2EBSScanner
from cloudreaper.scanners.network_s3 import NetworkS3Scanner
from cloudreaper.scanners.rds import RDSScanner
from cloudreaper.schemas import (
    ActionType,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    ScanReport,
    WorkloadPattern,
    utc_now,
)
from cloudreaper.storage.lakehouse import FinOpsLakehouse
from demo.seed_moto import SeededEnvironment, configure_mock_aws_env, seed_aws_resources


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
    configure_mock_aws_env()
    with mock_aws():
        yield seed_aws_resources()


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
            findings, lookback_days=14
        )
        return findings, metrics  # type: ignore[return-value]

    findings, metrics = asyncio.run(_collect())
    started = utc_now()
    initial_report = ScanReport(
        scan_id="scan-2026-12-16-01",
        regions=lake_settings.aws_regions,
        started_at=started,
        completed_at=utc_now(),
        findings=findings,
    )

    with FinOpsLakehouse(settings=lake_settings) as lake:
        first_counts = lake.ingest_report(initial_report, metrics)  # type: ignore[arg-type]
        assert first_counts == {"findings": 10, "verdicts": 0, "metrics": 1680}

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
        assert second_counts == {"findings": 10, "verdicts": 2, "metrics": 1680}

        # Confirm service aggregation did not double-count resources
        summary = lake.get_waste_summary_by_service("scan-2026-12-16-01")
        total_resources = sum(row["resource_count"] for row in summary)
        assert total_resources == 10

        # Confirm top offenders left-joins ML verdicts
        offenders = lake.get_top_offenders("scan-2026-12-16-01", limit=10)
        by_id = {row["resource_id"]: row for row in offenders}
        assert by_id[zombie_id]["workload_pattern"] == "zombie"
        assert by_id[zombie_id]["recommended_action"] == "terminate"
        assert by_id[batch_id]["workload_pattern"] == "periodic_batch"
        assert by_id[batch_id]["recommended_action"] == "schedule_stop"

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

        ddl = lake.generate_athena_ddl(s3_bucket="infranerv-finops-lake")
        assert "PARTITIONED BY (scan_date STRING, region STRING)" in ddl
        assert "s3://infranerv-finops-lake/findings/" in ddl
        assert "MSCK REPAIR TABLE cloudreaper_finops.findings;" in ddl
