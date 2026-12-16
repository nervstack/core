"""Unit and integration tests for the hybrid Holt-Winters + Isolation Forest detector."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import numpy as np
import pytest
from moto import mock_aws

from cloudreaper.config import Settings
from cloudreaper.ml.detector import WorkloadDetector
from cloudreaper.scanners.cloudwatch import CloudWatchMetricsFetcher
from cloudreaper.scanners.ec2_ebs import EC2EBSScanner
from cloudreaper.scanners.network_s3 import NetworkS3Scanner
from cloudreaper.scanners.rds import RDSScanner
from cloudreaper.schemas import (
    ActionType,
    MetricSeries,
    ResourceFinding,
    ResourceType,
    WorkloadPattern,
    utc_now,
)
from demo.seed_moto import configure_mock_aws_env, seed_aws_resources


def _build_series(
    resource_id: str,
    values: list[float],
    metric_name: str = "CPUUtilization",
    unit: str = "Percent",
) -> MetricSeries:
    """Create a chronologically aligned hourly MetricSeries ending now."""
    end = utc_now().replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=len(values) - 1)
    timestamps = [start + timedelta(hours=i) for i in range(len(values))]
    return MetricSeries(
        resource_id=resource_id,
        metric_name=metric_name,
        unit=unit,
        period_seconds=3600,
        timestamps=timestamps,
        values=values,
    )


def test_detector_end_to_end_moto_separates_zombies_from_sunday_batch() -> None:
    """Verify full scan -> CloudWatch -> ML pipeline protects sunday-billing-aggregator."""
    configure_mock_aws_env()

    async def _run() -> tuple[list[ResourceFinding], dict[str, object]]:
        with mock_aws():
            seeded = seed_aws_resources()
            cfg = Settings(demo_mode=True)
            ec2, rds, net = await asyncio.gather(
                EC2EBSScanner(settings=cfg).scan_all_regions(),
                RDSScanner(settings=cfg).scan_all_regions(),
                NetworkS3Scanner(settings=cfg).scan_all_regions(),
            )
            findings = [*ec2, *rds, *net]
            metrics = await CloudWatchMetricsFetcher(settings=cfg).fetch_for_findings(
                findings, lookback_days=14
            )
            updated, verdicts = WorkloadDetector().analyze_findings(findings, metrics)
            return updated, {
                "verdicts": {v.resource_id: v for v in verdicts},
                "seeded": seeded,
            }

    updated, ctx = asyncio.run(_run())
    verdicts = ctx["verdicts"]  # type: ignore[index]
    seeded = ctx["seeded"]  # type: ignore[index]

    # Periodic batch worker must NEVER be marked for termination
    batch_verdict = verdicts[seeded.batch_instance_id]  # type: ignore[attr-defined]
    assert batch_verdict.workload_pattern == WorkloadPattern.PERIODIC_BATCH
    assert batch_verdict.recommended_action == ActionType.SCHEDULE_STOP
    assert batch_verdict.weekly_autocorr >= 0.90

    # True zombies must be marked for termination
    for zombie_id in seeded.zombie_instance_ids:  # type: ignore[attr-defined]
        z_verdict = verdicts[zombie_id]
        assert z_verdict.workload_pattern == WorkloadPattern.ZOMBIE
        assert z_verdict.recommended_action == ActionType.TERMINATE

    total_savings = round(sum(f.estimated_monthly_savings_usd for f in updated), 2)
    assert total_savings == pytest.approx(1229.96, abs=0.05)


def test_detector_overprovisioned_healthy_and_short_series_fallbacks() -> None:
    """Verify rightsizing, healthy traffic, adaptive seasonal horizons, and missing metrics."""
    detector = WorkloadDetector()
    rng = np.random.default_rng(7)

    # 1. Over-provisioned EC2: steady ~12% CPU (p95 < 25%) -> RIGHTSIZE (50% savings)
    overprov_finding = ResourceFinding(
        resource_id="i-overprov-01",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-east-1",
        instance_type_or_tier="m5.2xlarge",
        monthly_cost_usd=200.0,
        estimated_monthly_savings_usd=0.0,
    )
    overprov_vals = np.clip(rng.normal(loc=12.0, scale=2.5, size=336), 4.0, 22.0).tolist()
    overprov_series = _build_series("i-overprov-01", overprov_vals)

    # 2. Healthy EC2: active ~55% CPU -> NO_ACTION ($0 savings)
    healthy_finding = ResourceFinding(
        resource_id="i-healthy-01",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-east-1",
        instance_type_or_tier="c6i.xlarge",
        monthly_cost_usd=124.10,
        estimated_monthly_savings_usd=0.0,
    )
    healthy_vals = np.clip(rng.normal(loc=55.0, scale=12.0, size=336), 20.0, 92.0).tolist()
    healthy_series = _build_series("i-healthy-01", healthy_vals)

    # 3. Young 72-hour instance (tests daily seasonal_periods=24 adaptive fallback)
    young_finding = ResourceFinding(
        resource_id="i-young-01",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-west-2",
        monthly_cost_usd=80.0,
        estimated_monthly_savings_usd=0.0,
    )
    young_vals = [0.4] * 72
    young_series = _build_series("i-young-01", young_vals)

    # 4. Missing telemetry -> UNKNOWN / NO_ACTION
    missing_finding = ResourceFinding(
        resource_id="i-missing-01",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-west-2",
        monthly_cost_usd=50.0,
        estimated_monthly_savings_usd=0.0,
    )

    updated, verdicts = detector.analyze_findings(
        [overprov_finding, healthy_finding, young_finding, missing_finding],
        {
            "i-overprov-01": overprov_series,
            "i-healthy-01": healthy_series,
            "i-young-01": young_series,
        },
    )

    by_id_verdict = {v.resource_id: v for v in verdicts}
    by_id_finding = {f.resource_id: f for f in updated}

    assert by_id_verdict["i-overprov-01"].workload_pattern == WorkloadPattern.OVER_PROVISIONED
    assert by_id_verdict["i-overprov-01"].recommended_action == ActionType.RIGHTSIZE
    assert by_id_finding["i-overprov-01"].estimated_monthly_savings_usd == 100.0

    assert by_id_verdict["i-healthy-01"].workload_pattern == WorkloadPattern.HEALTHY
    assert by_id_verdict["i-healthy-01"].recommended_action == ActionType.NO_ACTION
    assert by_id_finding["i-healthy-01"].estimated_monthly_savings_usd == 0.0

    assert by_id_verdict["i-young-01"].workload_pattern == WorkloadPattern.ZOMBIE
    assert by_id_verdict["i-young-01"].recommended_action == ActionType.TERMINATE

    assert by_id_verdict["i-missing-01"].workload_pattern == WorkloadPattern.UNKNOWN
    assert by_id_verdict["i-missing-01"].recommended_action == ActionType.NO_ACTION


def test_detector_zero_variance_series_produces_no_nans() -> None:
    """Verify flat 0.0 series never produce NaN autocorrelations or forecast peaks."""
    detector = WorkloadDetector()
    features = detector.extract_features([0.0] * 336, idle_threshold=0.05)

    assert features.weekly_autocorr == 0.0
    assert features.daily_autocorr == 0.0
    assert features.burst_ratio_p99_mean == 0.0
    assert features.forecast_peak_7d == 0.0
    assert features.anomaly_fraction == 0.0
    assert features.idle_streak_hours == 336
