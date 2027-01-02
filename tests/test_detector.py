"""Unit and integration tests for the hybrid Holt-Winters + Isolation Forest detector."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import numpy as np

from nervstack.config import Settings
from nervstack.demo.seed_moto import synthetic_aws
from nervstack.ml.detector import WorkloadDetector
from nervstack.scanners.cloudwatch import CloudWatchMetricsFetcher
from nervstack.scanners.ec2_ebs import EC2EBSScanner
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import (
    ActionType,
    MetricSeries,
    ResourceFinding,
    ResourceType,
    WorkloadPattern,
    utc_now,
)
from tests.test_evidence import with_secondaries


def _build_series(
    resource_id: str,
    values: list[float],
    metric_name: str = "CPUUtilization",
    unit: str = "Percent",
    region: str = "us-east-1",
) -> MetricSeries:
    """Create a chronologically aligned hourly MetricSeries ending now."""
    end = utc_now().replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=len(values))
    timestamps = [start + timedelta(hours=i) for i in range(len(values))]
    return MetricSeries(
        resource_id=resource_id,
        metric_name=metric_name,
        unit=unit,
        period_seconds=3600,
        requested_start=start,
        requested_end=end,
        collection_complete=True,
        region=region,
        timestamps=timestamps,
        values=values,
    )


def test_detector_end_to_end_moto_separates_zombies_from_sunday_batch() -> None:
    """Verify full scan -> CloudWatch -> ML pipeline protects sunday-billing-aggregator."""

    async def _run() -> tuple[list[ResourceFinding], dict[str, object]]:
        with synthetic_aws() as seeded:
            cfg = Settings(demo_mode=True)
            ec2, rds, net = await asyncio.gather(
                EC2EBSScanner(settings=cfg).scan_all_regions(),
                RDSScanner(settings=cfg).scan_all_regions(),
                NetworkS3Scanner(settings=cfg).scan_all_regions(),
            )
            findings = [*ec2, *rds, *net]
            metrics = await CloudWatchMetricsFetcher(settings=cfg).fetch_for_findings(
                findings, lookback_days=14, end_time=seeded.metric_end
            )
            updated, verdicts = WorkloadDetector().analyze_findings(
                findings, metrics, observation_time=seeded.metric_end
            )
            return updated, {
                "verdicts": {v.resource_id: v for v in verdicts},
                "seeded": seeded,
            }

    updated, ctx = asyncio.run(_run())
    verdicts = ctx["verdicts"]  # type: ignore[index]
    seeded = ctx["seeded"]  # type: ignore[index]

    # Periodic batch worker must NEVER be marked for termination
    batch_verdict = verdicts[seeded.batch_instance_id]  # type: ignore[attr-defined]
    assert batch_verdict.workload_pattern == WorkloadPattern.HEALTHY
    assert "Possible weekly recurrence on CPUUtilization" in batch_verdict.rationale
    assert batch_verdict.confidence_score == 0
    assert batch_verdict.recommended_action == ActionType.NO_ACTION
    assert batch_verdict.weekly_autocorr >= 0.90

    # Low CPU alone cannot authorize termination
    for zombie_id in seeded.zombie_instance_ids:  # type: ignore[attr-defined]
        z_verdict = verdicts[zombie_id]
        if zombie_id == seeded.zombie_instance_ids[0]:
            assert z_verdict.workload_pattern == WorkloadPattern.ZOMBIE
        else:
            assert z_verdict.workload_pattern == WorkloadPattern.HEALTHY
            assert "NetworkIn" in z_verdict.rationale
        assert z_verdict.recommended_action == ActionType.NO_ACTION

    total_savings = round(sum(f.estimated_monthly_savings_usd for f in updated), 2)
    assert total_savings == 0.0


def test_detector_active_and_short_series_fallbacks() -> None:
    """Verify low CPU cannot establish capacity, and young or missing metrics defer."""
    detector = WorkloadDetector()
    rng = np.random.default_rng(7)

    # 1. Low CPU EC2: steady ~12% CPU (p95 < 25%) is observational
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

    # 3. Young 72-hour instance cannot meet the minimum
    young_finding = ResourceFinding(
        resource_id="i-young-01",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-west-2",
        monthly_cost_usd=80.0,
        estimated_monthly_savings_usd=0.0,
    )
    young_vals = [0.4] * 72
    young_series = _build_series("i-young-01", young_vals, region=young_finding.region)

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
            "i-overprov-01": with_secondaries(overprov_finding, overprov_series),
            "i-healthy-01": with_secondaries(healthy_finding, healthy_series),
            "i-young-01": with_secondaries(young_finding, young_series),
        },
    )

    by_id_verdict = {v.resource_id: v for v in verdicts}
    by_id_finding = {f.resource_id: f for f in updated}

    assert by_id_verdict["i-overprov-01"].workload_pattern == WorkloadPattern.HEALTHY
    assert "capacity requirements remain unknown" in by_id_verdict["i-overprov-01"].rationale
    assert by_id_verdict["i-overprov-01"].recommended_action == ActionType.NO_ACTION
    assert by_id_finding["i-overprov-01"].estimated_monthly_savings_usd == 0.0

    assert by_id_verdict["i-healthy-01"].workload_pattern == WorkloadPattern.HEALTHY
    assert by_id_verdict["i-healthy-01"].recommended_action == ActionType.NO_ACTION
    assert by_id_finding["i-healthy-01"].estimated_monthly_savings_usd == 0.0

    assert by_id_verdict["i-young-01"].workload_pattern == WorkloadPattern.UNKNOWN
    assert by_id_verdict["i-young-01"].recommended_action == ActionType.NO_ACTION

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
