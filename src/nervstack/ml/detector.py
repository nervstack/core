"""Hybrid time-series seasonality, Holt-Winters forecasting, and Isolation Forest detector."""

from __future__ import annotations

import math
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

import numpy as np
from sklearn.ensemble import IsolationForest
from statsmodels.tools.sm_exceptions import ConvergenceWarning
from statsmodels.tsa.holtwinters import ExponentialSmoothing

from nervstack.policy import actionable_savings, gp3_savings, protection_reason
from nervstack.schemas import (
    ActionType,
    EvidenceStatus,
    MetricSeries,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    WorkloadPattern,
    utc_now,
)
from nervstack.telemetry import QUALITY_KEY, Quality, State, assess

HOURS_PER_DAY = 24
HOURS_PER_WEEK = 168

# EC2 CPU utilization thresholds (percent)
EC2_ZOMBIE_MEAN_MAX = 2.5
EC2_ZOMBIE_P95_MAX = 5.0
EC2_ZOMBIE_IDLE_STREAK_MIN = 168
EC2_BATCH_IDLE_STREAK_MIN = 48
EC2_BATCH_SPIKE_P95_MIN = 20.0
EC2_BATCH_BURST_RATIO_MIN = 8.0
EC2_OVERPROV_P95_MAX = 25.0
PERIODIC_AUTOCORR_MIN = 0.45


@dataclass(frozen=True)
class SignalFeatures:
    """Extracted statistical, spectral, and anomaly features for one MetricSeries."""

    sample_count: int
    mean: float
    p95: float
    p99: float
    max_val: float
    burst_ratio_p99_mean: float
    idle_streak_hours: int
    daily_autocorr: float
    weekly_autocorr: float
    forecast_peak_7d: float
    anomaly_fraction: float


class WorkloadDetector:
    """Classifies cloud resource utilization using Holt-Winters + Isolation Forest."""

    def __init__(self, random_state: int = 42) -> None:
        self.random_state = random_state

    def analyze_findings(
        self,
        findings: Sequence[ResourceFinding],
        metrics_map: Mapping[str, MetricSeries],
        *,
        observation_time: datetime | None = None,
        lookback_days: int | None = None,
    ) -> tuple[list[ResourceFinding], list[MLVerdict]]:
        """Classify observations separately from eligibility for an action."""
        anchor = observation_time if observation_time is not None else utc_now()

        # Only reuse pure calculations on identical, independently validated inputs.
        # Never retain evidence or model outputs between scans.
        @lru_cache(maxsize=64)
        def features(region: str, values: tuple[float, ...], threshold: float) -> SignalFeatures:
            return self.extract_features(values, threshold)

        updated = []
        verdicts = []
        for finding in findings:
            series = metrics_map.get(finding.resource_id)
            quality = assess(finding, series, anchor, lookback_days)
            verdict = self._classify(finding, series, quality, features)
            verdicts.append(verdict)
            metadata = finding.metadata.copy()
            metadata.pop("telemetry", None)
            metadata[QUALITY_KEY] = quality.projection()
            if series is not None and (
                quality.valid is not None or quality.state == State.UNAVAILABLE
            ):
                metadata["telemetry"] = {
                    "resource_id": finding.resource_id,
                    "region": finding.region,
                    "metric_name": quality.metric_name,
                    "unit": quality.unit,
                    "period_seconds": quality.period_seconds,
                    "requested_start": metadata[QUALITY_KEY]["requested_start"],
                    "requested_end": metadata[QUALITY_KEY]["requested_end"],
                    "collection_complete": series.collection_complete,
                    "collection_issue": quality.issue() if series.collection_issue else None,
                    "sample_count": len(series.timestamps),
                }
            updated.append(
                finding.model_copy(
                    update={
                        "estimated_monthly_savings_usd": actionable_savings(finding, verdict),
                        "metadata": metadata,
                    }
                )
            )
        return updated, verdicts

    def classify_resource(
        self,
        finding: ResourceFinding,
        series: MetricSeries | None,
        *,
        observation_time: datetime | None = None,
        lookback_days: int | None = None,
        _features=None,
    ) -> MLVerdict:
        """Check collection integrity before running hourly statistical models."""
        quality = assess(
            finding,
            series,
            observation_time if observation_time is not None else utc_now(),
            lookback_days,
        )
        return self._classify(finding, series, quality, _features)

    def _classify(
        self, finding: ResourceFinding, series: MetricSeries | None, quality: Quality, _features
    ) -> MLVerdict:
        kind = finding.resource_type
        protection = protection_reason(finding)
        if kind not in {
            ResourceType.EC2_INSTANCE,
            ResourceType.RDS_INSTANCE,
            ResourceType.NAT_GATEWAY,
        }:
            if protection:
                return self._defer(finding, protection, EvidenceStatus.PROTECTED)
            return self._classify_structural_resource(finding)

        issue = quality.issue()
        if issue or series is None:
            verdict = self._defer(finding, issue or "Missing telemetry.")
        else:
            classify, threshold = {
                ResourceType.EC2_INSTANCE: (self._classify_ec2, EC2_ZOMBIE_MEAN_MAX),
                ResourceType.RDS_INSTANCE: (self._classify_rds, 0.05),
                ResourceType.NAT_GATEWAY: (self._classify_nat_gateway, 1.0),
            }[kind]
            features = (
                _features(finding.region, tuple(series.values), threshold)
                if _features
                else self.extract_features(series.values, threshold)
            )
            verdict = classify(finding, features)
        if kind == ResourceType.NAT_GATEWAY:
            endpoint = finding.metadata.get("has_s3_gateway_endpoint")
            verdict.rationale += (
                " S3 gateway endpoint status unknown."
                if endpoint is None
                else " S3 gateway endpoint observed."
                if endpoint
                else " No S3 gateway endpoint observed."
            )
            verdict.rationale += " Egress alone cannot establish S3 traffic or route requirements."
        if protection:
            verdict.evidence_status = EvidenceStatus.PROTECTED
            verdict.rationale += " " + protection
        return verdict

    @staticmethod
    def _defer(
        finding: ResourceFinding,
        reason: str,
        status: EvidenceStatus = EvidenceStatus.INSUFFICIENT,
    ) -> MLVerdict:
        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.UNKNOWN,
            recommended_action=ActionType.NO_ACTION,
            confidence_score=0.0,
            rationale=reason,
            evidence_status=status,
        )

    def extract_features(
        self,
        values: Sequence[float],
        idle_threshold: float,
    ) -> SignalFeatures:
        """Extract distributional, autocorrelation, Holt-Winters, and Isolation Forest features."""
        arr = np.asarray(values, dtype=np.float64)
        n = int(arr.size)

        mean_val = float(np.mean(arr))
        p95_val = float(np.percentile(arr, 95))
        p99_val = float(np.percentile(arr, 99))
        max_val = float(np.max(arr))

        denominator = max(mean_val, 0.1)
        burst_ratio = round(max(0.0, p99_val / denominator), 4)

        idle_streak = self._max_idle_streak(arr, idle_threshold)
        daily_ac = self._lag_autocorrelation(arr, HOURS_PER_DAY)
        weekly_ac = self._lag_autocorrelation(arr, HOURS_PER_WEEK)
        forecast_peak = self._forecast_holt_winters_peak(arr)
        anomaly_frac = self._isolation_forest_anomaly_fraction(arr)

        return SignalFeatures(
            sample_count=n,
            mean=round(mean_val, 4),
            p95=round(p95_val, 4),
            p99=round(p99_val, 4),
            max_val=round(max_val, 4),
            burst_ratio_p99_mean=burst_ratio,
            idle_streak_hours=idle_streak,
            daily_autocorr=daily_ac,
            weekly_autocorr=weekly_ac,
            forecast_peak_7d=round(forecast_peak, 4),
            anomaly_fraction=round(anomaly_frac, 4),
        )

    def _classify_ec2(
        self,
        finding: ResourceFinding,
        feat: SignalFeatures,
    ) -> MLVerdict:
        has_weekly_seasonality = (
            feat.weekly_autocorr >= PERIODIC_AUTOCORR_MIN
            or feat.daily_autocorr >= PERIODIC_AUTOCORR_MIN
        )
        has_batch_spikes = (
            feat.p95 >= EC2_BATCH_SPIKE_P95_MIN
            or feat.max_val >= 40.0
            or feat.burst_ratio_p99_mean >= EC2_BATCH_BURST_RATIO_MIN
            or feat.forecast_peak_7d >= EC2_BATCH_SPIKE_P95_MIN
        )

        # 1. Periodic Batch Guardrail: long idle windows + recurring spikes
        if feat.idle_streak_hours >= EC2_BATCH_IDLE_STREAK_MIN and (
            has_weekly_seasonality or has_batch_spikes
        ):
            confidence = min(
                0.98,
                round(0.72 + 0.25 * max(feat.weekly_autocorr, feat.daily_autocorr, 0.4), 2),
            )
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.PERIODIC_BATCH,
                recommended_action=ActionType.NO_ACTION,
                evidence_status=EvidenceStatus.OBSERVED,
                confidence_score=confidence,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Periodic batch workload detected (max CPU {feat.max_val:.1f}%, "
                    f"burst ratio {feat.burst_ratio_p99_mean:.1f}x, weekly autocorr "
                    f"{feat.weekly_autocorr:.2f}, 7d forecast peak {feat.forecast_peak_7d:.1f}%). "
                    "CPU alone cannot establish an approved stop window."
                ),
            )

        # 2. Low utilization: sustained near-zero CPU, no seasonal periodicity, flat 7d forecast
        if (
            feat.mean < EC2_ZOMBIE_MEAN_MAX
            and feat.p95 < EC2_ZOMBIE_P95_MAX
            and feat.max_val < 10.0
            and feat.idle_streak_hours >= EC2_ZOMBIE_IDLE_STREAK_MIN
            and feat.weekly_autocorr < 0.35
            and feat.forecast_peak_7d < EC2_ZOMBIE_P95_MAX
        ):
            confidence = min(0.99, round(0.88 + min(feat.idle_streak_hours / 3360.0, 0.10), 2))
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.NO_ACTION,
                evidence_status=EvidenceStatus.OBSERVED,
                confidence_score=confidence,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Sustained low CPU (mean CPU {feat.mean:.2f}%, p95 "
                    f"{feat.p95:.2f}%, idle streak {feat.idle_streak_hours}h, weekly autocorr "
                    f"{feat.weekly_autocorr:.2f}). "
                    "Workload dependencies and recovery needs are unverified."
                ),
            )

        # 3. Over-provisioned steady workload: active but p95 stays below 25% CPU
        if feat.p95 < EC2_OVERPROV_P95_MAX:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.OVER_PROVISIONED,
                recommended_action=ActionType.NO_ACTION,
                evidence_status=EvidenceStatus.OBSERVED,
                confidence_score=0.84,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Consistent low-ceiling utilization (mean CPU {feat.mean:.1f}%, "
                    f"p95 {feat.p95:.1f}% < 25%). "
                    "Memory demand and capacity requirements are unknown."
                ),
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.HEALTHY,
            recommended_action=ActionType.NO_ACTION,
            evidence_status=EvidenceStatus.OBSERVED,
            confidence_score=0.90,
            weekly_autocorr=feat.weekly_autocorr,
            burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
            idle_streak_hours=feat.idle_streak_hours,
            rationale=(
                f"Healthy active utilization (mean CPU {feat.mean:.1f}%, p95 {feat.p95:.1f}%)."
            ),
        )

    def _classify_rds(
        self,
        finding: ResourceFinding,
        feat: SignalFeatures,
    ) -> MLVerdict:
        # Zero database connections across the entire lookback window
        if feat.max_val <= 0.0 and feat.idle_streak_hours >= EC2_ZOMBIE_IDLE_STREAK_MIN:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.NO_ACTION,
                evidence_status=EvidenceStatus.OBSERVED,
                confidence_score=0.98,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Zero DatabaseConnections recorded across {feat.idle_streak_hours}h "
                    "lookback window. Dependencies and recovery needs remain unknown."
                ),
            )

        if feat.p95 <= 3.0 and feat.idle_streak_hours >= EC2_BATCH_IDLE_STREAK_MIN:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.OVER_PROVISIONED,
                recommended_action=ActionType.NO_ACTION,
                evidence_status=EvidenceStatus.OBSERVED,
                confidence_score=0.82,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Low peak connection concurrency (p95={feat.p95:.1f} connections). "
                    "Connections alone cannot establish capacity requirements."
                ),
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.HEALTHY,
            recommended_action=ActionType.NO_ACTION,
            evidence_status=EvidenceStatus.OBSERVED,
            confidence_score=0.91,
            weekly_autocorr=feat.weekly_autocorr,
            burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
            idle_streak_hours=feat.idle_streak_hours,
            rationale=f"Active RDS connection traffic (max={feat.max_val:.0f} connections).",
        )

    def _classify_nat_gateway(
        self,
        finding: ResourceFinding,
        feat: SignalFeatures,
    ) -> MLVerdict:
        if feat.max_val <= 0.0 and feat.idle_streak_hours >= EC2_ZOMBIE_IDLE_STREAK_MIN:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.NO_ACTION,
                evidence_status=EvidenceStatus.OBSERVED,
                confidence_score=0.98,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Zero BytesOutToDestination across {feat.idle_streak_hours}h. "
                    "Gateway dependencies are unknown."
                ),
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.HEALTHY,
            recommended_action=ActionType.NO_ACTION,
            evidence_status=EvidenceStatus.OBSERVED,
            confidence_score=0.92,
            weekly_autocorr=feat.weekly_autocorr,
            burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
            idle_streak_hours=feat.idle_streak_hours,
            rationale=f"Active NAT Gateway egress detected (peak {feat.max_val:.0f} bytes/hr).",
        )

    def _classify_structural_resource(self, finding: ResourceFinding) -> MLVerdict:
        meta = finding.metadata
        if finding.resource_type == ResourceType.EBS_VOLUME:
            if gp3_savings(finding):
                return MLVerdict(
                    resource_id=finding.resource_id,
                    workload_pattern=WorkloadPattern.OVER_PROVISIONED,
                    recommended_action=ActionType.UPGRADE_GP3,
                    evidence_status=EvidenceStatus.ELIGIBLE,
                    confidence_score=1.0,
                    rationale=(
                        "Tagged for gp3 review. Verify performance, dependencies and recovery "
                        "with the owner before any change."
                    ),
                )
            if finding.state == "available":
                reason = (
                    "Available volume with no attachments. Ownership, dependencies and "
                    "recovery needs are unverified."
                )
            elif meta.get("inventory_complete") is False:
                reason = "Incomplete instance or volume inventory. Deferring gp3 review."
            elif meta.get("volume_type") == "gp2":
                reason = (
                    "Cannot confirm gp3 review tags, a compatible data attachment "
                    "and positive modeled savings."
                )
            else:
                reason = "Volume attachment state is unknown."
        elif finding.resource_type == ResourceType.ELASTIC_IP:
            reason = (
                "Unassociated address. Ownership and dependencies are unverified."
                if finding.state == "unassociated"
                else "Address association is unknown."
            )
        elif finding.resource_type == ResourceType.LOAD_BALANCER:
            targets = meta.get("registered_targets")
            reason = (
                "Target discovery incomplete."
                if targets is None
                else f"Found {targets} registered targets. Routing and dependencies are unverified."
            )
            if meta.get("tags_known") is False:
                reason += " Protection tags unknown."
        elif finding.resource_type == ResourceType.S3_BUCKET:
            lifecycle = meta.get("has_abort_lifecycle")
            if finding.region == "unknown":
                reason = "Bucket location unknown. Multipart inventory unavailable."
            else:
                reason = (
                    f"Observed {meta['stale_upload_count']} stale multipart uploads."
                    if "stale_upload_count" in meta
                    else "Multipart upload count unknown."
                )
                if not meta.get("enumeration_complete"):
                    reason += " Upload or part enumeration incomplete."
                reason += (
                    " Lifecycle status unknown."
                    if lifecycle is None
                    else " Abort rule observed."
                    if lifecycle
                    else " No enabled abort rule observed."
                )
            reason += " Protection and scope for other uploads are unverified."
        else:
            reason = "Insufficient structural evidence."
        return self._defer(finding, reason)

    @staticmethod
    def _max_idle_streak(arr: np.ndarray, threshold: float) -> int:
        """Compute longest contiguous run of hours at or below threshold."""
        best = 0
        current = 0
        for val in arr:
            if float(val) <= threshold:
                current += 1
                if current > best:
                    best = current
            else:
                current = 0
        return best

    @staticmethod
    def _lag_autocorrelation(arr: np.ndarray, lag: int) -> float:
        """Compute Pearson autocorrelation at lag k with zero-variance guard."""
        if arr.size <= lag + 2:
            return 0.0
        if float(np.std(arr)) < 1e-6:
            return 0.0

        x1 = arr[:-lag]
        x2 = arr[lag:]
        std1 = float(np.std(x1))
        std2 = float(np.std(x2))
        if std1 < 1e-6 or std2 < 1e-6:
            return 0.0

        corr = float(np.corrcoef(x1, x2)[0, 1])
        if math.isnan(corr) or math.isinf(corr):
            return 0.0
        return round(max(-1.0, min(1.0, corr)), 4)

    @staticmethod
    def _forecast_holt_winters_peak(arr: np.ndarray) -> float:
        """Forecast 7 days (168h) ahead via additive Holt-Winters with adaptive fallback."""
        n = int(arr.size)
        if n == 0 or float(np.std(arr)) < 1e-6:
            return float(arr[-1]) if n > 0 else 0.0

        seasonal_periods: int | None = None
        if n >= 2 * HOURS_PER_WEEK:
            seasonal_periods = HOURS_PER_WEEK
        elif n >= 2 * HOURS_PER_DAY:
            seasonal_periods = HOURS_PER_DAY

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", ConvergenceWarning)
                warnings.simplefilter("ignore", RuntimeWarning)
                if seasonal_periods is not None:
                    model = ExponentialSmoothing(
                        arr,
                        trend=None,
                        seasonal="add",
                        seasonal_periods=seasonal_periods,
                    )
                else:
                    model = ExponentialSmoothing(arr, trend=None, seasonal=None)

                fitted = model.fit(optimized=True)
                forecast = fitted.forecast(HOURS_PER_WEEK)
                peak = float(np.max(forecast))
                return max(0.0, peak) if not math.isnan(peak) else float(np.max(arr))
        except (ValueError, RuntimeError, FloatingPointError, np.linalg.LinAlgError):
            return float(np.percentile(arr, 95))

    def _isolation_forest_anomaly_fraction(self, arr: np.ndarray) -> float:
        """Quantify bursty outlier hours using 3D rolling window Isolation Forest."""
        n = int(arr.size)
        if n < 24 or float(np.std(arr)) < 1e-6:
            return 0.0

        kernel = np.ones(6, dtype=np.float64) / 6.0
        rolling_6h = np.convolve(arr, kernel, mode="same")
        hourly_delta = np.diff(arr, prepend=arr[0])
        features = np.column_stack([arr, rolling_6h, hourly_delta])

        clf = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=self.random_state,
        )
        preds = clf.fit_predict(features)
        return float(np.mean(preds == -1))
