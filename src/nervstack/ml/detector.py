"""Hybrid time-series seasonality, Holt-Winters forecasting, and Isolation Forest detector."""

from __future__ import annotations

import math
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest
from statsmodels.tools.sm_exceptions import ConvergenceWarning
from statsmodels.tsa.holtwinters import ExponentialSmoothing

from nervstack.schemas import (
    ActionType,
    MetricSeries,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    WorkloadPattern,
)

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

# Savings capture ratios by remediation action
FULL_SAVINGS_RATIO = 1.0
SCHEDULE_STOP_SAVINGS_RATIO = 0.75
RIGHTSIZE_SAVINGS_RATIO = 0.50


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
    ) -> tuple[list[ResourceFinding], list[MLVerdict]]:
        """Classify all findings, update estimated savings, and return aligned verdicts."""
        updated_findings: list[ResourceFinding] = []
        verdicts: list[MLVerdict] = []

        for finding in findings:
            series = metrics_map.get(finding.resource_id)
            verdict = self.classify_resource(finding, series)
            if (
                finding.resource_type == ResourceType.NAT_GATEWAY
                and verdict.recommended_action == ActionType.NO_ACTION
                and finding.metadata.get("vpc_id")
                and finding.metadata.get("has_s3_gateway_endpoint") is False
            ):
                verdict = verdict.model_copy(
                    update={
                        "workload_pattern": WorkloadPattern.OVER_PROVISIONED,
                        "recommended_action": ActionType.ADD_VPC_ENDPOINT,
                        "confidence_score": 0.92,
                        "rationale": (
                            "Active NAT Gateway lacks a free S3 VPC Gateway Endpoint "
                            "($0.045/GB egress tax)."
                        ),
                    }
                )
            verdicts.append(verdict)

            savings = self._compute_savings(finding, verdict)
            updated_findings.append(
                finding.model_copy(update={"estimated_monthly_savings_usd": savings})
            )

        return updated_findings, verdicts

    def classify_resource(
        self,
        finding: ResourceFinding,
        series: MetricSeries | None,
    ) -> MLVerdict:
        """Produce a safety-guarded MLVerdict for a single ResourceFinding."""
        if (
            finding.resource_type == ResourceType.EBS_VOLUME
            and finding.state == "in-use"
            and finding.metadata.get("volume_type") == "gp2"
        ):
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.OVER_PROVISIONED,
                recommended_action=ActionType.UPGRADE_GP3,
                confidence_score=0.97,
                rationale=(
                    "Attached EBS gp2 volume pays AWS 20% legacy storage markup. "
                    "Migrate live to gp3 with zero downtime."
                ),
            )

        if finding.resource_type in {
            ResourceType.EBS_VOLUME,
            ResourceType.EBS_SNAPSHOT,
            ResourceType.ELASTIC_IP,
            ResourceType.LOAD_BALANCER,
            ResourceType.S3_BUCKET,
        }:
            return self._classify_structural_resource(finding)

        if series is None or len(series.values) == 0:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.UNKNOWN,
                recommended_action=ActionType.NO_ACTION,
                confidence_score=0.35,
                rationale=(
                    "Insufficient CloudWatch telemetry points available; "
                    "deferring remediation until metric history accumulates."
                ),
            )

        if finding.resource_type == ResourceType.EC2_INSTANCE:
            features = self.extract_features(series.values, idle_threshold=EC2_ZOMBIE_MEAN_MAX)
            return self._classify_ec2(finding, features)

        if finding.resource_type == ResourceType.RDS_INSTANCE:
            features = self.extract_features(series.values, idle_threshold=0.05)
            return self._classify_rds(finding, features)

        if finding.resource_type == ResourceType.NAT_GATEWAY:
            features = self.extract_features(series.values, idle_threshold=1.0)
            return self._classify_nat_gateway(finding, features)

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.UNKNOWN,
            recommended_action=ActionType.NO_ACTION,
            confidence_score=0.4,
            rationale="Unsupported resource type for automated behavioral classification.",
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

        # 1. Periodic Batch Guardrail: long idle windows + recurring spikes -> SCHEDULE_STOP only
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
                recommended_action=ActionType.SCHEDULE_STOP,
                confidence_score=confidence,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Periodic batch workload detected (max CPU {feat.max_val:.1f}%, "
                    f"burst ratio {feat.burst_ratio_p99_mean:.1f}x, weekly autocorr "
                    f"{feat.weekly_autocorr:.2f}, 7d forecast peak {feat.forecast_peak_7d:.1f}%). "
                    "Termination blocked. Review a stop/start schedule."
                ),
            )

        # 2. True Zombie: sustained near-zero CPU, no seasonal periodicity, flat 7d forecast
        if (
            feat.mean < EC2_ZOMBIE_MEAN_MAX
            and feat.p95 < EC2_ZOMBIE_P95_MAX
            and feat.max_val < 10.0
            and feat.idle_streak_hours >= min(EC2_ZOMBIE_IDLE_STREAK_MIN, feat.sample_count)
            and feat.weekly_autocorr < 0.35
            and feat.forecast_peak_7d < EC2_ZOMBIE_P95_MAX
        ):
            confidence = min(0.99, round(0.88 + min(feat.idle_streak_hours / 3360.0, 0.10), 2))
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.TERMINATE,
                confidence_score=confidence,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Sustained zombie idle state (mean CPU {feat.mean:.2f}%, p95 "
                    f"{feat.p95:.2f}%, idle streak {feat.idle_streak_hours}h, weekly autocorr "
                    f"{feat.weekly_autocorr:.2f}). Review termination risks with the owner."
                ),
            )

        # 3. Over-provisioned steady workload: active but p95 stays below 25% CPU
        if feat.p95 < EC2_OVERPROV_P95_MAX:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.OVER_PROVISIONED,
                recommended_action=ActionType.RIGHTSIZE,
                confidence_score=0.84,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Consistent low-ceiling utilization (mean CPU {feat.mean:.1f}%, "
                    f"p95 {feat.p95:.1f}% < 25%). Downsize one instance tier (~50% savings)."
                ),
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.HEALTHY,
            recommended_action=ActionType.NO_ACTION,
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
        if feat.max_val <= 0.0 and feat.idle_streak_hours >= min(
            EC2_ZOMBIE_IDLE_STREAK_MIN, feat.sample_count
        ):
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.DELETE,
                confidence_score=0.98,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Zero DatabaseConnections recorded across {feat.idle_streak_hours}h "
                    "lookback window. Review retention and recovery before considering deletion."
                ),
            )

        if feat.p95 <= 3.0 and feat.idle_streak_hours >= EC2_BATCH_IDLE_STREAK_MIN:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.OVER_PROVISIONED,
                recommended_action=ActionType.RIGHTSIZE,
                confidence_score=0.82,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Low peak connection concurrency (p95={feat.p95:.1f} connections). "
                    "Downsize DB instance class."
                ),
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.HEALTHY,
            recommended_action=ActionType.NO_ACTION,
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
        if feat.max_val <= 0.0 and feat.idle_streak_hours >= min(
            EC2_ZOMBIE_IDLE_STREAK_MIN, feat.sample_count
        ):
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.DELETE,
                confidence_score=0.98,
                weekly_autocorr=feat.weekly_autocorr,
                burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
                idle_streak_hours=feat.idle_streak_hours,
                rationale=(
                    f"Zero BytesOutToDestination across {feat.idle_streak_hours}h. "
                    "Review gateway dependencies and Elastic IP usage before removal."
                ),
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.HEALTHY,
            recommended_action=ActionType.NO_ACTION,
            confidence_score=0.92,
            weekly_autocorr=feat.weekly_autocorr,
            burst_ratio_p99_mean=feat.burst_ratio_p99_mean,
            idle_streak_hours=feat.idle_streak_hours,
            rationale=f"Active NAT Gateway egress detected (peak {feat.max_val:.0f} bytes/hr).",
        )

    def _classify_structural_resource(self, finding: ResourceFinding) -> MLVerdict:
        """Classify structural waste resources discovered without CloudWatch time series."""
        if finding.resource_type in {ResourceType.EBS_VOLUME, ResourceType.EBS_SNAPSHOT}:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.DELETE,
                confidence_score=0.99 if finding.resource_type == ResourceType.EBS_VOLUME else 0.95,
                rationale=(
                    f"Structurally unattached/orphaned {finding.resource_type.value} "
                    "incurring continuous storage charges."
                ),
            )

        if finding.resource_type == ResourceType.ELASTIC_IP:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.RELEASE,
                confidence_score=0.99,
                rationale="Unassociated Elastic IP incurring hourly idle IPv4 charges.",
            )

        if finding.resource_type == ResourceType.S3_BUCKET:
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.ZOMBIE,
                recommended_action=ActionType.ABORT_MULTIPART,
                confidence_score=0.96,
                rationale=(
                    "Incomplete S3 multipart upload fragments leaking storage without "
                    "an AbortIncompleteMultipartUpload lifecycle policy."
                ),
            )

        if finding.resource_type == ResourceType.LOAD_BALANCER:
            if finding.estimated_monthly_savings_usd > 0.0:
                return MLVerdict(
                    resource_id=finding.resource_id,
                    workload_pattern=WorkloadPattern.ZOMBIE,
                    recommended_action=ActionType.DELETE,
                    confidence_score=0.97,
                    rationale="Active Load Balancer with zero registered targets.",
                )
            return MLVerdict(
                resource_id=finding.resource_id,
                workload_pattern=WorkloadPattern.HEALTHY,
                recommended_action=ActionType.NO_ACTION,
                confidence_score=0.95,
                rationale="Load Balancer has active registered targets.",
            )

        return MLVerdict(
            resource_id=finding.resource_id,
            workload_pattern=WorkloadPattern.UNKNOWN,
            recommended_action=ActionType.NO_ACTION,
            confidence_score=0.5,
            rationale="Structural classification fallback.",
        )

    def _compute_savings(self, finding: ResourceFinding, verdict: MLVerdict) -> float:
        """Calculate conservative recoverable monthly savings capped at monthly_cost_usd."""
        if verdict.recommended_action in {
            ActionType.TERMINATE,
            ActionType.DELETE,
            ActionType.RELEASE,
            ActionType.ABORT_MULTIPART,
        }:
            ratio = FULL_SAVINGS_RATIO
        elif verdict.recommended_action == ActionType.SCHEDULE_STOP:
            ratio = SCHEDULE_STOP_SAVINGS_RATIO
        elif verdict.recommended_action == ActionType.RIGHTSIZE:
            ratio = RIGHTSIZE_SAVINGS_RATIO
        elif verdict.recommended_action == ActionType.UPGRADE_GP3:
            ratio = 0.20
        elif verdict.recommended_action == ActionType.ADD_VPC_ENDPOINT:
            return min(finding.monthly_cost_usd, 18.0)
        else:
            return 0.0

        return min(finding.monthly_cost_usd, round(finding.monthly_cost_usd * ratio, 2))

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
