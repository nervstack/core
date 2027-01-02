"""Offline recurrence, validation and historical publication regressions."""

import json
import warnings
from copy import deepcopy
from datetime import timedelta, timezone
from unittest.mock import Mock

import numpy as np
import pyarrow.parquet as pq
import pytest
from statsmodels.tools.sm_exceptions import ConvergenceWarning

from nervstack.config import Settings
from nervstack.ml import detector
from nervstack.ml.detector import WorkloadDetector
from nervstack.ml.seasonality import assess_seasonality
from nervstack.schemas import ScanReport
from nervstack.storage.lakehouse import FinOpsLakehouse
from nervstack.telemetry import QUALITY_KEY, SEASONAL_KEY, WORKLOAD_KEY
from tests.test_multi_metric import EC2, END, NAT, RDS, group, resource


def repeat(series, width=24, phases=(2, 3), value=4):
    for i in range(len(series.values)):
        if i % width in phases:
            series.values[i] = value


def analyze(row, signals, days, engine=None):
    engine = engine or WorkloadDetector()
    findings, verdicts = engine.analyze_findings(
        [row], {row.resource_id: signals}, observation_time=END, lookback_days=days
    )
    assert findings[0].estimated_monthly_savings_usd == 0
    assert verdicts[0].recommended_action == "no_action"
    return findings[0].metadata[SEASONAL_KEY], verdicts[0]


@pytest.mark.parametrize(
    ("kind", "name", "days", "width"),
    [
        (EC2, "CPUUtilization", 7, 24),
        (EC2, "NetworkIn", 21, 168),
        (RDS, "WriteIOPS", 30, 168),
        (RDS, "CPUUtilization", 21, 24),
        (NAT, "BytesInFromDestination", 90, 168),
    ],
)
def test_observed_per_metric_both_entry_points(kind, name, days, width):
    row = resource(kind)
    signals = group(row, days)
    repeat(signals[name], width, value=0.01 if kind == RDS else 4)
    summary, verdict = analyze(row, signals, days)
    assert WorkloadDetector().classify_resource(row, signals, observation_time=END) == verdict
    assert verdict.workload_pattern == "periodic_batch" and verdict.evidence_status == "observed"
    assert verdict.confidence_score == 0
    period = "daily" if width == 24 else "weekly"
    assert f"Observed {period} recurrence on {name}" in verdict.rationale
    assert summary == assess_seasonality(row, signals, END, days)[1].projection()
    assert summary["state"] == "observed_recurrence"
    daily, weekly = summary["periods"]
    match = daily if width == 24 else weekly
    assert match["recurring_metrics"] == [name]
    assert match["complete_cycles"] == days * 24 // width
    signal = next(s for s in match["signals"] if s["metric_name"] == name)
    assert signal["candidate_phases"] == 2
    assert signal["matching_cycles"] == match["complete_cycles"]
    assert signal["holdout_precision"] == signal["holdout_recall"] == 1
    if days == 7:
        assert weekly["state"] == "insufficient_history"
        assert weekly["signals"][0]["holdout_recall"] is None


def test_independent_periods_utc_offsets_and_harmonic():
    row = resource()
    signals = group(row, 21)
    repeat(signals["NetworkIn"])
    # Actual UTC midnight and window boundaries, including the final hour.
    outbound = signals["NetworkOut"]
    offset = timezone(timedelta(hours=5, minutes=30))
    for i, stamp in enumerate(outbound.timestamps):
        if (
            stamp.weekday() == END.weekday()
            and stamp.hour in (0, 14, 15)
            or (stamp.weekday() == END.weekday() - 1 and stamp.hour == 23)
        ):
            outbound.values[i] = 1
        outbound.timestamps[i] = stamp.astimezone(offset)
    summary, verdict = analyze(row, signals, 21)
    daily, weekly = summary["periods"]
    assert daily["recurring_metrics"] == ["NetworkIn"]
    assert weekly["recurring_metrics"] == ["NetworkOut"]
    assert weekly["signals"][1]["reason"] == "daily_harmonic_suppressed"
    assert weekly["signals"][2]["candidate_phases"] == 4
    assert "daily recurrence on NetworkIn" in verdict.rationale
    assert "weekly recurrence on NetworkOut" in verdict.rationale


@pytest.mark.parametrize(
    ("days", "state"),
    [
        (7, "insufficient_history"),
        (14, "possible_recurrence"),
        (20, "possible_recurrence"),
        (21, "observed_recurrence"),
    ],
)
def test_weekly_minimum_and_partial_edge(days, state):
    row = resource(RDS)
    row.metadata["is_replica"] = True
    signals = group(row, days)
    repeat(signals["ReadIOPS"], 168, (0, 167))
    summary, verdict = analyze(row, signals, days)
    weekly = summary["periods"][1]
    assert summary["state"] == weekly["state"] == state
    assert weekly["complete_cycles"] == days // 7 and weekly["minimum_cycles"] == 3
    assert weekly["signals"][2]["active_hours"] == 2 * (days // 7)
    assert verdict.evidence_status == "protected"
    assert (verdict.workload_pattern == "periodic_batch") == (days == 21)
    if state == "possible_recurrence":
        assert "Possible weekly recurrence" in verdict.rationale
        assert weekly["signals"][2]["matching_cycles"] == 2


def test_partial_week_activity_still_blocks_low_activity():
    row = resource()
    signals = group(row, 30)
    signals["CPUUtilization"].values[-1] = 2.5001
    summary, verdict = analyze(row, signals, 30)
    assert summary["periods"][1]["signals"][0]["active_hours"] == 0
    assert summary["periods"][0]["signals"][0]["active_hours"] == 1
    assert verdict.workload_pattern == "healthy"


@pytest.mark.parametrize(
    ("prior", "holdout", "observed"),
    [
        (8, (1, 2, 3, 4, 5), True),
        (7, (0, 1, 2, 3, 4), False),
        (8, (2, 3, 4, 5, 6), False),
        (10, (), False),
        (10, (0, 1, 2, 3, 4, 5, 6), False),
    ],
)
def test_exact_four_fifths_and_holdout_never_trains(prior, holdout, observed):
    row = resource(RDS)
    signals = group(row, 11)
    values = signals["ReadIOPS"].values
    for day in range(prior):
        values[24 * day : 24 * day + 5] = [1] * 5
    for hour in holdout:
        values[240 + hour] = 1
    data, verdict = analyze(row, signals, 11)
    signal = data["periods"][0]["signals"][2]
    assert (verdict.workload_pattern == "periodic_batch") == observed
    assert signal["candidate_phases"] == (5 if prior >= 8 else 0)
    if observed:
        assert signal["holdout_precision"] == signal["holdout_recall"] == 0.8
        assert signal["preceding_matches"] == 8
    if not holdout:
        assert signal["holdout_precision"] is None and signal["holdout_recall"] == 0


def test_preceding_cycles_must_independently_match():
    row = resource(RDS)
    signals = group(row, 11)
    repeat(signals["ReadIOPS"], phases=(1,))
    for i in range(4):
        signals["ReadIOPS"].values[24 * i + i + 2] = 1
    summary, verdict = analyze(row, signals, 11)
    signal = summary["periods"][0]["signals"][2]
    assert signal["reason"] == "preceding_mismatch" and signal["preceding_matches"] == 6
    assert verdict.workload_pattern == "healthy"


@pytest.mark.parametrize(
    "pattern",
    [
        "single",
        "different",
        "random",
        "zero",
        "positive",
        "all_active",
        "shift",
        "missing",
        "alternating",
        "continuous",
    ],
)
def test_nonrecurring_patterns(pattern):
    days = 14 if pattern in ("different", "continuous") else 21
    row = resource()
    signals = group(row, days)
    values = signals["NetworkIn"].values
    if pattern == "single":
        signals["CPUUtilization"].values[100] = 95
    elif pattern == "different":
        values[24] = values[168 + 35] = 2
    elif pattern == "random":
        values[:] = np.random.default_rng(431).integers(0, 2, size=len(values)).tolist()
    elif pattern == "positive":
        values[:] = [1] * len(values)
    elif pattern == "all_active":
        values[:] = [1, 2] * (len(values) // 2)
    elif pattern in ("shift", "missing"):
        values[3] = values[171] = 2
        if pattern == "shift":
            values[400] = 2
    elif pattern == "alternating":
        values[3] = values[339] = signals["NetworkOut"].values[171] = 1
    elif pattern == "continuous":
        values[1:-1] = [1] * (len(values) - 2)
    data, verdict = analyze(row, signals, days)
    assert not any(p["recurring_metrics"] for p in data["periods"])
    assert verdict.workload_pattern == ("zombie" if pattern == "zero" else "healthy")
    if pattern == "single":
        assert "One active interval on CPUUtilization" in verdict.rationale
    if days == 21:
        assert data["state"] == "no_recurrence_observed"


@pytest.mark.parametrize("bad", ["absent", "failed", "stale", "future", "copied", "provider"])
def test_forged_evidence_never_bypasses_quality(bad):
    row = resource()
    signals = group(row, 21)
    repeat(signals["CPUUtilization"])
    forged = {"state": "observed_recurrence", "sufficient": True}
    for key in (QUALITY_KEY, WORKLOAD_KEY, SEASONAL_KEY, "seasonal_evidence"):
        row.metadata[key] = forged
    series = signals["NetworkOut"]
    if bad == "absent":
        del signals["NetworkOut"]
    elif bad == "failed":
        series.collection_complete = False
        series.collection_issue = "cw1:permission_denied:504:0"
    elif bad in ("stale", "future"):
        series.requested_end += timedelta(hours=1 if bad == "future" else -1)
    elif bad == "provider":
        row = row.model_copy(update={"cloud_provider": "other"})
    else:
        signals["NetworkOut"] = series.model_copy(update={"region": "other"})
    engine = WorkloadDetector()
    engine.extract_features = Mock(side_effect=AssertionError("Invalid input reached ML"))
    data, verdict = analyze(row, signals, 21, engine)
    assert data["state"] == "insufficient_evidence" and not data["periods"]
    assert verdict.workload_pattern == "unknown" and verdict.evidence_status == "insufficient"


@pytest.mark.parametrize(
    "failure", ["exception", "warning", "nonconvergence", "nan", "inf", "short"]
)
def test_failed_forecast_cannot_supply_low_guard(failure, monkeypatch):
    row = resource()
    signals = group(row)
    signals["CPUUtilization"].values[:] = np.random.default_rng(8).uniform(0.1, 0.2, 168).tolist()
    fit = Mock()
    fit.mle_retvals = {"success": failure != "nonconvergence"}
    prediction = np.ones(167 if failure == "short" else 168)
    if failure in ("nan", "inf"):
        prediction[-1] = float(failure)
    fit.forecast.return_value = prediction

    def solve(**kwargs):
        if failure == "warning":
            warnings.warn("failed", ConvergenceWarning, stacklevel=2)
        if failure == "exception":
            raise ValueError("unavailable")
        return fit

    model = Mock()
    model.return_value.fit.side_effect = solve
    monkeypatch.setattr(detector, "ExponentialSmoothing", model)
    engine = WorkloadDetector()
    features = engine.extract_features(signals["CPUUtilization"].values, 2.5)
    assert features.daily_autocorr < 0.45 and features.weekly_autocorr < 0.35
    assert features.forecast_peak_7d is None and features.forecast_kind == "unavailable"
    verdict = analyze(row, signals, 7, engine)[1]
    assert verdict.workload_pattern == "healthy" and "Forecast unavailable" in verdict.rationale
    assert engine.extract_features([1.0] * 168, 2.5).forecast_kind == "constant"


def test_structural_review_and_seasonality_are_independent(gp2_volume):
    rows, verdicts = WorkloadDetector().analyze_findings([gp2_volume], {}, observation_time=END)
    assert rows[0].metadata[SEASONAL_KEY]["state"] == "not_applicable"
    assert verdicts[0].recommended_action == "upgrade_gp3"


def test_publication_history_and_strict_counts(tmp_path):
    row = resource(RDS)
    signals = group(row, 21)
    repeat(signals["ReadIOPS"], 168, (3, 4))
    metrics = {row.resource_id: signals}
    findings, verdicts = WorkloadDetector().analyze_findings(
        [row], metrics, observation_time=END, lookback_days=21
    )
    scan = ScanReport(
        scan_id="weekly", started_at=END, lookback_days=21, findings=findings, verdicts=verdicts
    )
    settings = Settings(data_dir=tmp_path)
    metadata = findings[0].metadata
    expected = metadata[SEASONAL_KEY]
    assert expected["state"] == "observed_recurrence"
    with FinOpsLakehouse(settings) as lake:
        lake.ingest_report(scan, metrics)
        record = lake.get_top_offenders()[0]
        assert record["seasonal_evidence"] == expected
        assert SEASONAL_KEY not in record["metadata"]
        paths = lake.export_parquet_lake(scan.scan_id)
        parquet = pq.ParquetFile(next(paths["findings"].rglob("*.parquet")))
        assert json.loads(parquet.read()["metadata_json"][0].as_py())[SEASONAL_KEY] == expected

        def assert_unverified(payload):
            lake._conn.execute("UPDATE findings SET metadata_json=?", [payload])
            saved = lake.get_top_offenders()[0]
            assert saved["seasonal_evidence"]["state"] == "unverified"
            assert saved["seasonal_evidence"]["periods"] == []
            assert SEASONAL_KEY not in saved["metadata"]
            assert "seasonal_evidence" not in saved["metadata"]

        for location, field, value in [
            ("root", "version", 2),
            ("root", "version", True),
            ("root", "requested_start", None),
            ("root", "state", "possible_recurrence"),
            ("period", "period_hours", 24),
            ("period", "period", "monthly"),
            ("period", "complete_cycles", 4),
            ("period", "minimum_cycles", 2),
            ("period", "recurring_metrics", ["ReadIOPS"] * 2),
            ("signal", "matching_cycles", 2),
            ("signal", "preceding_matches", 3),
            ("signal", "holdout_overlap", 3),
            ("signal", "holdout_precision", 0.9),
            ("signal", "holdout_recall", 1),
            ("signal", "holdout_active", True),
            ("signal", "candidate_phases", 169),
            ("signal", "extra", "unknown"),
            ("signal", "metric_name", "WriteIOPS"),
            ("signal", "active_hours", 7),
            ("signal", "reason", "untrusted"),
            ("quality", "valid", 0),
            ("combined", "sufficient", False),
        ]:
            changed = deepcopy(metadata)
            root = changed[SEASONAL_KEY]
            period = root["periods"][1]
            target = {
                "root": root,
                "period": period,
                "signal": period["signals"][2],
                "quality": changed[QUALITY_KEY],
                "combined": changed[WORKLOAD_KEY],
            }[location]
            target[field] = value
            assert_unverified(json.dumps(changed))
        # A mathematically impossible day within the weekly holdout.
        changed = deepcopy(metadata)
        daily = changed[SEASONAL_KEY]["periods"][0]["signals"][2]
        daily["holdout_active"] = 3
        assert_unverified(json.dumps(changed))
        assert_unverified(
            json.dumps(metadata).replace(
                '"period_hours": 168', '"period_hours": 168,"period_hours": 168'
            )
        )
        # Move a burst without changing activity names, total or longest joint quiet interval.
        values = signals["ReadIOPS"].values
        values[340], values[338] = 0, 4
        lake.ingest_report(scan, metrics)
        stale = lake.get_top_offenders()[0]
        assert stale["workload_evidence"]["sufficient"]
        assert stale["seasonal_evidence"]["state"] == "unverified"
        legacy = {key: value for key, value in metadata.items() if key != SEASONAL_KEY}
        assert_unverified(json.dumps(legacy | {"seasonal_evidence": expected}))
    before = settings.duckdb_path.read_bytes()
    with FinOpsLakehouse(settings, read_only=True) as lake:
        saved = lake.get_top_offenders()[0]
        assert saved["workload_pattern"] == "periodic_batch"
        assert saved["seasonal_evidence"]["state"] == "unverified"
        assert saved["recommended_action"] == "no_action"
    assert settings.duckdb_path.read_bytes() == before


def test_high_autocorrelation_without_active_phases_is_only_a_guard():
    row = resource()
    signals = group(row, 21)
    repeat(signals["CPUUtilization"], value=2.5)
    data, verdict = analyze(row, signals, 21)
    assert verdict.weekly_autocorr == 1 and verdict.workload_pattern == "healthy"
    assert data["state"] == "no_recurrence_observed"


def test_unavailable_secondary_and_protection_precedence():
    row = resource(RDS)
    row.metadata["multi_az"] = True
    signals = group(row, 21)
    repeat(signals["ReadIOPS"])
    del signals["WriteIOPS"]
    data, verdict = analyze(row, signals, 21)
    assert data["state"] == "insufficient_evidence"
    assert verdict.workload_pattern == "unknown" and verdict.evidence_status == "protected"
