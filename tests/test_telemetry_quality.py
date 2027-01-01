"""Resource-level evidence accounting across provider, detector and report boundaries."""

import json
from datetime import timedelta, timezone
from unittest.mock import Mock

import pyarrow.parquet as pq
import pytest
from botocore.exceptions import ClientError
from pydantic import ValidationError

from nervstack.config import Settings
from nervstack.demo.seed_moto import build_hourly_series
from nervstack.ml.detector import WorkloadDetector
from nervstack.scanners.cloudwatch import CloudWatchMetricsFetcher, telemetry_issue
from nervstack.schemas import MetricSeries, ResourceFinding, ScanReport
from nervstack.storage.lakehouse import FinOpsLakehouse
from nervstack.telemetry import QUALITY_KEY, assess, metric_spec
from tests.test_evidence import END, START, collect, result


@pytest.fixture
def cpu():
    return ResourceFinding(
        resource_id="i-quality",
        resource_type="ec2_instance",
        region="us-east-1",
        monthly_cost_usd=20,
        estimated_monthly_savings_usd=0,
    )


@pytest.fixture
def series(cpu):
    return build_hourly_series(cpu.resource_id, "CPUUtilization", "Percent", 168, "zero", END)


def check(cpu, series, state, days=7):
    quality = assess(cpu, series, END, days)
    assert quality.state == state
    assert quality.suitable == (telemetry_issue(cpu, series, END, days) is None)
    detector = WorkloadDetector()
    detector.extract_features = Mock(side_effect=AssertionError("Unexpected features"))
    rows, decisions = detector.analyze_findings(
        [cpu], {cpu.resource_id: series}, observation_time=END, lookback_days=days
    )
    assert rows[0].metadata[QUALITY_KEY] == quality.projection()
    assert rows[0].estimated_monthly_savings_usd == 0
    assert decisions[0].evidence_status == "insufficient"
    assert decisions[0].workload_pattern == "unknown"
    assert decisions[0].recommended_action == "no_action"
    return quality.projection()


@pytest.mark.parametrize("days", [7, 30, 90])
def test_measured_zero_and_offset(cpu, days):
    series = build_hourly_series(
        cpu.resource_id, "CPUUtilization", "Percent", 24 * days, "zero", END
    )
    offset = timezone(timedelta(hours=5, minutes=30))
    series.timestamps = [t.astimezone(offset) for t in series.timestamps]
    quality = assess(cpu, series, END.astimezone(offset), days)
    assert quality.suitable and quality.collection_complete
    assert quality.valid == quality.expected == quality.received == 24 * days
    assert quality.projection()["coverage"] == 1
    assert quality.requested_end == END
    assert quality.requested_start == END - timedelta(days=days)


def test_absence_is_not_zero(cpu, series):
    cpu.metadata[QUALITY_KEY] = assess(cpu, series, END, 7).projection()
    unknown = check(cpu, None, "missing")
    assert unknown["expected"] == 168 and unknown["collection_complete"] is None
    assert unknown["received"] is unknown["coverage"] is unknown["missing"] is None
    empty = collect(cpu, {"MetricDataResults": [result(series, Values=[], Timestamps=[])]})
    q = check(cpu, empty, "missing")
    assert q["received"] == q["valid"] == q["coverage"] == 0
    assert q["missing"] == 168 and q["collection_complete"] is True
    q = check(cpu, collect(cpu, TimeoutError("private")), "unavailable")
    assert q["coverage"] is None and q["collection_complete"] is False
    assert "private" not in str(q)


@pytest.mark.parametrize("index", [0, 73, -1])
def test_sparse_success(cpu, series, index):
    series.values.pop(index)
    series.timestamps.pop(index)
    received = collect(cpu, {"MetricDataResults": [result(series)]})
    q = check(cpu, received, "partial")
    assert q["collection_complete"] and q["missing"] == 1 and q["coverage"] == 167 / 168
    assert q["received"] == q["valid"] == 167


def test_metadata_and_freshness(cpu, series):
    short = build_hourly_series(cpu.resource_id, "CPUUtilization", "Percent", 144, "zero", END)
    assert check(cpu, short, "partial", 6)["coverage"] == 1
    assert check(cpu, short, "invalid")["expected"] == 168
    for field in ("unit", "period_seconds", "requested_start", "requested_end"):
        legacy = MetricSeries.model_validate(series.model_dump(exclude={field}))
        check(cpu, legacy, "unverified")
    assert assess(cpu, series, END.replace(tzinfo=None), 7).state == "unverified"
    series.timestamps[0] = START.replace(tzinfo=None)
    check(cpu, MetricSeries.model_validate(series.model_dump()), "invalid")


@pytest.mark.parametrize("bad", [True, "0", 2**53 + 1])
def test_before_conversion_and_after_mutation(cpu, series, bad):
    with pytest.raises(ValidationError):
        MetricSeries.model_validate(series.model_dump() | {"values": [bad] * 168})
    series.values[1] = bad
    assert check(cpu, series, "invalid")["valid"] == 167
    received = collect(cpu, {"MetricDataResults": [result(series)]})
    q = check(cpu, received, "invalid")
    assert q["received"] == 168 and q["valid"] == len(received.values) == 167
    assert q["collection_complete"] is True


def test_full_coverage_does_not_override_failures(cpu, series):
    page = {"MetricDataResults": [result(series)], "NextToken": "next"}
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "private"}}, "GetMetricData")
    for tail, reason in ((denied, "permission_denied"), (TimeoutError(), "pagination_interrupted")):
        q = check(cpu, collect(cpu, page, tail), "unavailable")
        assert q["coverage"] == 1 and q["reason"] == reason and not q["collection_complete"]
    duplicate = result(series, Timestamps=[START], Values=[1])
    q = check(cpu, collect(cpu, page, {"MetricDataResults": [duplicate]}), "invalid")
    assert q["received"] == 169 and q["valid"] == 168
    series.timestamps.reverse()
    assert check(cpu, series, "invalid")["coverage"] == 1
    for changes in (
        {"collection_issue": "private"},
        {"collection_complete": 1},
        {"timestamps": None},
        {"period_seconds": 3600.0},
    ):
        assert "private" not in str(check(cpu, series.model_copy(update=changes), "invalid"))


def test_independent_query_results(cpu, series):
    other = cpu.model_copy(update={"resource_id": "i-other"})
    client = Mock()
    client.get_metric_data.return_value = {
        "MetricDataResults": [result(series, StatusCode="PartialData"), result(series, Id="q1")]
    }
    fetcher = CloudWatchMetricsFetcher(settings=Settings(demo_mode=True))
    try:
        metrics = fetcher._execute_batch(
            client,
            cpu.region,
            [(f, metric_spec(f.resource_type)) for f in (cpu, other)],
            START,
            END,
        )
    finally:
        fetcher.runner.shutdown()
    assert check(cpu, metrics[cpu.resource_id]["CPUUtilization"], "partial")["coverage"] == 1
    assert assess(other, metrics[other.resource_id]["CPUUtilization"], END, 7).suitable
    assert (
        check(
            cpu, collect(cpu, {"MetricDataResults": [result(series, Id="unexpected")]}), "invalid"
        )["reason"]
        == "unexpected_query_id"
    )


def test_stored_partial_and_malformed_history(cpu, series, tmp_path):
    settings = Settings(data_dir=tmp_path)
    series.timestamps.pop(1)
    series.values.pop(1)
    metrics = {cpu.resource_id: series}
    findings, verdicts = WorkloadDetector().analyze_findings(
        [cpu], metrics, observation_time=END, lookback_days=7
    )
    report = ScanReport(
        scan_id="quality",
        started_at=END,
        completed_at=END,
        findings=findings,
        verdicts=verdicts,
        lookback_days=7,
        telemetry_gaps=1,
    )
    expected = findings[0].metadata[QUALITY_KEY]
    with FinOpsLakehouse(settings) as lake:
        assert lake.ingest_report(report, metrics)["metrics"] == 167
        lake.export_parquet_lake(report.scan_id)
        path = next((lake.parquet_dir / "findings").rglob("*.parquet"))
        metadata = json.loads(pq.ParquetFile(path).read()["metadata_json"][0].as_py())
        assert metadata[QUALITY_KEY] == expected
        assert len(lake.get_metric_series_for_resource(cpu.resource_id)["values"]) == 167
        series.values[0] = True
        with pytest.raises(ValueError):
            lake.ingest_report(report, metrics)
    with FinOpsLakehouse(settings, read_only=True) as lake:
        (row,) = lake.get_top_offenders()
        assert row["metadata"] is None and row["telemetry_quality"] == expected
    with FinOpsLakehouse(settings) as lake:
        for bad in (
            {},
            expected | {"state": "sufficient"},
            expected | {"suitable": True},
            expected | {"reason": "private"},
            expected | {"valid": 168},
            expected | {"version": 2},
        ):
            lake._conn.execute(
                "UPDATE findings SET metadata_json=?", [json.dumps({QUALITY_KEY: bad})]
            )
            (row,) = lake.get_top_offenders()
            assert row["telemetry_quality"]["state"] == "unverified"
            assert row["recommended_action"] == "no_action" and "private" not in str(row)
        for payload in (
            "{",
            '{"_telemetry_quality":null,"_telemetry_quality":' + json.dumps(expected) + "}",
        ):
            lake._conn.execute("UPDATE findings SET metadata_json=?", [payload])
            assert lake.get_top_offenders()[0]["telemetry_quality"]["state"] == "unverified"
            assert lake.get_scan_trend()[0]["telemetry_gaps"] == 1
