"""Offline CR-010 regressions across the CloudWatch, detector and history boundaries."""

import json
from dataclasses import replace
from datetime import timedelta
from unittest.mock import Mock

import pyarrow.parquet as pq
import pytest
from botocore.exceptions import ClientError, NoCredentialsError

from nervstack import aws_runtime as runtime
from nervstack.config import Settings
from nervstack.demo.seed_moto import build_hourly_series
from nervstack.ml.detector import WorkloadDetector
from nervstack.scanners import cloudwatch
from nervstack.schemas import ResourceFinding, ResourceType, ScanReport
from nervstack.storage.lakehouse import FinOpsLakehouse
from nervstack.telemetry import (
    QUALITY_KEY,
    WORKLOAD_KEY,
    assess_workload,
    metric_spec,
    metric_specs,
    valid_value,
)
from tests.test_evidence import END, START, result

EC2 = ResourceType.EC2_INSTANCE
RDS = ResourceType.RDS_INSTANCE
NAT = ResourceType.NAT_GATEWAY
REGISTRY = {
    EC2: (
        "AWS/EC2",
        "InstanceId",
        [
            ("CPUUtilization", "Average", "Percent"),
            ("NetworkIn", "Sum", "Bytes"),
            ("NetworkOut", "Sum", "Bytes"),
        ],
    ),
    RDS: (
        "AWS/RDS",
        "DBInstanceIdentifier",
        [
            ("DatabaseConnections", "Maximum", "Count"),
            ("CPUUtilization", "Average", "Percent"),
            ("ReadIOPS", "Average", "Count/Second"),
            ("WriteIOPS", "Average", "Count/Second"),
        ],
    ),
    NAT: (
        "AWS/NATGateway",
        "NatGatewayId",
        [
            ("BytesOutToDestination", "Sum", "Bytes"),
            ("BytesInFromSource", "Sum", "Bytes"),
            ("BytesInFromDestination", "Sum", "Bytes"),
            ("BytesOutToSource", "Sum", "Bytes"),
        ],
    ),
}


def resource(kind=EC2, key="example", region="us-east-1"):
    return ResourceFinding(
        resource_type=kind,
        resource_id=key,
        region=region,
        monthly_cost_usd=20,
        estimated_monthly_savings_usd=10,
    )


def group(row, days=7):
    return {
        spec.metric_name: build_hourly_series(
            row.resource_id,
            spec.metric_name,
            spec.unit,
            days * 24,
            "zero",
            END,
            region=row.region,
        )
        for spec in metric_specs(row.resource_type)
    }


@pytest.fixture
def fetcher():
    fetcher = cloudwatch.CloudWatchMetricsFetcher(settings=Settings(demo_mode=True))
    try:
        yield fetcher
    finally:
        fetcher.runner.shutdown()


def test_unregistered_query_never_reaches_transport(fetcher):
    client = Mock()
    row = resource()
    for spec in (metric_spec(RDS, "CPUUtilization"), replace(metric_spec(EC2), stat="Sum")):
        with pytest.raises(runtime.ProviderError):
            fetcher._execute_batch(client, row.region, [(row, spec)], START, END)
    client.get_metric_data.assert_not_called()


async def test_exact_registry_and_wire_queries(fetcher, monkeypatch):
    rows = [resource(kind, kind.value) for kind in REGISTRY]
    client = Mock()
    monkeypatch.setattr(cloudwatch, "create_boto_client", lambda *_: client)

    def respond(**request):
        assert request["StartTime"] == START and request["EndTime"] == END
        queries = request["MetricDataQueries"]
        assert len(queries) == 11
        results = []
        for kind, (ns, dim, signals) in REGISTRY.items():
            assert metric_spec(kind).metric_name == signals[0][0]
            for index, (name, stat, unit) in enumerate(signals):
                spec = metric_spec(kind, name)
                assert spec.kind == kind and spec.role == ("secondary" if index else "primary")
                n = len(results)
                assert queries[n] == {
                    "Id": f"q{n}",
                    "ReturnData": True,
                    "MetricStat": {
                        "Stat": stat,
                        "Unit": unit,
                        "Period": 3600,
                        "Metric": {
                            "Namespace": ns,
                            "MetricName": name,
                            "Dimensions": [{"Name": dim, "Value": kind.value}],
                        },
                    },
                }
                results.append(
                    dict(
                        Id=f"q{n}",
                        Label="misleading",
                        StatusCode="Complete",
                        Timestamps=[START],
                        Values=[n],
                    )
                )
        return {"MetricDataResults": results[::-1]}

    client.get_metric_data.side_effect = respond
    data = await fetcher.fetch_for_findings(rows, 7, END)
    assert data[EC2.value]["CPUUtilization"].values == [0]
    assert data[RDS.value]["CPUUtilization"].values == [4]
    assert data[NAT.value]["BytesOutToSource"].values == [10]


@pytest.mark.parametrize(("days", "size"), [(7, 500), (30, 140), (90, 46)])
async def test_split_resource_and_regions(fetcher, monkeypatch, days, size):
    rows = [resource(key=f"i-{i}") for i in range(168)]
    rows.append(resource(key="west", region="us-west-2"))
    clients = {r.region: Mock() for r in rows}
    monkeypatch.setattr(cloudwatch, "create_boto_client", lambda _, region: clients[region])

    def respond(**request):
        return {
            "MetricDataResults": [
                dict(
                    Id=q["Id"],
                    StatusCode="Complete",
                    Timestamps=[request["StartTime"]],
                    Values=[int(q["Id"][1:])],
                )
                for q in reversed(request["MetricDataQueries"])
            ]
        }

    for client in clients.values():
        client.get_metric_data.side_effect = respond
    data = await fetcher.fetch_for_findings(rows, days, END)
    calls = clients["us-east-1"].get_metric_data.call_args_list
    sizes = [len(c.kwargs["MetricDataQueries"]) for c in calls]
    assert sum(sizes) == 504 and max(sizes) == size
    assert [s.values[0] for s in data["i-166"].values()] == [498, 499, 500]
    assert data["west"]["CPUUtilization"].values == [504]
    assert all(
        s.region == row.region and s.resource_id == row.resource_id
        for row in rows
        for s in data[row.resource_id].values()
    )


async def test_plan_guard_before_workers(fetcher, monkeypatch):
    worker = Mock(side_effect=AssertionError("submitted work"))
    monkeypatch.setattr(fetcher.runner, "run_blocking", worker)
    with pytest.raises(runtime.ProviderError, match="2,000,000.*fewer regions"):
        await fetcher.fetch_for_findings([resource(RDS, str(i)) for i in range(232)], 90, END)
    worker.assert_not_called()


@pytest.mark.parametrize(
    "problem",
    [
        "missing",
        "duplicate",
        "unknown",
        "Forbidden",
        "InternalError",
        "PartialData",
        "oversized",
        "malformed",
        "pagination",
    ],
)
def test_query_failures_are_scoped_and_bounded(fetcher, problem):
    row = resource()
    signals = group(row)
    results = [result(s, Id=f"q{i}") for i, s in enumerate(signals.values())]
    page = {"MetricDataResults": results}
    pages = [page]
    if problem == "missing":
        results.pop(1)
    elif problem == "duplicate":
        results.append(results[1])
    elif problem == "unknown":
        results.append(dict(results[1], Id="unexpected"))
    elif problem == "oversized":
        results[1]["Timestamps"] *= 50
        results[1]["Values"] *= 50
    elif problem == "malformed":
        results[1]["Values"] = None
    elif problem == "pagination":
        page["NextToken"] = "next"
        pages.append(TimeoutError())
    else:
        results[1]["StatusCode"] = problem
    client = Mock()
    client.get_metric_data.side_effect = pages
    data = fetcher._execute_batch(
        client, row.region, [(row, s) for s in metric_specs(EC2)], START, END
    )
    received = data[row.resource_id]
    evidence = assess_workload(row, received, END, 7)
    cpu, net_in, net_out = evidence.qualities
    assert not evidence.sufficient and evidence.quiet_hours is None and not net_in.suitable
    assert cpu.suitable == net_out.suitable == (problem not in ("unknown", "pagination"))
    if problem in ("oversized", "duplicate"):
        assert len(received["NetworkIn"].values) == net_in.valid == 168
        assert net_in.received == 168 * (50 if problem == "oversized" else 2)
    if problem == "Forbidden":
        assert net_in.reason == "permission_denied"


@pytest.mark.parametrize(
    "error",
    [
        NoCredentialsError(),
        ClientError({"Error": {"Code": "ExpiredToken"}}, "GetMetricData"),
        ClientError({"Error": {"Code": "InvalidClientTokenId"}}, "GetMetricData"),
        runtime.ProviderError("AWS request limit reached"),
        runtime.AWSReadOnlyViolation("cloudwatch", "Denied"),
    ],
)
async def test_fatal_failures_escape(fetcher, monkeypatch, error):
    client = Mock()
    client.get_metric_data.side_effect = error
    monkeypatch.setattr(cloudwatch, "create_boto_client", lambda *_: client)
    expected = (
        type(error)
        if isinstance(error, (runtime.ProviderError, runtime.AWSReadOnlyViolation))
        else runtime.AuthenticationError
    )
    with pytest.raises(expected):
        await fetcher.fetch_for_findings([resource()], 7, END)


@pytest.mark.parametrize(
    ("kind", "name", "value"),
    [
        (EC2, "NetworkIn", 1),
        (EC2, "NetworkOut", 2**53),
        (RDS, "CPUUtilization", 0.001),
        (RDS, "ReadIOPS", 0.125),
        (RDS, "WriteIOPS", 0.000001),
        (RDS, "DatabaseConnections", 1),
        *((NAT, name, 1) for name, _, _ in REGISTRY[NAT][2]),
    ],
)
def test_any_activity_blocks_quiet(kind, name, value):
    row = resource(kind)
    signals = group(row)
    signals[name].values[-1] = value
    rows, verdicts = WorkloadDetector().analyze_findings(
        [row], {row.resource_id: signals}, observation_time=END, lookback_days=7
    )
    evidence = rows[0].metadata[WORKLOAD_KEY]
    assert evidence["sufficient"] and evidence["activity_signals"] == [name]
    assert evidence["joint_quiet_hours"] == 167 and name in verdicts[0].rationale
    assert evidence["longest_joint_quiet_hours"] == 167
    if kind != EC2:
        assert verdicts[0].idle_streak_hours == 167
    assert verdicts[0].workload_pattern == "healthy" and verdicts[0].evidence_status == "observed"
    assert (
        verdicts[0].recommended_action == "no_action" and rows[0].estimated_monthly_savings_usd == 0
    )


@pytest.mark.parametrize("kind", [EC2, RDS, NAT])
@pytest.mark.parametrize("days", [7, 30, 90])
def test_quiet_requires_all_signals(kind, days):
    row = resource(kind)
    signals = group(row, days)
    detector = WorkloadDetector()
    evidence = assess_workload(row, signals, END, days)
    assert evidence.sufficient and evidence.quiet_hours == days * 24
    assert (
        detector.classify_resource(
            row, signals, observation_time=END, lookback_days=days
        ).workload_pattern
        == "zombie"
    )
    primary = next(iter(signals.values()))
    assert (
        detector.classify_resource(row, primary, observation_time=END).workload_pattern == "unknown"
    )
    missing, _ = signals.popitem()
    row.metadata[WORKLOAD_KEY] = evidence.projection()
    rows, verdicts = detector.analyze_findings(
        [row], {row.resource_id: signals}, observation_time=END, lookback_days=days
    )
    assert rows[0].metadata[QUALITY_KEY]["suitable"]
    assert rows[0].metadata[WORKLOAD_KEY]["insufficient_metrics"] == [missing]
    assert missing in verdicts[0].rationale and verdicts[0].workload_pattern == "unknown"
    assert (
        verdicts[0].evidence_status == "insufficient" and rows[0].estimated_monthly_savings_usd == 0
    )


@pytest.mark.parametrize(
    "bad",
    [
        "nan",
        "inf",
        "negative",
        "bool",
        "string",
        "fraction",
        "window",
        "region",
        "unit",
        "reverse",
        "duplicate",
        "displaced",
        "flags",
        "extra",
        "association",
        "metric",
        "period",
        "short",
    ],
)
def test_bad_secondary_blocks_models_and_joint_observations(bad):
    row = resource()
    signals = group(row)
    s = signals["NetworkIn"]
    changes = {
        "window": {"requested_start": START - timedelta(hours=24)},
        "region": {"region": "us-west-2"},
        "unit": {"unit": "Count"},
        "association": {"resource_id": "wrong"},
        "metric": {"metric_name": "WriteIOPS"},
        "period": {"period_seconds": 60},
        "extra": {"unknown": True},
        "flags": {"collection_issue": "contradictory"},
    }
    if bad in changes:
        signals["NetworkIn"] = s.model_copy(update=changes[bad])
    elif bad == "reverse":
        s.timestamps.reverse()
    elif bad == "duplicate":
        s.timestamps[3] = s.timestamps[2]
    elif bad == "displaced":
        s.timestamps[2] += timedelta(seconds=1)
    elif bad == "short":
        s.timestamps.pop()
        s.values.pop()
    else:
        s.values[0] = {
            "nan": float("nan"),
            "inf": float("inf"),
            "negative": -1,
            "bool": False,
            "string": "0",
            "fraction": 0.01,
        }[bad]
    detector = WorkloadDetector()
    detector.extract_features = Mock(side_effect=AssertionError("unexpected statistical model"))
    evidence = assess_workload(row, signals, END, 7)
    assert not evidence.sufficient and evidence.quiet_hours is None
    assert evidence.projection()["sufficient_count"] == 2
    rows, _ = detector.analyze_findings(
        [row], {row.resource_id: signals}, observation_time=END, lookback_days=7
    )
    seasonal = rows[0].metadata["_seasonal_evidence"]
    assert seasonal["state"] == "insufficient_evidence" and seasonal["periods"] == []
    verdict = detector.classify_resource(row, signals, observation_time=END, lookback_days=7)
    assert verdict.workload_pattern == "unknown" and verdict.recommended_action == "no_action"


def test_units_and_joint_threshold():
    assert valid_value(0.125, "Count/Second")
    assert not any(valid_value(0.125, u) for u in ("Count", "Bytes", "unknown"))
    assert not any(
        valid_value(n, "Count/Second") for n in (False, "1", 2**53 + 1, -1, float("inf"))
    )
    assert not valid_value(0, "unknown")
    row = resource()
    signals = group(row)
    signals["CPUUtilization"].values[:3] = [2.5, 2.51, 3]
    signals["NetworkIn"].values[2:4] = [1, 1]
    assessment = assess_workload(row, signals, END, 7)
    assert assessment.quiet_hours == 165 and assessment.longest_quiet == 164
    with pytest.raises(ValueError):
        assess_workload(row, signals | {"ReadIOPS": signals["NetworkIn"]}, END, 7)


def test_storage_identity_history_and_stale_projections(tmp_path):
    row = resource(RDS)
    signals = group(row)
    signals["ReadIOPS"].values[15] = 0.125
    metrics = {row.resource_id: signals}
    findings, verdicts = WorkloadDetector().analyze_findings(
        [row], metrics, observation_time=END, lookback_days=7
    )
    scan = ScanReport(
        scan_id="multi", started_at=END, findings=findings, verdicts=verdicts, lookback_days=7
    )
    settings = Settings(data_dir=tmp_path)
    metadata = findings[0].metadata
    with FinOpsLakehouse(settings) as lake:
        assert lake.ingest_report(scan, metrics)["metrics"] == 672
        paths = lake.export_parquet_lake(scan.scan_id)
        assert {
            p.parent.name: pq.ParquetFile(p).metadata.num_rows
            for p in paths["metrics"].rglob("*.parquet")
        } == {f"metric_name={name}": 168 for name in signals}
        reader = lake.get_metric_series_for_resource
        assert reader(row.resource_id, scan.scan_id)["metric_name"] == "DatabaseConnections"
        for name, s in signals.items():
            saved = reader(row.resource_id, scan.scan_id, name)
            assert saved["unit"] == s.unit and saved["values"] == s.values
        assert reader(row.resource_id, scan.scan_id, "NetworkIn") is None
        assert reader(row.resource_id, "absent", "ReadIOPS") is None
        for change in (
            {"WriteIOPS": signals["ReadIOPS"]},
            {"other": signals["ReadIOPS"]},
            {"ReadIOPS": signals["ReadIOPS"].model_copy(update={"unit": "Count"})},
            {"ReadIOPS": signals["ReadIOPS"].model_copy(update={"requested_start": END})},
        ):
            with pytest.raises(ValueError):
                lake.ingest_report(scan, {row.resource_id: signals | change})
        assert lake.get_top_offenders()[0]["workload_evidence"] == metadata[WORKLOAD_KEY]
        # A mutable vector changed after classification, so the old summary cannot survive.
        signals["ReadIOPS"].values[15] = 0
        lake.ingest_report(scan, metrics)
        assert lake.get_top_offenders()[0]["workload_evidence"]["state"] == "unverified"
        combined = metadata[WORKLOAD_KEY]
        for bad in (
            {"sufficient": False},
            {"sufficient_count": 3},
            {"version": 2},
            {"joint_quiet_hours": 168},
            {"longest_joint_quiet_hours": 2},
            {"activity_signals": ["other"]},
            {"metrics": combined["metrics"][::-1]},
            {"required_metrics": []},
            {"metrics": [*combined["metrics"][:-1], combined["metrics"][-1] | {"valid": 2}]},
        ):
            lake._conn.execute(
                "UPDATE findings SET metadata_json=?",
                [json.dumps(metadata | {WORKLOAD_KEY: combined | bad})],
            )
            assert lake.get_top_offenders()[0]["workload_evidence"]["state"] == "unverified"
        lake._conn.execute(
            "UPDATE findings SET metadata_json=?",
            [json.dumps({QUALITY_KEY: metadata[QUALITY_KEY]})],
        )
    before = settings.duckdb_path.read_bytes()
    with FinOpsLakehouse(settings, read_only=True) as lake:
        stored = lake.get_top_offenders()[0]
        assert stored["telemetry_quality"]["suitable"]
        assert stored["workload_evidence"]["state"] == "unverified"
        assert stored["workload_evidence"]["joint_quiet_hours"] is None
    assert settings.duckdb_path.read_bytes() == before
