"""Offline regressions for observation windows, collection failures and protected actions."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from nervstack.aws_runtime import AWSReadOnlyViolation
from nervstack.config import Settings
from nervstack.demo.seed_moto import build_hourly_series
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.ml.detector import WorkloadDetector
from nervstack.policy import NervStackPolicy, enforce_policy_guardrails
from nervstack.scanners import cloudwatch
from nervstack.schemas import (
    ActionType,
    EvidenceStatus,
    MetricSeries,
    ResourceFinding,
    ResourceType,
    ScanReport,
    WorkloadPattern,
)

END = datetime(2026, 10, 21, 15, tzinfo=UTC)
START = END - timedelta(days=7)


@pytest.fixture
def instance() -> ResourceFinding:
    return ResourceFinding(
        resource_id="i-test",
        resource_type="ec2_instance",
        region="us-east-1",
        monthly_cost_usd=100,
        estimated_monthly_savings_usd=100,
    )


@pytest.fixture
def series() -> MetricSeries:
    return build_hourly_series("i-test", "CPUUtilization", "Percent", 168, "zero", END)


def with_secondaries(finding, primary):
    return {primary.metric_name: primary} | {
        spec.metric_name: build_hourly_series(
            finding.resource_id,
            spec.metric_name,
            spec.unit,
            len(primary.values),
            "zero",
            primary.requested_end,
            region=finding.region,
        )
        for spec in cloudwatch.metric_specs(finding.resource_type)[1:]
    }


def assert_insufficient(finding, series, lookback_days=7):
    detector = WorkloadDetector()
    detector.extract_features = Mock(side_effect=AssertionError("Unexpected ML work"))
    findings, verdicts = detector.analyze_findings(
        [finding], {finding.resource_id: series}, observation_time=END, lookback_days=lookback_days
    )
    verdict = verdicts[0]
    assert verdict.workload_pattern == WorkloadPattern.UNKNOWN
    assert verdict.evidence_status == EvidenceStatus.INSUFFICIENT
    assert verdict.recommended_action == ActionType.NO_ACTION
    assert verdict.idle_streak_hours == 0 and verdict.rationale
    assert findings[0].estimated_monthly_savings_usd == 0


@pytest.mark.parametrize("hours", [0, 1, 72, 167])
def test_full_week_floor(instance, hours):
    assert_insufficient(instance, None)
    assert_insufficient(
        instance,
        build_hourly_series(instance.resource_id, "CPUUtilization", "Percent", hours, "zero", END),
    )


@pytest.mark.parametrize(
    "change",
    [
        {"unit": "Bytes"},
        {"metric_name": "DatabaseConnections"},
        {"resource_id": "other"},
        {"region": "us-west-2"},
        {"period_seconds": 300},
        {"requested_start": None},
        {"requested_end": None},
        {"collection_complete": False},
        {"collection_issue": "partial"},
        {"requested_start": START - timedelta(days=1)},
        {"requested_start": START + timedelta(minutes=1)},
    ],
)
def test_identity_and_window(instance, series, change):
    assert_insufficient(instance, series.model_copy(update=change))


@pytest.mark.parametrize("offset", [-168, -1, 1, 24])
def test_freshness_against_scan_anchor(instance, offset):
    stale = build_hourly_series(
        "i-test", "CPUUtilization", "Percent", 168, "zero", END + timedelta(hours=offset)
    )
    assert_insufficient(instance, stale)


def test_discontinuous_idle_streak_and_requested_window(instance, series):
    assert_insufficient(instance, series, lookback_days=14)
    timestamps = series.timestamps
    for invalid in (
        [START - timedelta(hours=1), *timestamps[1:]],
        [*timestamps[:-1], END + timedelta(hours=1)],
        [timestamps[1], timestamps[0], *timestamps[2:]],
        [*timestamps[:64], *timestamps[65:], END],
        [*timestamps[:64], timestamps[63], *timestamps[65:]],
    ):
        assert_insufficient(instance, series.model_copy(update={"timestamps": invalid}))
    series.values.pop()
    assert_insufficient(instance, series)


@pytest.mark.parametrize("bad", [-1.0, 100.01, float("nan"), float("inf"), -float("inf")])
def test_impossible_cpu(instance, series, bad):
    series.values[40] = bad
    assert_insufficient(instance, series)


@pytest.mark.parametrize(
    ("kind", "metric", "unit"),
    [
        ("ec2_instance", "CPUUtilization", "Percent"),
        ("rds_instance", "DatabaseConnections", "Count"),
        ("nat_gateway", "BytesOutToDestination", "Bytes"),
    ],
)
def test_complete_hours_are_observations_only(instance, kind, metric, unit):
    instance.resource_type = kind
    instance.metadata = {"vpc_id": "vpc-test", "has_s3_gateway_endpoint": False}
    series = build_hourly_series("i-test", metric, unit, 168, "zero", END)
    if unit != "Percent":
        series.values[1] = 0.5
        assert_insufficient(instance, series)
        series.values[1] = 0.0
    detector = WorkloadDetector()
    verdict = detector.classify_resource(
        instance, with_secondaries(instance, series), observation_time=END + timedelta(minutes=59)
    )
    assert verdict.evidence_status == EvidenceStatus.OBSERVED
    assert verdict.workload_pattern == WorkloadPattern.ZOMBIE
    assert verdict.idle_streak_hours == 168 and verdict.recommended_action == "no_action"
    assert_insufficient(instance, None)
    if unit == "Percent":
        series.values[84] = 4.0
        verdict = detector.classify_resource(
            instance, with_secondaries(instance, series), observation_time=END
        )
        assert verdict.idle_streak_hours == 84 and verdict.workload_pattern != "zombie"


def result(series, **updates):
    return {
        "Id": "q0",
        "Timestamps": series.timestamps,
        "Values": series.values,
        "StatusCode": "Complete",
        **updates,
    }


def collect(instance, *pages):
    client = Mock()
    client.get_metric_data.side_effect = pages
    fetcher = cloudwatch.CloudWatchMetricsFetcher(settings=Settings(demo_mode=True))
    try:
        received = fetcher._execute_batch(
            client,
            instance.region,
            [(instance, cloudwatch.metric_spec(instance.resource_type))],
            START,
            END,
        )
    finally:
        fetcher.runner.shutdown()
    request = client.get_metric_data.call_args.kwargs
    assert request["StartTime"] == START and request["EndTime"] == END
    assert request["MetricDataQueries"][0]["MetricStat"]["Unit"] == "Percent"
    return received[instance.resource_id]["CPUUtilization"]


@pytest.mark.parametrize(
    "updates",
    [
        {"StatusCode": "PartialData"},
        {"StatusCode": "Forbidden"},
        {"StatusCode": "InternalError"},
        {"StatusCode": None},
        {"Id": None},
        {"Id": "q5"},
        {"Values": [0.0]},
        {"Timestamps": None},
        {"Values": [], "Timestamps": []},
        {"Messages": [{"Code": "Forbidden"}]},
    ],
)
def test_rejected_cloudwatch_results(instance, series, updates):
    received = collect(instance, {"MetricDataResults": [result(series, **updates)]})
    assert not received.collection_complete and received.collection_issue
    assert_insufficient(instance, received)


@pytest.mark.parametrize("error", ["AccessDenied", "Throttling", "InternalError", "timeout"])
def test_failure_after_full_window_never_recovers(instance, series, error):
    exc = (
        TimeoutError()
        if error == "timeout"
        else ClientError({"Error": {"Code": error}}, "GetMetricData")
    )
    received = collect(instance, {"MetricDataResults": [result(series)], "NextToken": "n"}, exc)
    assert received.values == series.values
    assert_insufficient(instance, received)


@pytest.mark.parametrize(
    "error", [asyncio.CancelledError(), AWSReadOnlyViolation("cloudwatch", "Denied")]
)
def test_collection_propagates_fatal_errors(instance, error):
    with pytest.raises(type(error)):
        collect(instance, error)


def test_complete_partial_and_conflicting_pages(instance, series):
    first = result(series, Values=series.values[:84], Timestamps=series.timestamps[:84])
    second = result(series, Values=series.values[84:], Timestamps=series.timestamps[84:])
    page = {"MetricDataResults": [first], "NextToken": "n"}
    tail = {"MetricDataResults": [second]}
    assert collect(instance, page, tail) == series
    for value in (0, 5):
        duplicate = result(series, Values=[value], Timestamps=[series.timestamps[0]])
        received = collect(
            instance,
            {"MetricDataResults": [result(series)], "NextToken": "n"},
            {"MetricDataResults": [duplicate]},
        )
        assert len(received.values) == 168
        assert_insufficient(instance, received)
    first["StatusCode"] = "PartialData"
    assert_insufficient(instance, collect(instance, page, tail))


async def test_no_cache_or_id_reuse(instance, series, monkeypatch):
    cache = Mock()
    client = Mock()
    client.get_metric_data.return_value = {"MetricDataResults": [result(series)]}
    monkeypatch.setattr(cloudwatch, "create_boto_client", Mock(return_value=client))
    fetcher = cloudwatch.CloudWatchMetricsFetcher(settings=Settings(demo_mode=False))
    try:
        other = instance.model_copy(update={"region": "us-west-2"})
        with pytest.raises(cloudwatch.ProviderError, match="Ambiguous"):
            await fetcher.fetch_for_findings([instance, other], 7, END, cache)
        for _ in range(2):
            group = (await fetcher.fetch_for_findings([instance], 7, END, cache))["i-test"]
            assert group["CPUUtilization"] == series
            assert not group["NetworkIn"].collection_complete
        assert client.get_metric_data.call_count == 2 and not cache.mock_calls
    finally:
        fetcher.runner.shutdown()


@pytest.mark.parametrize(
    "change",
    [
        {"device": "/dev/sda1"},
        {"root_device": None},
        {"attachment_state": "attaching"},
        {"instance_id": None},
        {"instance_tags": {}},
        {"iops": 4000},
        {"size_gb": 2000},
        {"inventory_complete": None},
        {"inventory_complete": False},
        {"multi_attach": None},
        {"instance_zone": "us-west-2b"},
    ],
)
def test_incomplete_gp3_context(gp2_volume, change):
    gp2_volume.metadata.update(change)
    assert_insufficient(gp2_volume, None)


@pytest.mark.parametrize(
    "tags",
    [
        {"DisasterRecovery": "true"},
        {"Role": "warm-standby"},
        {"Backup": "yes"},
        {"NervStackIgnore": "1"},
        {"ReaperIgnore": "yes"},
    ],
)
def test_recovery_protections_even_when_policy_is_empty(gp2_volume, tags):
    policy = NervStackPolicy(excluded_tags={}, protected_environments=[], excluded_name_prefixes=[])
    findings, verdicts = WorkloadDetector().analyze_findings([gp2_volume], {})
    findings[0].metadata["instance_tags"].update(tags)
    findings, verdicts, _ = enforce_policy_guardrails(findings, verdicts, policy)
    assert verdicts[0].evidence_status == "protected"
    assert verdicts[0].recommended_action == "no_action"
    assert findings[0].estimated_monthly_savings_usd == 0


@pytest.mark.parametrize("action", list(ActionType))
def test_snapshot_cannot_be_overridden(gp2_volume, tmp_path: Path, action):
    (tmp_path / "snap.tf").write_text(
        'resource "aws_ebs_snapshot" "old" { tags = { Name = "app-data-gp2" } }'
    )
    findings, verdicts = WorkloadDetector().analyze_findings([gp2_volume], {})
    snapshot = findings[0].model_copy(update={"resource_type": ResourceType.EBS_SNAPSHOT})
    forged = verdicts[0].model_copy(update={"recommended_action": action, "confidence_score": 1.0})
    permissive = NervStackPolicy(blocked_actions_in_protected_env=[], excluded_tags={})
    assert (
        TerraformPatchEngine(tmp_path).generate_patches([snapshot], [forged], policy=permissive)
        == []
    )
    assert (
        ScanReport(
            scan_id="test", findings=[snapshot], verdicts=[forged]
        ).total_potential_savings_usd
        == 0
    )
    updated, checked, _ = enforce_policy_guardrails([snapshot], [forged], permissive)
    assert updated[0].estimated_monthly_savings_usd == 0
    assert (
        checked[0].evidence_status == "protected" and checked[0].recommended_action == "no_action"
    )
    assert "AMI" in checked[0].rationale


def test_policy_covers_every_action_and_handles_optional_names(instance):
    policy = NervStackPolicy.load()
    assert set(policy.blocked_actions_in_protected_env) == set(ActionType) - {ActionType.NO_ACTION}
    example = Path(__file__).resolve().parents[1] / ".nervstack.yaml"
    assert policy == NervStackPolicy() == NervStackPolicy.load(example)
    instance.tags["Environment"] = "production"
    verdict = WorkloadDetector().classify_resource(instance, None)
    for action in policy.blocked_actions_in_protected_env:
        inconsistent = verdict.model_copy(update={"recommended_action": action})
        findings, verdicts, _ = enforce_policy_guardrails([instance], [inconsistent], policy)
        assert findings[0].estimated_monthly_savings_usd == 0
        assert verdicts[0].evidence_status == "protected"


def test_feature_reuse_is_local_bounded_and_follows_validation(instance, series):
    detector = WorkloadDetector()
    features = Mock(wraps=detector.extract_features)
    detector.extract_features = features
    rows = [instance.model_copy(update={"resource_id": f"i-{i}"}) for i in range(5)]
    rows[-1].region = "us-west-2"
    samples = {
        f.resource_id: series.model_copy(
            update={
                "resource_id": f.resource_id,
                "region": f.region,
            }
        )
        for f in rows
    }
    samples["i-2"].collection_complete = False
    samples["i-3"].values = [1.0] * 168
    samples = {f.resource_id: with_secondaries(f, samples[f.resource_id]) for f in rows}
    rows[1].tags = {"Backup": "yes"}
    for repeat in (1, 2):
        _, verdicts = detector.analyze_findings(rows, samples, observation_time=END)
        assert features.call_count == 3 * repeat
        assert [v.evidence_status for v in verdicts] == [
            "observed",
            "protected",
            "insufficient",
            "observed",
            "observed",
        ]
        assert all(v.recommended_action == "no_action" for v in verdicts)


@pytest.mark.parametrize("bad", [2**53 + 1, True, float("inf")])
def test_invalid_raw_measurement_cannot_be_rounded_into_evidence(instance, series, bad):
    received = collect(
        instance, {"MetricDataResults": [result(series, Values=[bad, *series.values[1:]])]}
    )
    assert len(received.values) == 167
    assert_insufficient(instance, received)


def test_pagination_without_progress_stops(instance, series):
    page = result(series, Timestamps=[END], Values=[0])
    received = collect(instance, {"MetricDataResults": [page], "NextToken": "more"})
    assert not received.timestamps
    assert_insufficient(instance, received)


@pytest.mark.parametrize(
    "tags", [{"Replica": "yes"}, {"Role": "read-replica"}, {"ReadReplica": "1"}]
)
def test_attached_replica_blocks_gp3(gp2_volume, tags):
    gp2_volume.metadata["instance_tags"].update(tags)
    rows, verdicts = WorkloadDetector().analyze_findings([gp2_volume], {})
    assert verdicts[0].evidence_status == "protected"
    assert not rows[0].estimated_monthly_savings_usd
