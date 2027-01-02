"""AWS collection, validated compatibility and publication through both entry points."""

import json
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from nervstack import aws_runtime as runtime
from nervstack import cli
from nervstack.config import Settings
from nervstack.demo import seed_moto
from nervstack.ml.detector import WorkloadDetector
from nervstack.providers import aws
from nervstack.providers.base import CollectionError, collect
from nervstack.providers.contracts import VERSION, Inventory, Status, Telemetry
from nervstack.schemas import ResourceFinding, ResourceType
from nervstack.storage.lakehouse import FinOpsLakehouse

NOW = datetime(2026, 2, 5, 14, 30, tzinfo=UTC)
EAST = "us-east-1"


def finding(kind=ResourceType.EC2_INSTANCE, **changes):
    fields = dict(
        resource_id=kind.value,
        resource_type=kind,
        region=EAST,
        name="Test",
        tags={"Owner": "Test"},
        state="running",
        monthly_cost_usd=24.56,
        estimated_monthly_savings_usd=0,
        discovered_at=NOW,
    )
    return ResourceFinding(**(fields | changes))


@pytest.fixture
def settings(tmp_path):
    return Settings(demo_mode=True, data_dir=tmp_path, lookback_days=7)


@pytest.fixture
def adapter(settings, monkeypatch):
    # Only mocked scanners are used with this fixture.
    monkeypatch.setattr(seed_moto, "synthetic_aws", lambda **kw: nullcontext())
    with aws.access(settings, NOW, None, None) as scope:
        runner = aws.AsyncScanRunner(1, 1)
        try:
            yield aws.AWSAdapter(scope, settings, NOW, runner)
        finally:
            runner.shutdown()


def inventory_stubs(monkeypatch, rows):
    for scanner, batch in (
        (aws.EC2EBSScanner, rows),
        (aws.NetworkS3Scanner, []),
        (aws.RDSScanner, []),
    ):
        monkeypatch.setattr(scanner, "scan_all_regions", AsyncMock(return_value=batch))


def metrics_stub(monkeypatch, series):
    fetch = AsyncMock(return_value=series)
    monkeypatch.setattr(aws.CloudWatchMetricsFetcher, "fetch_for_findings", fetch)
    return fetch


async def test_all_kinds_round_trip(adapter, settings, monkeypatch, gp2_volume):
    rows = [finding(kind) for kind in ResourceType if kind != ResourceType.EBS_VOLUME]
    rows.append(gp2_volume)
    signals = {}
    for row in rows:
        if row.resource_type == ResourceType.LOAD_BALANCER:
            row.resource_id = (
                "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/a"
            )
        if row.resource_type == ResourceType.RDS_INSTANCE:
            row.metadata = {"is_read_replica": True, "replica_source": "db-primary"}
        if row.resource_type == ResourceType.EBS_SNAPSHOT:
            row.metadata = {"source_volume_state": "unknown", "age_days": None}
        if row.resource_type == ResourceType.S3_BUCKET:
            row.metadata = {"enumeration_complete": True, "has_abort_lifecycle": False}
        for spec in aws.metric_specs(row.resource_type):
            signals.setdefault(row.resource_id, {})[spec.metric_name] = (
                seed_moto.build_hourly_series(
                    row.resource_id, spec.metric_name, spec.unit, 168, "zero", NOW
                )
            )
    inventory_stubs(monkeypatch, rows)
    fetch = metrics_stub(monkeypatch, signals.copy())
    inventory, telemetry = await collect(adapter, aws.DEMO)
    assert inventory.status == telemetry.status == Status.COMPLETE
    assert fetch.await_args.kwargs == {"lookback_days": 7, "end_time": NOW}
    assert len(telemetry.items) == 11
    for row, item in zip(rows, inventory.items, strict=True):
        assert item.identity.kind == row.resource_type.value
        assert item.identity.scope == aws.DEMO
        if row.resource_type == ResourceType.S3_BUCKET:
            assert item.identity.location is None and item.observed_location == EAST
        else:
            assert item.identity.location == EAST
    inputs = aws.for_analysis(inventory, telemetry, aws.DEMO, settings, NOW)
    assert inputs.findings == rows and inputs.metrics == signals
    assert inputs.inventory_complete and inputs.gaps == 0
    updated, verdicts = WorkloadDetector().analyze_findings(
        inputs.findings, inputs.metrics, observation_time=NOW, lookback_days=7
    )
    decisions = {v.resource_id: v.evidence_status for v in verdicts}
    assert decisions["rds_instance"] == decisions["ebs_snapshot"] == "protected"
    assert decisions[gp2_volume.resource_id] == "eligible"
    assert sum(f.estimated_monthly_savings_usd for f in updated) == 1.88


async def test_empty_partial_failed_and_unknown_region(adapter, monkeypatch, settings):
    inventory_stubs(monkeypatch, [])
    metrics_stub(monkeypatch, {})
    inventory, telemetry = await collect(adapter, aws.DEMO)
    assert inventory.status == telemetry.status == Status.EMPTY
    rows = [
        finding(),
        finding(
            ResourceType.S3_BUCKET,
            region="unknown",
            state="unknown",
            metadata={"enumeration_complete": False, "has_abort_lifecycle": None},
        ),
    ]
    inventory_stubs(monkeypatch, rows)
    adapter.runner.warnings.append(
        runtime.ScanWarning("s3", "private message", "Bucket enumeration failed.")
    )
    partial, failed = await collect(adapter, aws.DEMO)
    assert partial.status == Status.PARTIAL and failed.status == Status.FAILED
    assert not partial.items[1].complete and partial.items[1].observed_location is None
    inputs = aws.for_analysis(partial, failed, aws.DEMO, settings, NOW)
    assert not inputs.inventory_complete and inputs.gaps == 1 and inputs.findings == rows
    assert inputs.warnings == [
        dict(scope="s3", code="INCOMPLETE", message="Bucket enumeration failed.")
    ]
    assert not inputs.metrics
    assert all(
        v.evidence_status == "insufficient"
        for v in WorkloadDetector().analyze_findings(
            inputs.findings, inputs.metrics, observation_time=NOW, lookback_days=7
        )[1]
    )
    inventory_stubs(monkeypatch, [])
    adapter.runner.warnings.extend(
        runtime.ScanWarning(
            f"{service}:{region}", "ReadTimeoutError", "Regional collection failed."
        )
        for service in ("EC2EBSScanner", "RDSScanner", "network")
        for region in settings.aws_regions
    )
    assert (await adapter.discover()).status == Status.FAILED
    with pytest.raises(CollectionError):
        await collect(adapter, aws.DEMO)


@pytest.mark.parametrize(
    "change",
    [
        {"region": "us-west-2"},
        {"resource_type": "rds_instance"},
        {},
    ],
)
async def test_duplicate_rejected_before_query(adapter, settings, monkeypatch, change):
    rows = [finding(), finding(**change)]
    inventory_stubs(monkeypatch, rows)
    fetch = metrics_stub(monkeypatch, {})
    with pytest.raises((runtime.ProviderError, ValidationError)):
        await collect(adapter, aws.DEMO)
    fetch.assert_not_called()
    if change:
        with pytest.raises(runtime.ProviderError, match="one region"):
            aws.for_analysis(
                await adapter.discover(),
                Telemetry(version=VERSION, scope=aws.DEMO, status=Status.EMPTY),
                aws.DEMO,
                settings,
                NOW,
            )


@pytest.mark.parametrize(
    "change",
    [
        {"cloud_provider": "other"},
        {"region": "unknown"},
        {"region": "eu-west-1"},
        {"metadata": {"identity_conflict": True}},
        {"estimated_monthly_savings_usd": 10},
        {"resource_id": " "},
        {"monthly_cost_usd": float("inf")},
    ],
)
async def test_invalid_inventory_is_fatal(settings, adapter, monkeypatch, change):
    inventory_stubs(monkeypatch, [finding(**change)])
    fetch = metrics_stub(monkeypatch, {})
    with pytest.raises(runtime.ProviderError, match="Invalid AWS collection"):
        await aws.collect_for_analysis(aws.DEMO, settings, NOW)
    fetch.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"region": "us-west-2"},
        {"resource_id": "wrong"},
        {"metric_name": "writes"},
        {"unit": "Bytes"},
        {"period_seconds": 60},
        {"requested_end": NOW + timedelta(hours=1)},
        {"values": [0.0]},
        {"values": [float("nan")] * 168},
    ],
)
async def test_misassociated_or_invalid_series_stops_scan(settings, adapter, monkeypatch, change):
    row = finding()
    inventory_stubs(monkeypatch, [row])
    series = seed_moto.build_hourly_series(
        row.resource_id, "CPUUtilization", "Percent", 168, "zero", NOW
    )
    metrics_stub(
        monkeypatch, {row.resource_id: {series.metric_name: series.model_copy(update=change)}}
    )
    with pytest.raises(runtime.ProviderError):
        await aws.collect_for_analysis(aws.DEMO, settings, NOW)


async def test_partial_samples_and_ambiguous_selection(adapter, settings, monkeypatch):
    row = finding()
    inventory_stubs(monkeypatch, [row])
    series = seed_moto.build_hourly_series(
        row.resource_id, "CPUUtilization", "Percent", 168, "zero", NOW
    )
    series.collection_complete = False
    series.collection_issue = "CloudWatch request failed or pagination was interrupted."
    metrics_stub(monkeypatch, {row.resource_id: {series.metric_name: series}})
    inventory, telemetry = await collect(adapter, aws.DEMO)
    assert telemetry.status == Status.PARTIAL
    inputs = aws.for_analysis(inventory, telemetry, aws.DEMO, settings, NOW)
    assert inputs.gaps == 1 and inputs.metrics[row.resource_id][series.metric_name] == series
    (obs,) = telemetry.items
    for extra in (
        obs.model_copy(update={"metric": "additional"}),
        obs.model_copy(
            update={"identity": obs.identity.model_copy(update={"location": "us-west-2"})}
        ),
    ):
        ambiguous = Telemetry(
            version=VERSION, scope=aws.DEMO, status=Status.PARTIAL, items=(obs, extra)
        )
        with pytest.raises(CollectionError):
            aws.for_analysis(inventory, ambiguous, aws.DEMO, settings, NOW)


async def test_context_required_before_scanners_and_after_exit(monkeypatch, tmp_path):
    settings = Settings(data_dir=tmp_path)
    fake = Mock(return_value=nullcontext(None))
    monkeypatch.setattr(runtime, "live_access", fake)
    with pytest.raises(runtime.AuthenticationError), aws.access(settings, NOW, None, None):
        pytest.fail("Missing identity was accepted")
    identity = runtime.Identity("111111111111", "role/review")
    fake.return_value = nullcontext(identity)
    with aws.access(settings, NOW, "profile", identity) as scope:
        fake.assert_called_with("profile", EAST, identity)
        assert scope.authority == identity.account and not scope.synthetic
        for account, region in (
            (identity.account, EAST),
            (identity.account, "us-west-2"),
            ("222222222222", EAST),
        ):
            arn = f"arn:aws:rds:{region}:{account}:db:db-a"
            row = finding(ResourceType.RDS_INSTANCE, resource_id="db-a", metadata={"arn": arn})
            if region == EAST and account == identity.account:
                assert aws._resource(row, scope, [EAST]).attributes["arn"] == arn
            else:
                with pytest.raises(CollectionError):
                    aws._resource(row, scope, [EAST])
        with pytest.raises(runtime.ProviderError):
            await aws.collect_for_analysis(aws.DEMO, settings, NOW)
    with pytest.raises(runtime.ProviderError):
        await aws.collect_for_analysis(scope, settings, NOW)


@pytest.mark.parametrize("failure", ["init", "scanner", "policy", "version", "auth"])
async def test_fatal_before_publication(monkeypatch, settings, failure):
    monkeypatch.setattr(seed_moto, "synthetic_aws", lambda **kw: nullcontext())
    mocked = Mock(side_effect=RuntimeError("private"))
    shutdown = Mock()
    if failure == "init":
        monkeypatch.setattr(aws, "AsyncScanRunner", mocked)
    else:
        runner = aws.AsyncScanRunner()
        shutdown = Mock(wraps=runner.shutdown)
        monkeypatch.setattr(runner, "shutdown", shutdown)
        monkeypatch.setattr(aws, "AsyncScanRunner", Mock(return_value=runner))
        if failure == "scanner":
            monkeypatch.setattr(aws, "RDSScanner", mocked)
        elif failure == "version":
            bad = Inventory(version=VERSION, scope=aws.DEMO, status=Status.EMPTY)
            monkeypatch.setattr(
                aws.AWSAdapter,
                "discover",
                AsyncMock(return_value=bad.model_copy(update={"version": "2"})),
            )
        else:
            error = (
                runtime.AWSReadOnlyViolation("ec2", "StopInstances")
                if failure == "policy"
                else runtime.AuthenticationError("Expired")
            )
            monkeypatch.setattr(aws.AWSAdapter, "discover", AsyncMock(side_effect=error))
    with pytest.raises(
        {
            "init": RuntimeError,
            "scanner": RuntimeError,
            "auth": runtime.AuthenticationError,
            "version": runtime.ProviderError,
            "policy": runtime.AWSReadOnlyViolation,
        }[failure]
    ):
        await cli._execute_scan(settings, None)
    if failure != "init":
        shutdown.assert_called_once()
    assert not settings.duckdb_path.exists() and not settings.parquet_dir.exists()
    assert aws._active.get() is None


def test_cli_contract_round_trip_and_history(monkeypatch, tmp_path):
    original = aws.for_analysis
    seen = []

    def verify(inventory, telemetry, *args):
        assert inventory.scope == telemetry.scope == aws.DEMO
        assert len(inventory.items) == 10 and len(telemetry.items) == 17
        seen.append((inventory.version, telemetry.version))
        return original(inventory, telemetry, *args)

    monkeypatch.setattr(aws, "for_analysis", verify)
    result = CliRunner().invoke(cli.app, ["scan", "--demo", "--data-dir", "."])
    assert result.exit_code == 0, result.output
    assert seen == [(VERSION, VERSION)]
    assert "Combined telemetry sufficient" in result.output
    assert "NetworkIn" in result.output
    assert "Dependency evidence partial" in result.output
    cmd = ["report", "--data-dir", "."]
    snapshot = json.loads(CliRunner().invoke(cli.app, [*cmd, "--graph"]).stdout)
    public = json.loads(CliRunner().invoke(cli.app, [*cmd, "--json", "--limit", "1"]).stdout)
    assert len(public["top_offenders"]) == 1
    assert public["dependencies"]["observed"] == len(snapshot["edges"])
    assert sum(n["finding"] for n in snapshot["nodes"]) == 10
    assert sum(e["relation"] == "attached_volume" for e in snapshot["edges"]) == 3
    assert any(e["relation"] == "in_subnet" for e in snapshot["edges"])
    with FinOpsLakehouse(Settings(data_dir=tmp_path), read_only=True) as lake:
        (report,) = lake.get_scan_trend()
        assert report["total_monthly_spend_usd"] == 1260.99 and report["telemetry_gaps"] == 0
        assert report["total_potential_savings_usd"] == 0
        rows = lake.get_top_offenders(report["scan_id"])
        assert len(rows) == 10 and all("scope" not in row for row in rows)
        assert sum(r["telemetry_quality"]["suitable"] for r in rows) == 5
        assert all(r["metadata"] is None for r in rows)
    assert list(Path("lake").rglob("*.parquet"))


def test_scanner_identity_evidence(adapter):
    client = Mock()
    client.can_paginate.return_value = False
    client.describe_addresses.return_value = {"Addresses": [{}]}
    scanner = aws.EC2EBSScanner(runner=adapter.runner, settings=adapter.settings)
    with pytest.raises(runtime.ProviderError, match="identifier"):
        scanner._fetch_unassociated_eips(client, EAST)
    rows = scanner._collect_inventory(EAST, "describe_instances", iter([finding(), finding()]))
    with pytest.raises(CollectionError, match="Ambiguous"):
        aws._resource(rows[0], adapter.scope, [EAST])
    arn = "arn:aws:rds:us-east-1:111111111111:db:db-a"
    client.describe_db_instances.return_value = {
        "DBInstances": [{"DBInstanceIdentifier": "db-a", "DBInstanceArn": arn}]
    }
    rds = aws.RDSScanner(runner=adapter.runner, settings=adapter.settings)
    (db,) = rds._fetch_db_instances(client, EAST)
    assert db.metadata["arn"] == arn and db.resource_id == "db-a"


def test_no_runtime_provider_selection(monkeypatch):
    blocked = Mock(side_effect=AssertionError("Unexpected provider access"))
    monkeypatch.setattr(aws, "access", blocked)
    result = CliRunner().invoke(cli.app, ["scan", "--demo", "--provider", "unlisted"])
    assert result.exit_code == 2
    blocked.assert_not_called()


def test_incomplete_inventory_cannot_authorize_gp3(gp2_volume, settings):
    complete = aws._resource(gp2_volume, aws.DEMO, settings.aws_regions)
    attributes = dict(complete.attributes)
    del attributes["inventory_complete"]
    incomplete = complete.model_copy(update={"complete": False, "attributes": attributes})
    converted = aws._finding(incomplete, settings.aws_regions)
    assert "inventory_complete" not in incomplete.attributes
    assert converted.metadata == {**attributes, "inventory_complete": False}
    updated, verdicts = WorkloadDetector().analyze_findings([converted], {})
    assert verdicts[0].evidence_status == "insufficient"
    assert updated[0].estimated_monthly_savings_usd == 0
    assert aws._finding(complete, settings.aws_regions) == gp2_volume


@pytest.mark.parametrize("bucket", [False, True])
def test_preserve_resource_completeness(bucket, settings):
    kind = ResourceType.S3_BUCKET if bucket else ResourceType.EC2_INSTANCE
    flag = "enumeration_complete" if bucket else "inventory_complete"
    row = finding(kind, metadata={flag: False, "detail": "retained"})
    item = aws._resource(row, aws.DEMO, settings.aws_regions)
    assert aws._finding(item, settings.aws_regions) == row
    missing = item.model_copy(update={"attributes": {"detail": "retained"}})
    assert aws._finding(missing, settings.aws_regions) == row
    assert flag not in missing.attributes


@pytest.mark.parametrize("complete", [True, False])
@pytest.mark.parametrize("flag", ["inventory_complete", "enumeration_complete"])
def test_reject_contradictory_completeness(complete, flag, settings):
    item = aws._resource(finding(metadata={flag: not complete}), aws.DEMO, settings.aws_regions)
    with pytest.raises(CollectionError, match="Conflicting"):
        aws._finding(item.model_copy(update={"complete": complete}), settings.aws_regions)


async def test_nested_quality_boundary(adapter, settings, monkeypatch):
    row = finding(
        metadata={
            "_dependency_graph": {"observed": 999},
            "_telemetry_quality": {"suitable": True},
            "_workload_evidence": {"sufficient": True},
            "_seasonal_evidence": {"state": "observed_recurrence"},
            "seasonal_evidence": {"state": "observed_recurrence"},
        }
    )
    inventory_stubs(monkeypatch, [row])
    series = seed_moto.build_hourly_series(
        row.resource_id, "CPUUtilization", "Percent", 168, "zero", NOW
    )
    metrics_stub(monkeypatch, {row.resource_id: {series.metric_name: series}})
    inventory, telemetry = await collect(adapter, aws.DEMO)
    inputs = aws.for_analysis(inventory, telemetry, aws.DEMO, settings, NOW)
    assert "_dependency_graph" not in inputs.findings[0].metadata
    assert not inputs.dependencies.build("test", NOW, 7).edges
    assert "_telemetry_quality" not in inputs.findings[0].metadata
    assert "_workload_evidence" not in inputs.findings[0].metadata
    assert "_seasonal_evidence" not in inputs.findings[0].metadata
    assert "seasonal_evidence" not in inputs.findings[0].metadata
    (obs,) = telemetry.items
    for change in (
        {"values": (True,) * 168},
        {"values": (2**53 + 1,) * 168},
        {"source": "other"},
        {"complete": False},
        {"issue": "unverified"},
    ):
        forged = telemetry.model_copy(update={"items": (obs.model_copy(update=change),)})
        with pytest.raises(CollectionError):
            aws.for_analysis(inventory, forged, aws.DEMO, settings, NOW)
    inventory.items[0].attributes["bad"] = object()
    with pytest.raises(CollectionError):
        aws.for_analysis(inventory, telemetry, aws.DEMO, settings, NOW)


async def test_secondary_scope_and_duplicate_revalidation(adapter, settings, monkeypatch):
    row = finding()
    inventory_stubs(monkeypatch, [row])
    signals = {
        s.metric_name: seed_moto.build_hourly_series(
            row.resource_id, s.metric_name, s.unit, 168, "zero", NOW
        )
        for s in aws.metric_specs(row.resource_type)
    }
    metrics_stub(monkeypatch, {row.resource_id: signals})
    inventory, telemetry = await collect(adapter, aws.DEMO)
    first, secondary, last = telemetry.items
    identity = secondary.identity
    for change in (
        {"authority": "111111111111"},
        {"synthetic": False},
        {"namespace": "another"},
        {"provider": "other"},
    ):
        scope = identity.scope.model_copy(update=change)
        bad = secondary.model_copy(
            update={"identity": identity.model_copy(update={"scope": scope})}
        )
        with pytest.raises(CollectionError):
            aws.for_analysis(
                inventory,
                telemetry.model_copy(update={"items": (first, bad, last)}),
                aws.DEMO,
                settings,
                NOW,
            )
    for bad in (
        last,
        secondary.model_copy(update={"source": "unexpected"}),
        secondary.model_copy(update={"unit": "Percent"}),
        secondary.model_copy(update={"requested_start": first.requested_start - timedelta(days=1)}),
        secondary.model_copy(update={"values": (False,) * 168}),
    ):
        with pytest.raises(CollectionError):
            aws.for_analysis(
                inventory,
                telemetry.model_copy(update={"items": (first, bad, last)}),
                aws.DEMO,
                settings,
                NOW,
            )
