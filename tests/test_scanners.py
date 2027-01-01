"""Integration and unit tests for async AWS scanners, pricing cache, and CloudWatch fetcher."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from botocore.exceptions import ClientError

from nervstack.aws_runtime import AWSReadOnlyViolation
from nervstack.config import Settings
from nervstack.demo.seed_moto import SeededEnvironment, build_hourly_series, synthetic_aws
from nervstack.ml.detector import WorkloadDetector
from nervstack.scanners.base import PricingCatalog
from nervstack.scanners.cloudwatch import CloudWatchMetricsFetcher
from nervstack.scanners.ec2_ebs import EC2EBSScanner
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import ResourceType
from tests.test_evidence import with_secondaries


@pytest.fixture
def demo_settings(tmp_path: Path) -> Settings:
    """Provide isolated offline Settings backed by a temporary directory."""
    return Settings(
        demo_mode=True,
        aws_regions=["us-east-1", "us-west-2"],
        data_dir=tmp_path,
        duckdb_path=tmp_path / "test.duckdb",
        parquet_dir=tmp_path / "lake",
    )


@pytest.fixture
def seeded_aws() -> Iterator[SeededEnvironment]:
    """Spin up an isolated multi-region moto AWS environment per test."""
    with synthetic_aws() as env:
        yield env


def test_pricing_catalog_caching_and_fallback(tmp_path: Path) -> None:
    """Verify known rates, unseen family multiplier fallback, and atomic disk cache."""
    cache_file = tmp_path / "pricing_cache.json"
    catalog = PricingCatalog(cache_path=cache_file, enable_live_api=False)

    known_cost = catalog.estimate_monthly_cost(
        ResourceType.EC2_INSTANCE, region="us-east-1", instance_type_or_tier="m5.2xlarge"
    )
    fallback_cost = catalog.estimate_monthly_cost(
        ResourceType.EC2_INSTANCE, region="us-east-1", instance_type_or_tier="m7i.2xlarge"
    )

    assert known_cost == 280.32
    assert fallback_cost == 280.32
    assert cache_file.exists()

    # Reload from disk cache and verify identical value
    reloaded = PricingCatalog(cache_path=cache_file, enable_live_api=False)
    assert (
        reloaded.estimate_monthly_cost(
            ResourceType.EC2_INSTANCE, region="us-east-1", instance_type_or_tier="m5.2xlarge"
        )
        == 280.32
    )


def test_ec2_ebs_scanner_multi_region(
    seeded_aws: SeededEnvironment,
    demo_settings: Settings,
) -> None:
    """Verify multi-region EC2, unattached EBS, snapshot, and EIP discovery."""
    scanner = EC2EBSScanner(settings=demo_settings)
    findings = asyncio.run(scanner.scan_all_regions())

    by_type: dict[ResourceType, list[str]] = {}
    for f in findings:
        by_type.setdefault(f.resource_type, []).append(f.resource_id)

    expected_ec2 = {*seeded_aws.zombie_instance_ids, seeded_aws.batch_instance_id}
    assert set(by_type[ResourceType.EC2_INSTANCE]) == expected_ec2
    assert set(by_type[ResourceType.EBS_VOLUME]) == set(seeded_aws.unattached_volume_ids)
    assert set(by_type[ResourceType.EBS_SNAPSHOT]) == set(seeded_aws.stale_snapshot_ids)
    # The single allocated EIP is attached to the NAT Gateway, so 0 unassociated EIPs
    assert ResourceType.ELASTIC_IP not in by_type

    for f in findings:
        if f.resource_type == ResourceType.EC2_INSTANCE:
            assert f.estimated_monthly_savings_usd == 0.0
        elif f.resource_type == ResourceType.EBS_VOLUME:
            assert f.monthly_cost_usd == 40.0
            assert f.estimated_monthly_savings_usd == 0.0


def test_rds_scanner_cost_and_metadata(
    seeded_aws: SeededEnvironment,
    demo_settings: Settings,
) -> None:
    """Verify RDS compute + storage cost calculation and replica metadata."""
    scanner = RDSScanner(settings=demo_settings)
    findings = asyncio.run(scanner.scan_all_regions())

    assert len(findings) == 1
    db = findings[0]
    assert db.resource_id == seeded_aws.rds_instance_id
    assert db.resource_type == ResourceType.RDS_INSTANCE
    assert db.monthly_cost_usd == 373.4
    assert db.estimated_monthly_savings_usd == 0.0
    assert db.metadata["engine"] == "postgres"
    assert db.metadata["is_read_replica"] is False


def test_network_s3_scanner_nat_alb_and_s3_multipart(
    seeded_aws: SeededEnvironment,
    demo_settings: Settings,
) -> None:
    """Verify NAT Gateway, empty ALB, and S3 multipart leak detection with lifecycle guard."""
    elbv2 = boto3.client("elbv2", region_name="us-east-1")
    ec2 = boto3.client("ec2", region_name="us-east-1")
    s3 = boto3.client("s3", region_name="us-east-1")

    # Create an isolated VPC with 2 AZ subnets and an empty ALB (0 targets)
    vpc_id = ec2.create_vpc(CidrBlock="10.99.0.0/16")["Vpc"]["VpcId"]
    subnet_1 = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.99.1.0/24", AvailabilityZone="us-east-1a"
    )["Subnet"]["SubnetId"]
    subnet_2 = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.99.2.0/24", AvailabilityZone="us-east-1b"
    )["Subnet"]["SubnetId"]
    elbv2.create_load_balancer(
        Name="unused-internal-alb",
        Subnets=[subnet_1, subnet_2],
        Scheme="internal",
        Type="application",
    )

    # Create 2 S3 buckets with multipart uploads: 1 unprotected, 1 protected by lifecycle rule
    s3.create_bucket(Bucket="leaky-uploads-bucket")
    s3.create_multipart_upload(Bucket="leaky-uploads-bucket", Key="raw/dump.parquet")

    s3.create_bucket(Bucket="managed-uploads-bucket")
    s3.create_multipart_upload(Bucket="managed-uploads-bucket", Key="raw/managed.parquet")
    s3.put_bucket_lifecycle_configuration(
        Bucket="managed-uploads-bucket",
        LifecycleConfiguration={
            "Rules": [
                {
                    "ID": "abort-stale-multipart",
                    "Status": "Enabled",
                    "Filter": {"Prefix": ""},
                    "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
                }
            ]
        },
    )

    # Use stale_multipart_days=0 so newly initiated mock uploads qualify as stale
    scanner = NetworkS3Scanner(stale_multipart_days=0, settings=demo_settings)
    findings = asyncio.run(scanner.scan_all_regions())

    by_type = {f.resource_type: f for f in findings}
    assert by_type[ResourceType.NAT_GATEWAY].resource_id == seeded_aws.nat_gateway_id
    assert by_type[ResourceType.NAT_GATEWAY].monthly_cost_usd == 32.85

    assert by_type[ResourceType.LOAD_BALANCER].name == "unused-internal-alb"
    assert by_type[ResourceType.LOAD_BALANCER].monthly_cost_usd == 16.43
    assert by_type[ResourceType.LOAD_BALANCER].metadata["registered_targets"] is None
    assert by_type[ResourceType.LOAD_BALANCER].estimated_monthly_savings_usd == 0.0

    buckets = {f.resource_id: f for f in findings if f.resource_type == ResourceType.S3_BUCKET}
    assert buckets["leaky-uploads-bucket"].metadata["has_abort_lifecycle"] is False
    assert buckets["managed-uploads-bucket"].metadata["has_abort_lifecycle"] is True
    assert all(f.estimated_monthly_savings_usd == 0 for f in buckets.values())


def test_cloudwatch_fetcher_batching_and_chronological_order(
    seeded_aws: SeededEnvironment,
    demo_settings: Settings,
) -> None:
    """Verify batched GetMetricData alignment, sorting, and workload signal fidelity."""

    async def _run_pipeline() -> tuple[
        int, dict[str, list[float]], dict[tuple[str, str], list[datetime]]
    ]:
        ec2, rds, net = await asyncio.gather(
            EC2EBSScanner(settings=demo_settings).scan_all_regions(),
            RDSScanner(settings=demo_settings).scan_all_regions(),
            NetworkS3Scanner(settings=demo_settings).scan_all_regions(),
        )
        all_findings = [*ec2, *rds, *net]
        series_map = await CloudWatchMetricsFetcher(settings=demo_settings).fetch_for_findings(
            all_findings, lookback_days=14, end_time=seeded_aws.metric_end
        )
        vals = {rid: next(iter(group.values())).values for rid, group in series_map.items()}
        times = {
            (rid, name): s.timestamps
            for rid, group in series_map.items()
            for name, s in group.items()
        }
        return len(all_findings), vals, times

    total_findings, values_map, times_map = asyncio.run(_run_pipeline())

    assert total_findings == 10
    assert len(values_map) == 5 and len(times_map) == 17

    # Verify ascending chronological timestamps across every returned series
    for timestamps in times_map.values():
        assert len(timestamps) == 336
        assert timestamps == sorted(timestamps)
        assert timestamps[-1] - timestamps[0] == timedelta(hours=335)

    # Verify zombie vs periodic_batch vs zero signals
    for zombie_id in seeded_aws.zombie_instance_ids:
        assert max(values_map[zombie_id]) < 2.0

    batch_values = values_map[seeded_aws.batch_instance_id]
    assert max(batch_values) > 80.0
    assert min(batch_values) < 2.0

    assert sum(values_map[seeded_aws.nat_gateway_id]) == 0.0
    assert sum(values_map[seeded_aws.rds_instance_id]) == 0.0


def _client():
    client = Mock()
    client.can_paginate.return_value = False
    return client


def _error(code="AccessDenied"):
    return ClientError({"Error": {"Code": code}}, "Lookup")


def test_snapshot_candidates_and_attachment_uncertainty(demo_settings):
    client = _client()
    now = datetime.now(UTC)
    client.describe_volumes.return_value = {
        "Volumes": [
            {"VolumeId": "vol-1", "State": "available", "Attachments": []},
            {"VolumeId": "vol-2", "State": "available"},
            {"VolumeId": "vol-3", "Attachments": []},
        ]
    }
    client.describe_snapshots.return_value = {
        "Snapshots": [
            {
                "SnapshotId": "old",
                "VolumeId": "vol-3",
                "VolumeSize": 100,
                "State": "completed",
                "StartTime": now - timedelta(days=200),
            },
            {"SnapshotId": "recent", "VolumeId": "vol-1", "StartTime": now},
            {"SnapshotId": "missing"},
        ]
    }
    client.describe_addresses.return_value = {
        "Addresses": [
            {"AllocationId": "address"},
            {"AllocationId": "allocated", "Domain": "vpc", "PublicIp": "192.0.2.1"},
            {
                "AllocationId": "ambiguous",
                "Domain": "vpc",
                "PublicIp": "192.0.2.2",
                "InstanceId": "i-1",
            },
        ]
    }
    scanner = EC2EBSScanner(settings=demo_settings)
    volumes = scanner._fetch_unattached_volumes(client, "us-east-1")
    assert [v.state for v in volumes] == ["available", "unknown", "unknown"]
    addresses = scanner._fetch_unassociated_eips(client, "us-east-1")
    assert [a.state for a in addresses] == ["unknown", "unassociated", "unknown"]
    snapshots = scanner._fetch_stale_snapshots(client, "us-east-1", {"vol-1"})
    assert len(snapshots) == 3 and snapshots[0].metadata["age_days"] == 200
    assert snapshots[0].monthly_cost_usd == 5
    assert snapshots[1].metadata["source_volume_state"] == "available"
    assert snapshots[2].state == "unknown" and snapshots[2].metadata["age_days"] is None
    findings, verdicts = WorkloadDetector().analyze_findings(snapshots + addresses + volumes, {})
    assert all(f.estimated_monthly_savings_usd == 0 for f in findings)
    assert all(v.recommended_action == "no_action" for v in verdicts)
    assert all(
        v.evidence_status == "protected"
        and "retention" in v.rationale.lower()
        and "orphan" not in v.rationale
        for v in verdicts[:3]
    )


@pytest.fixture
def gp2_client(gp2_volume, monkeypatch):
    client = _client()
    monkeypatch.setattr("nervstack.scanners.ec2_ebs.create_boto_client", Mock(return_value=client))
    client.describe_snapshots.return_value = {"Snapshots": []}
    client.describe_addresses.return_value = {"Addresses": []}
    client.describe_instances.return_value = {
        "Reservations": [
            {
                "Instances": [
                    {
                        "InstanceId": "i-app",
                        "State": {"Name": "running"},
                        "RootDeviceName": "/dev/xvda",
                        "Placement": {"AvailabilityZone": "us-east-1a"},
                        "Tags": [
                            {"Key": k, "Value": v}
                            for k, v in gp2_volume.metadata["instance_tags"].items()
                        ],
                    }
                ]
            }
        ]
    }
    volume = {
        "VolumeId": gp2_volume.resource_id,
        "State": "in-use",
        "Size": 100,
        "VolumeType": "gp2",
        "Iops": 300,
        "MultiAttachEnabled": False,
        "AvailabilityZone": "us-east-1a",
        "Tags": [{"Key": k, "Value": v} for k, v in gp2_volume.tags.items()],
        "Attachments": [{"InstanceId": "i-app", "Device": "/dev/sdf", "State": "attached"}],
    }

    def describe_volumes(Filters):
        return {"Volumes": [volume] if len(Filters) == 2 else []}

    client.describe_volumes.side_effect = describe_volumes
    return client, volume


async def test_scanner_correlates_gp2_attachment(gp2_client, demo_settings):
    _, volume = gp2_client
    scanner = EC2EBSScanner(settings=demo_settings)
    try:
        for supported in [True, False]:
            if not supported:
                volume.pop("Attachments")
            _, data = await scanner.scan_region("us-east-1")
            verdict = WorkloadDetector().classify_resource(data, None)
            assert verdict.recommended_action == ("upgrade_gp3" if supported else "no_action")
    finally:
        scanner.runner.shutdown()


@pytest.mark.parametrize(
    "invalid", ["identity", "volume_id", "instance_id", "conflicting_tags", "missing_tag_value"]
)
async def test_malformed_attachment_or_protection_data(gp2_client, demo_settings, invalid):
    client, volume = gp2_client
    instance = client.describe_instances.return_value["Reservations"][0]["Instances"][0]
    if invalid == "identity":
        volume["Attachments"][0]["VolumeId"] = "vol-other"
    elif invalid == "volume_id":
        volume["VolumeId"] = "unknown"
    elif invalid == "instance_id":
        volume["Attachments"][0]["InstanceId"] = instance["InstanceId"] = "i-"
    else:
        tags = instance["Tags"]
        if invalid == "conflicting_tags":
            tags.insert(0, {"Key": "Environment", "Value": "production"})
        else:
            tags.append({"Key": "NervStackIgnore"})
    scanner = EC2EBSScanner(settings=demo_settings)
    try:
        data = (await scanner.scan_region("us-east-1"))[-1]
        assert data.resource_id == volume["VolumeId"]
        assert WorkloadDetector().classify_resource(data, None).recommended_action == "no_action"
    finally:
        scanner.runner.shutdown()


@pytest.mark.parametrize(
    "failure", [AWSReadOnlyViolation("ec2", "Denied"), asyncio.CancelledError()]
)
def test_ec2_inventory_keeps_fatal_failures(gp2_client, demo_settings, failure):
    client, _ = gp2_client
    client.describe_instances.side_effect = failure
    scanner = EC2EBSScanner(settings=demo_settings)
    with pytest.raises(type(failure)):
        scanner._fetch_running_instances(client, "us-east-1")
    assert not scanner.runner.warnings


@pytest.mark.parametrize("operation", ["describe_instances", "describe_volumes"])
@pytest.mark.parametrize(
    "ending", ["complete", "truncated", "interrupted", "malformed", "duplicate"]
)
async def test_gp3_requires_complete_inventory(gp2_client, demo_settings, operation, ending):
    client, volume = gp2_client
    client.can_paginate.side_effect = lambda name: name == operation

    def pages(Filters):
        if operation == "describe_volumes" and len(Filters) == 1:
            yield {"Volumes": []}
            return
        if operation == "describe_instances":
            page = client.describe_instances.return_value
            key = "Reservations"
        else:
            page = {"Volumes": [volume]}
            key = "Volumes"
        yield {**page, "NextToken": "more"}
        if ending == "interrupted":
            raise _error()
        if ending == "malformed":
            yield {key: [{}]}
        elif ending == "duplicate" and operation == "describe_volumes":
            root = {**volume["Attachments"][0], "Device": "/dev/xvda"}
            yield {key: [{**volume, "Attachments": [root]}]}
        elif ending == "duplicate":
            yield page
        elif ending == "complete":
            yield {key: []}

    client.get_paginator.return_value.paginate.side_effect = pages
    scanner = EC2EBSScanner(settings=demo_settings)
    try:
        instance, data = await scanner.scan_region("us-east-1")
        assert instance.resource_id == "i-app" and data.monthly_cost_usd == 10
        findings, verdicts = WorkloadDetector().analyze_findings([data], {})
        if ending == "complete":
            assert verdicts[0].recommended_action == "upgrade_gp3"
            assert not scanner.runner.warnings
        else:
            assert data.metadata["inventory_complete"] is False
            assert scanner.runner.warnings[0].code == "INCOMPLETE"
            assert verdicts[0].recommended_action == "no_action"
            assert verdicts[0].evidence_status == "insufficient"
            assert findings[0].estimated_monthly_savings_usd == 0
    finally:
        scanner.runner.shutdown()


@pytest.mark.parametrize(
    "key, value",
    [
        ("ReadReplicaSourceDBInstanceIdentifier", "primary"),
        ("DeletionProtection", True),
        ("MultiAZ", True),
        ("ReadReplicaDBInstanceIdentifiers", ["child"]),
        ("ReplicaMode", "mounted"),
    ],
)
def test_rds_recovery_metadata(demo_settings, key, value):
    client = _client()
    client.describe_db_instances.return_value = {
        "DBInstances": [{"DBInstanceIdentifier": "db", key: value}]
    }
    (db,) = RDSScanner(settings=demo_settings)._fetch_db_instances(client, "us-east-1")
    signal = build_hourly_series("db", "DatabaseConnections", "Count", 168, "zero")
    verdict = WorkloadDetector().classify_resource(db, with_secondaries(db, signal))
    assert verdict.evidence_status == "protected" and verdict.recommended_action == "no_action"
    assert verdict.idle_streak_hours == 168


def test_target_discovery_requires_every_group_and_health_result(demo_settings):
    client = _client()
    scanner = NetworkS3Scanner(settings=demo_settings)
    for response in (
        {},
        {"TargetGroups": None},
        {"TargetGroups": [{}]},
        {"TargetGroups": [], "NextMarker": "more"},
        _error(),
    ):
        client.describe_target_groups.side_effect = [response]
        assert scanner._count_registered_targets(client, "lb") is None
    client.describe_target_groups.side_effect = None
    client.describe_target_groups.return_value = {
        "TargetGroups": [{"TargetGroupArn": "tg1"}, {"TargetGroupArn": "tg2"}]
    }
    empty = {"TargetHealthDescriptions": []}
    for second in ({}, _error(), _error("TargetGroupNotFound"), {"TargetHealthDescriptions": None}):
        client.describe_target_health.side_effect = [empty, second]
        assert scanner._count_registered_targets(client, "lb") is None
    client.describe_target_health.side_effect = [empty, empty]
    assert scanner._count_registered_targets(client, "lb") == 0
    client.describe_target_groups.return_value = {"TargetGroups": []}
    client.describe_load_balancers.return_value = {
        "LoadBalancers": [{"LoadBalancerArn": "lb", "State": {"Code": "active"}}]
    }
    client.describe_tags.side_effect = _error()
    (lb,) = scanner._fetch_load_balancers(client, "us-east-1")
    assert lb.metadata["registered_targets"] == 0 and lb.metadata["tags_known"] is False
    assert WorkloadDetector().classify_resource(lb, None).recommended_action == "no_action"


@pytest.mark.parametrize(
    "response,expected",
    [
        ({"VpcEndpoints": []}, False),
        ({}, None),
        ({"VpcEndpoints": [{}]}, None),
        ({"VpcEndpoints": [], "NextToken": "more"}, None),
        (_error(), None),
        (
            {
                "VpcEndpoints": [
                    {
                        "VpcId": "vpc",
                        "ServiceName": "com.amazonaws.us-east-1.s3",
                        "State": "available",
                        "VpcEndpointType": "Gateway",
                    }
                ]
            },
            True,
        ),
    ],
)
def test_endpoint_observation_cannot_override_missing_telemetry(demo_settings, response, expected):
    client = _client()
    client.describe_nat_gateways.return_value = {
        "NatGateways": [{"NatGatewayId": "nat", "VpcId": "vpc"}]
    }
    client.describe_vpc_endpoints.side_effect = [response]
    (nat,) = NetworkS3Scanner(settings=demo_settings)._fetch_nat_gateways(client, "us-east-1")
    assert nat.metadata["has_s3_gateway_endpoint"] is expected
    updated, verdicts = WorkloadDetector().analyze_findings([nat], {})
    assert (
        verdicts[0].workload_pattern == "unknown" and verdicts[0].recommended_action == "no_action"
    )
    assert updated[0].estimated_monthly_savings_usd == 0


@pytest.mark.parametrize(
    "failure", ["location", "lifecycle", "uploads", "parts", "pagination", "none"]
)
def test_s3_failures_and_scope(demo_settings, monkeypatch, failure):
    client = _client()
    monkeypatch.setattr(
        "nervstack.scanners.network_s3.create_boto_client", Mock(return_value=client)
    )
    client.list_buckets.return_value = {"Buckets": [{"Name": "bucket"}]}
    client.get_bucket_location.return_value = {"LocationConstraint": None}
    client.get_bucket_lifecycle_configuration.side_effect = _error(
        "AccessDenied" if failure == "lifecycle" else "NoSuchLifecycleConfiguration"
    )
    if failure == "location":
        client.get_bucket_location.side_effect = _error()
    if failure == "uploads":
        client.list_multipart_uploads.side_effect = _error()
    client.list_multipart_uploads.return_value = {
        "Uploads": [
            {"Key": "a", "UploadId": "1", "Initiated": datetime.now(UTC) - timedelta(days=10)},
            {"Key": "b", "UploadId": "2", "Initiated": datetime.now(UTC) - timedelta(days=14)},
        ],
        "IsTruncated": failure == "pagination",
    }
    part = {"Parts": [{"Size": 1024**3}]}
    client.list_parts.side_effect = [part, _error() if failure == "parts" else part]
    scanner = NetworkS3Scanner(settings=demo_settings)
    (bucket,) = scanner._fetch_s3_multipart_waste({"us-east-1"})
    meta = bucket.metadata
    if failure == "location":
        assert bucket.region == "unknown" and client.list_multipart_uploads.call_count == 0
    if failure == "parts":
        assert meta["stale_bytes"] == 1024**3
    assert meta["enumeration_complete"] is (failure in {"none", "lifecycle"})
    assert meta["has_abort_lifecycle"] is (None if failure in {"location", "lifecycle"} else False)
    assert bucket.estimated_monthly_savings_usd == 0
    verdict = WorkloadDetector().classify_resource(bucket, None)
    assert verdict.recommended_action == "no_action" and "scope" in verdict.rationale


def test_structural_lookups_propagate_guard_violations(demo_settings):
    client = _client()
    client.get_bucket_location.side_effect = AWSReadOnlyViolation("s3", "Denied")
    scanner = NetworkS3Scanner(settings=demo_settings)
    with pytest.raises(AWSReadOnlyViolation):
        scanner._resolve_bucket_region(client, "bucket")


@pytest.mark.parametrize("token", [0, "", " ", False])
def test_invalid_continuation_is_not_confirmed_absence(demo_settings, token):
    client = _client()
    client.describe_target_groups.return_value = {"TargetGroups": [], "NextMarker": token}
    scanner = NetworkS3Scanner(settings=demo_settings)
    assert scanner._count_registered_targets(client, "lb") is None


def test_failed_commitment_lookup_is_unknown(monkeypatch):
    from nervstack.scanners import commitments

    monkeypatch.setattr(commitments, "create_boto_client", Mock(side_effect=_error()))
    result = commitments.CommitmentAdvisor().analyze([], [])
    assert result["coh_recommendations_count"] is None
    assert result["savings_plans_coverage_pct"] is None


def test_demonstration_uses_one_closed_hour_across_rollover():
    anchor = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    with synthetic_aws(end_time=anchor + timedelta(minutes=59)) as seeded:
        assert seeded.metric_end == anchor
