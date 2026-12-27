"""Deterministic multi-region moto AWS environment & CloudWatch metric seeder."""

from __future__ import annotations

import hashlib
import os
import secrets
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TypeVar
from unittest.mock import patch

import boto3
from botocore.httpsession import URLLib3Session
from moto import mock_aws, settings

from nervstack.aws_runtime import exclusive_aws_access
from nervstack.schemas import MetricSeries

T = TypeVar("T")

PRIMARY_REGION = "us-east-1"
SECONDARY_REGION = "us-west-2"
CLOUDWATCH_MAX_DAYS = 14
CLOUDWATCH_BATCH_SIZE = 100
_provisioning = ContextVar("moto_provisioning", default=False)


@dataclass(frozen=True)
class SeededEnvironment:
    """Immutable manifest of dynamically created mock AWS resource IDs."""

    regions: tuple[str, ...]
    zombie_instance_ids: list[str]
    batch_instance_id: str
    unattached_volume_ids: list[str]
    stale_snapshot_ids: list[str]
    nat_gateway_id: str
    rds_instance_id: str
    total_metric_points_published: int
    metric_end: datetime | None = None


def _block_demo_send(*args: object, **kwargs: object) -> None:
    raise RuntimeError("Demo is offline")


def _require_provisioning() -> None:
    if not _provisioning.get() or URLLib3Session.send is not _block_demo_send:
        raise RuntimeError("Fixture provisioning requires the offline Moto sandbox")


@contextmanager
def synthetic_aws(
    seed: int = 42, *, end_time: datetime | None = None
) -> Iterator[SeededEnvironment]:
    """Seed only inside in-process Moto and fail closed if a request escapes it."""
    if settings.TEST_SERVER_MODE or settings.is_test_proxy_mode():
        raise RuntimeError("The demo requires in-process Moto")
    with exclusive_aws_access(), patch.dict(os.environ):
        for key in list(os.environ):
            if key.startswith("AWS_"):
                del os.environ[key]
        os.environ.update(
            AWS_CONFIG_FILE=os.devnull,
            AWS_SHARED_CREDENTIALS_FILE=os.devnull,
            AWS_EC2_METADATA_DISABLED="true",
            AWS_DEFAULT_REGION=PRIMARY_REGION,
        )
        with (
            patch.object(URLLib3Session, "send", _block_demo_send),
            mock_aws(),
        ):
            # Only this synchronous setup may provision. Workers and the yielded
            # context must not inherit permission to run the seeder again.
            token = _provisioning.set(True)
            try:
                manifest = _seed_aws_resources(seed, end_time)
            finally:
                _provisioning.reset(token)
            yield manifest


def _chunked(items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    """Yield fixed-size slices compatible with Python 3.11+."""
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _deterministic_jitter(seed: int, step: int, low: float, high: float) -> float:
    """Generate reproducible floating-point noise without non-crypto PRNGs."""
    digest = hashlib.sha256(f"{seed}:{step}".encode()).digest()
    unit = int.from_bytes(digest[:8], "big") / (2**64 - 1)
    return round(low + unit * (high - low), 2)


def build_hourly_series(
    resource_id: str,
    metric_name: str,
    unit: str,
    hours: int,
    pattern: str,
    end_time: datetime | None = None,
    seed: int = 42,
    region: str = PRIMARY_REGION,
) -> MetricSeries:
    """Construct an aligned hourly MetricSeries for zombie, batch, or zero workloads."""
    anchor = (end_time or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0)
    start_time = anchor - timedelta(hours=hours)

    timestamps: list[datetime] = []
    values: list[float] = []

    for step in range(hours):
        ts = start_time + timedelta(hours=step)
        timestamps.append(ts)

        if pattern == "zombie":
            val = _deterministic_jitter(seed, step, 0.3, 1.8)
        elif pattern == "periodic_batch":
            is_sunday_window = ts.weekday() == 6 and 2 <= ts.hour <= 4
            if is_sunday_window:
                val = _deterministic_jitter(seed, step, 84.0, 95.0)
            else:
                val = _deterministic_jitter(seed, step, 0.5, 1.5)
        elif pattern == "zero":
            val = 0.0
        else:
            msg = f"Unsupported synthetic metric pattern: {pattern}"
            raise ValueError(msg)

        values.append(val)

    return MetricSeries(
        resource_id=resource_id,
        metric_name=metric_name,
        unit=unit,
        period_seconds=3600,
        region=region,
        requested_start=start_time,
        requested_end=anchor,
        collection_complete=True,
        timestamps=timestamps,
        values=values,
    )


def _publish_metric_series(
    cw_client: object,
    namespace: str,
    dimension_name: str,
    series: MetricSeries,
) -> int:
    """Push a MetricSeries into CloudWatch in AWS-compliant batches of 100 points."""
    _require_provisioning()
    metric_data = [
        {
            "MetricName": series.metric_name,
            "Dimensions": [{"Name": dimension_name, "Value": series.resource_id}],
            "Timestamp": ts,
            "Value": val,
            "Unit": series.unit,
        }
        for ts, val in zip(series.timestamps, series.values, strict=True)
    ]

    for batch in _chunked(metric_data, CLOUDWATCH_BATCH_SIZE):
        cw_client.put_metric_data(Namespace=namespace, MetricData=list(batch))  # type: ignore[attr-defined]

    return len(metric_data)


def _seed_aws_resources(seed: int, end_time: datetime | None = None) -> SeededEnvironment:
    """Provision multi-region AWS waste and 14-day CloudWatch metrics inside moto."""
    _require_provisioning()
    # Only Moto's disposable credentials are visible inside this context.
    session = boto3.Session()
    ec2_primary = session.client("ec2", region_name=PRIMARY_REGION)
    ec2_secondary = session.client("ec2", region_name=SECONDARY_REGION)
    rds_primary = session.client("rds", region_name=PRIMARY_REGION)
    cw_primary = session.client("cloudwatch", region_name=PRIMARY_REGION)
    cw_secondary = session.client("cloudwatch", region_name=SECONDARY_REGION)

    # 1. Primary region VPC + Subnet + EIP + Idle NAT Gateway
    vpc_id = ec2_primary.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet_id = ec2_primary.create_subnet(VpcId=vpc_id, CidrBlock="10.0.1.0/24")["Subnet"][
        "SubnetId"
    ]
    eip_alloc = ec2_primary.allocate_address(Domain="vpc")["AllocationId"]
    nat_gw = ec2_primary.create_nat_gateway(
        SubnetId=subnet_id,
        AllocationId=eip_alloc,
        TagSpecifications=[
            {
                "ResourceType": "natgateway",
                "Tags": [
                    {"Key": "Name", "Value": "sandbox-unused-nat"},
                    {"Key": "Service", "Value": "networking"},
                    {"Key": "Environment", "Value": "sandbox"},
                ],
            }
        ],
    )["NatGateway"]
    nat_gateway_id: str = nat_gw["NatGatewayId"]

    # 2. Primary region EC2: 1 zombie m5.2xlarge + 1 Sunday batch c5.xlarge
    zombie_1_id: str = ec2_primary.run_instances(
        ImageId="ami-00000000000000000",
        InstanceType="m5.2xlarge",
        MinCount=1,
        MaxCount=1,
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "Name", "Value": "legacy-etl-worker-01"},
                    {"Key": "Service", "Value": "etl"},
                    {"Key": "Environment", "Value": "staging"},
                ],
            }
        ],
    )["Instances"][0]["InstanceId"]

    batch_id: str = ec2_primary.run_instances(
        ImageId="ami-00000000000000000",
        InstanceType="c5.xlarge",
        MinCount=1,
        MaxCount=1,
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "Name", "Value": "sunday-billing-aggregator"},
                    {"Key": "Service", "Value": "billing"},
                    {"Key": "Workload", "Value": "batch"},
                    {"Key": "Environment", "Value": "production"},
                ],
            }
        ],
    )["Instances"][0]["InstanceId"]

    # 3. Secondary region EC2: 2nd zombie m5.2xlarge
    zombie_2_id: str = ec2_secondary.run_instances(
        ImageId="ami-00000000000000000",
        InstanceType="m5.2xlarge",
        MinCount=1,
        MaxCount=1,
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "Name", "Value": "legacy-etl-worker-02"},
                    {"Key": "Service", "Value": "etl"},
                    {"Key": "Environment", "Value": "staging"},
                ],
            }
        ],
    )["Instances"][0]["InstanceId"]

    # 4. Three unattached 500 GB gp3 EBS volumes across regions
    unattached_volumes: list[str] = []
    volume_specs = [
        (ec2_primary, f"{PRIMARY_REGION}a", "orphaned-kafka-vol-01"),
        (ec2_primary, f"{PRIMARY_REGION}b", "orphaned-kafka-vol-02"),
        (ec2_secondary, f"{SECONDARY_REGION}a", "orphaned-kafka-vol-03"),
    ]
    for client, az, vol_name in volume_specs:
        vol_id: str = client.create_volume(
            AvailabilityZone=az,
            Size=500,
            VolumeType="gp3",
            TagSpecifications=[
                {
                    "ResourceType": "volume",
                    "Tags": [
                        {"Key": "Name", "Value": vol_name},
                        {"Key": "Service", "Value": "streaming"},
                        {"Key": "Environment", "Value": "staging"},
                    ],
                }
            ],
        )["VolumeId"]
        unattached_volumes.append(vol_id)

    # 5. Two snapshots of an available volume
    stale_snapshots: list[str] = []
    for snap_name in ("legacy-db-backup-2025-q1", "legacy-db-backup-2025-q2"):
        snap_id: str = ec2_primary.create_snapshot(
            VolumeId=unattached_volumes[0],
            Description=f"Recovery snapshot {snap_name}",
            TagSpecifications=[
                {
                    "ResourceType": "snapshot",
                    "Tags": [{"Key": "Name", "Value": snap_name}],
                }
            ],
        )["SnapshotId"]
        stale_snapshots.append(snap_id)

    # 6. Idle db.r5.xlarge RDS PostgreSQL instance
    rds_id = "legacy-reporting-postgres"
    rds_primary.create_db_instance(
        DBInstanceIdentifier=rds_id,
        DBInstanceClass="db.r5.xlarge",
        Engine="postgres",
        AllocatedStorage=200,
        MasterUsername="admin_user",
        MasterUserPassword=secrets.token_urlsafe(24),
        Tags=[
            {"Key": "Name", "Value": rds_id},
            {"Key": "Service", "Value": "analytics"},
            {"Key": "Environment", "Value": "staging"},
        ],
    )

    # 7. Publish 14-day (336h) hourly CloudWatch metrics (max window accepted by PutMetricData)
    cw_hours = CLOUDWATCH_MAX_DAYS * 24
    now = (end_time or datetime.now(UTC)).astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    total_points = 0

    total_points += _publish_metric_series(
        cw_primary,
        "AWS/EC2",
        "InstanceId",
        build_hourly_series(
            zombie_1_id, "CPUUtilization", "Percent", cw_hours, "zombie", now, seed
        ),
    )
    total_points += _publish_metric_series(
        cw_secondary,
        "AWS/EC2",
        "InstanceId",
        build_hourly_series(
            zombie_2_id,
            "CPUUtilization",
            "Percent",
            cw_hours,
            "zombie",
            now,
            seed + 1,
            SECONDARY_REGION,
        ),
    )
    total_points += _publish_metric_series(
        cw_primary,
        "AWS/EC2",
        "InstanceId",
        build_hourly_series(
            batch_id, "CPUUtilization", "Percent", cw_hours, "periodic_batch", now, seed + 2
        ),
    )
    total_points += _publish_metric_series(
        cw_primary,
        "AWS/NATGateway",
        "NatGatewayId",
        build_hourly_series(
            nat_gateway_id, "BytesOutToDestination", "Bytes", cw_hours, "zero", now, seed
        ),
    )
    total_points += _publish_metric_series(
        cw_primary,
        "AWS/RDS",
        "DBInstanceIdentifier",
        build_hourly_series(rds_id, "DatabaseConnections", "Count", cw_hours, "zero", now, seed),
    )

    return SeededEnvironment(
        regions=(PRIMARY_REGION, SECONDARY_REGION),
        zombie_instance_ids=[zombie_1_id, zombie_2_id],
        batch_instance_id=batch_id,
        unattached_volume_ids=unattached_volumes,
        stale_snapshot_ids=stale_snapshots,
        nat_gateway_id=nat_gateway_id,
        rds_instance_id=rds_id,
        total_metric_points_published=total_points,
        metric_end=now,
    )


def generate_30day_demo_metrics(
    env: SeededEnvironment,
    lookback_days: int = 30,
    seed: int = 42,
) -> list[MetricSeries]:
    """Generate full 30-day (720h) MetricSeries vectors for ML seasonality analysis."""
    hours = lookback_days * 24
    now = datetime.now(UTC)
    return [
        build_hourly_series(
            env.zombie_instance_ids[0], "CPUUtilization", "Percent", hours, "zombie", now, seed
        ),
        build_hourly_series(
            env.zombie_instance_ids[1],
            "CPUUtilization",
            "Percent",
            hours,
            "zombie",
            now,
            seed + 1,
            SECONDARY_REGION,
        ),
        build_hourly_series(
            env.batch_instance_id,
            "CPUUtilization",
            "Percent",
            hours,
            "periodic_batch",
            now,
            seed + 2,
        ),
        build_hourly_series(
            env.nat_gateway_id, "BytesOutToDestination", "Bytes", hours, "zero", now, seed
        ),
        build_hourly_series(
            env.rds_instance_id, "DatabaseConnections", "Count", hours, "zero", now, seed
        ),
    ]


if __name__ == "__main__":
    with synthetic_aws() as seeded:
        print("Synthetic AWS demo")
        series_30d = generate_30day_demo_metrics(seeded)
        print("Regions:", seeded.regions)
        print("Zombie EC2 IDs:", seeded.zombie_instance_ids)
        print("Sunday Batch EC2 ID:", seeded.batch_instance_id)
        print("Unattached EBS IDs:", seeded.unattached_volume_ids)
        print("Stale Snapshot IDs:", seeded.stale_snapshot_ids)
        print("Idle NAT Gateway ID:", seeded.nat_gateway_id)
        print("Idle RDS ID:", seeded.rds_instance_id)
        print("CloudWatch points published (14d):", seeded.total_metric_points_published)
        print(
            "30-day ML series generated:",
            len(series_30d),
            f"({len(series_30d[0].values)}h each)",
        )
