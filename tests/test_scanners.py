"""Integration and unit tests for async AWS scanners, pricing cache, and CloudWatch fetcher."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from cloudreaper.config import Settings
from cloudreaper.scanners.base import PricingCatalog
from cloudreaper.scanners.cloudwatch import CloudWatchMetricsFetcher
from cloudreaper.scanners.ec2_ebs import EC2EBSScanner
from cloudreaper.scanners.network_s3 import NetworkS3Scanner
from cloudreaper.scanners.rds import RDSScanner
from cloudreaper.schemas import ResourceType
from demo.seed_moto import SeededEnvironment, configure_mock_aws_env, seed_aws_resources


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
    configure_mock_aws_env()
    with mock_aws():
        yield seed_aws_resources()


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
            assert f.estimated_monthly_savings_usd == 40.0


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
    assert by_type[ResourceType.LOAD_BALANCER].estimated_monthly_savings_usd == 16.43

    assert by_type[ResourceType.S3_BUCKET].resource_id == "leaky-uploads-bucket"


def test_cloudwatch_fetcher_batching_and_chronological_order(
    seeded_aws: SeededEnvironment,
    demo_settings: Settings,
) -> None:
    """Verify batched GetMetricData alignment, sorting, and workload signal fidelity."""

    async def _run_pipeline() -> tuple[int, dict[str, list[float]], dict[str, list[datetime]]]:
        ec2, rds, net = await asyncio.gather(
            EC2EBSScanner(settings=demo_settings).scan_all_regions(),
            RDSScanner(settings=demo_settings).scan_all_regions(),
            NetworkS3Scanner(settings=demo_settings).scan_all_regions(),
        )
        all_findings = [*ec2, *rds, *net]
        series_map = await CloudWatchMetricsFetcher(settings=demo_settings).fetch_for_findings(
            all_findings, lookback_days=14
        )
        vals = {rid: s.values for rid, s in series_map.items()}
        times = {rid: s.timestamps for rid, s in series_map.items()}
        return len(all_findings), vals, times

    total_findings, values_map, times_map = asyncio.run(_run_pipeline())

    assert total_findings == 10
    assert len(values_map) == 5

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
