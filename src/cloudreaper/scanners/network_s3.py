"""Async scanner for idle NAT Gateways, empty Load Balancers, and S3 multipart leaks."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from cloudreaper.scanners.base import (
    BaseScanner,
    create_boto_client,
    extract_tags,
    gather_scoped,
    paginate_sync,
)
from cloudreaper.schemas import ResourceFinding, ResourceType

logger = logging.getLogger(__name__)

DEFAULT_MULTIPART_STALE_DAYS = 7
S3_GLOBAL_ENDPOINT_REGION = "us-east-1"
BYTES_PER_GIB = 1024**3


class NetworkS3Scanner(BaseScanner):
    """Discovers regional NAT/ELB waste and global S3 incomplete multipart uploads."""

    def __init__(
        self,
        stale_multipart_days: int = DEFAULT_MULTIPART_STALE_DAYS,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.stale_multipart_days = stale_multipart_days

    async def scan_region(self, region: str) -> list[ResourceFinding]:
        """Scan regional NAT Gateways and ALB/NLB load balancers concurrently."""
        ec2_client = create_boto_client("ec2", region)
        elbv2_client = create_boto_client("elbv2", region)

        nat_findings, elb_findings = await gather_scoped(
            self.runner.run_blocking(self._fetch_nat_gateways, ec2_client, region),
            self.runner.run_blocking(self._fetch_load_balancers, elbv2_client, region),
        )
        return [*nat_findings, *elb_findings]

    async def scan_all_regions(self, regions: list[str] | None = None) -> list[ResourceFinding]:
        """Scan regional network resources plus a single deduplicated global S3 pass."""
        target_regions = regions or self.settings.aws_regions
        regional_tasks = [self.scan_region(region) for region in target_regions]
        s3_task = self.runner.run_blocking(self._fetch_s3_multipart_waste, set(target_regions))

        results = await gather_scoped(*regional_tasks, s3_task)
        return [finding for batch in results for finding in batch]

    def _fetch_nat_gateways(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        # Note: describe_nat_gateways expects singular 'Filter', unlike describe_instances
        gateways = paginate_sync(
            client,
            "describe_nat_gateways",
            "NatGateways",
            Filter=[{"Name": "state", "Values": ["available"]}],
        )

        s3_endpoint_vpcs = self._get_vpcs_with_s3_gateway_endpoint(client, region)
        for gw in gateways:
            gw_id: str = gw["NatGatewayId"]
            vpc_id: str | None = gw.get("VpcId")
            tags = extract_tags(gw.get("Tags"))
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.NAT_GATEWAY,
                region=region,
            )
            findings.append(
                ResourceFinding(
                    resource_id=gw_id,
                    resource_type=ResourceType.NAT_GATEWAY,
                    region=region,
                    name=tags.get("Name") or gw_id,
                    instance_type_or_tier=gw.get("ConnectivityType", "public"),
                    state=gw.get("State", "available"),
                    monthly_cost_usd=monthly_cost,
                    # Savings stay 0.0 until CloudWatch BytesOutToDestination confirms traffic/idle
                    estimated_monthly_savings_usd=0.0,
                    tags=tags,
                    metadata={
                        "vpc_id": vpc_id,
                        "subnet_id": gw.get("SubnetId"),
                        "has_s3_gateway_endpoint": bool(vpc_id and vpc_id in s3_endpoint_vpcs),
                    },
                )
            )
        return findings

    def _get_vpcs_with_s3_gateway_endpoint(self, client: BaseClient, region: str) -> set[str]:
        """Return VPC IDs that already have a free S3 VPC Gateway Endpoint."""
        s3_service = f"com.amazonaws.{region}.s3"
        vpcs: set[str] = set()
        try:
            endpoints = paginate_sync(
                client,
                "describe_vpc_endpoints",
                "VpcEndpoints",
            )
            for ep in endpoints:
                if (
                    ep.get("ServiceName") == s3_service
                    and ep.get("VpcEndpointType", "Gateway") == "Gateway"
                    and ep.get("State", "available") == "available"
                    and ep.get("VpcId")
                ):
                    vpcs.add(str(ep["VpcId"]))
        except (BotoCoreError, ClientError) as exc:
            logger.debug("VPC endpoint lookup skipped in %s: %s", region, exc)
        return vpcs

    def _fetch_load_balancers(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        load_balancers = paginate_sync(client, "describe_load_balancers", "LoadBalancers")

        for lb in load_balancers:
            lb_arn: str = lb["LoadBalancerArn"]
            lb_name: str = lb.get("LoadBalancerName", lb_arn)
            lb_type: str = lb.get("Type", "application")
            state_code: str = lb.get("State", {}).get("Code", "active")
            if state_code != "active":
                continue

            total_targets = self._count_registered_targets(client, lb_arn)
            tags = self._fetch_lb_tags(client, lb_arn)
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.LOAD_BALANCER,
                region=region,
            )
            # Zero registered targets means structural waste with immediate 100% savings
            estimated_savings = monthly_cost if total_targets == 0 else 0.0

            findings.append(
                ResourceFinding(
                    resource_id=lb_arn,
                    resource_type=ResourceType.LOAD_BALANCER,
                    region=region,
                    name=tags.get("Name") or lb_name,
                    instance_type_or_tier=lb_type,
                    state=state_code,
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=estimated_savings,
                    tags=tags,
                    metadata={
                        "lb_name": lb_name,
                        "scheme": lb.get("Scheme"),
                        "vpc_id": lb.get("VpcId"),
                        "registered_targets": total_targets,
                    },
                )
            )
        return findings

    def _count_registered_targets(self, client: BaseClient, lb_arn: str) -> int:
        try:
            target_groups = paginate_sync(
                client,
                "describe_target_groups",
                "TargetGroups",
                LoadBalancerArn=lb_arn,
            )
            total = 0
            for tg in target_groups:
                tg_arn: str = tg["TargetGroupArn"]
                health_resp = client.describe_target_health(TargetGroupArn=tg_arn)  # type: ignore[attr-defined]
                total += len(health_resp.get("TargetHealthDescriptions", []))
            return total
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "TargetGroupNotFound":
                return 0
            logger.debug("Target group lookup failed for %s: %s", lb_arn, exc)
            return 0
        except BotoCoreError as exc:
            logger.debug("Target group lookup failed for %s: %s", lb_arn, exc)
            return 0

    def _fetch_lb_tags(self, client: BaseClient, lb_arn: str) -> dict[str, str]:
        try:
            resp = client.describe_tags(ResourceArns=[lb_arn])  # type: ignore[attr-defined]
            tag_descriptions = resp.get("TagDescriptions", [])
            if tag_descriptions:
                return extract_tags(tag_descriptions[0].get("Tags"))
        except (BotoCoreError, ClientError) as exc:
            logger.debug("Skipping ELB tag lookup for %s: %s", lb_arn, exc)
        return {}

    def _fetch_s3_multipart_waste(self, target_regions: set[str]) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        s3_client = create_boto_client("s3", S3_GLOBAL_ENDPOINT_REGION)
        cutoff = datetime.now(UTC) - timedelta(days=self.stale_multipart_days)

        try:
            buckets = s3_client.list_buckets().get("Buckets", [])  # type: ignore[attr-defined]
        except (BotoCoreError, ClientError) as exc:
            logger.debug("Unable to list S3 buckets: %s", exc)
            return findings

        for bucket in buckets:
            bucket_name: str = bucket["Name"]
            bucket_region = self._resolve_bucket_region(s3_client, bucket_name)
            if bucket_region not in target_regions:
                continue

            if self._has_abort_multipart_lifecycle(s3_client, bucket_name):
                continue

            stale_count, stale_bytes = self._measure_stale_uploads(s3_client, bucket_name, cutoff)
            if stale_count == 0:
                continue

            size_gb = round(stale_bytes / BYTES_PER_GIB, 4)
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.S3_BUCKET,
                region=bucket_region,
                size_gb=size_gb,
            )
            findings.append(
                ResourceFinding(
                    resource_id=bucket_name,
                    resource_type=ResourceType.S3_BUCKET,
                    region=bucket_region,
                    name=bucket_name,
                    instance_type_or_tier="incomplete_multipart",
                    state="active",
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=monthly_cost,
                    tags={},
                    metadata={
                        "stale_upload_count": stale_count,
                        "stale_bytes": stale_bytes,
                        "stale_size_gb": size_gb,
                    },
                )
            )
        return findings

    def _resolve_bucket_region(self, client: BaseClient, bucket_name: str) -> str:
        try:
            loc = client.get_bucket_location(Bucket=bucket_name).get("LocationConstraint")  # type: ignore[attr-defined]
            # AWS returns None for buckets hosted in us-east-1
            return str(loc) if loc else "us-east-1"
        except (BotoCoreError, ClientError):
            return "us-east-1"

    def _has_abort_multipart_lifecycle(self, client: BaseClient, bucket_name: str) -> bool:
        try:
            resp = client.get_bucket_lifecycle_configuration(Bucket=bucket_name)  # type: ignore[attr-defined]
            for rule in resp.get("Rules", []):
                if rule.get("Status") == "Enabled" and "AbortIncompleteMultipartUpload" in rule:
                    return True
        except (BotoCoreError, ClientError):
            return False
        return False

    def _measure_stale_uploads(
        self,
        client: BaseClient,
        bucket_name: str,
        cutoff: datetime,
    ) -> tuple[int, int]:
        stale_count = 0
        stale_bytes = 0
        try:
            uploads = paginate_sync(
                client,
                "list_multipart_uploads",
                "Uploads",
                Bucket=bucket_name,
            )
            for upload in uploads:
                initiated: datetime | None = upload.get("Initiated")
                if initiated and initiated.tzinfo is None:
                    initiated = initiated.replace(tzinfo=UTC)
                if not initiated or initiated >= cutoff:
                    continue

                stale_count += 1
                parts = paginate_sync(
                    client,
                    "list_parts",
                    "Parts",
                    Bucket=bucket_name,
                    Key=upload["Key"],
                    UploadId=upload["UploadId"],
                )
                stale_bytes += sum(int(part.get("Size", 0)) for part in parts)
        except (BotoCoreError, ClientError) as exc:
            logger.debug("Multipart upload scan skipped for %s: %s", bucket_name, exc)

        return stale_count, stale_bytes
