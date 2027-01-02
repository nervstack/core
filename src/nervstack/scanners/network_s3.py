"""Async scanner for idle NAT Gateways, empty Load Balancers, and S3 multipart leaks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from nervstack.aws_runtime import (
    MAX_REQUESTS,
    AuthenticationError,
    ProviderError,
    ScanWarning,
    provider_error,
)
from nervstack.providers.relationships import ASSOCIATION, TARGET, Record
from nervstack.scanners.base import (
    BaseScanner,
    create_boto_client,
    extract_tags,
    gather_scoped,
    paginate_sync,
)
from nervstack.schemas import ResourceFinding, ResourceType

DEFAULT_MULTIPART_STALE_DAYS = 7
S3_GLOBAL_ENDPOINT_REGION = "us-east-1"
BYTES_PER_GIB = 1024**3
_LOOKUP_ERRORS = (
    BotoCoreError,
    ClientError,
    OSError,
    KeyError,
    TypeError,
    ValueError,
    AttributeError,
)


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
        regional_tasks = self.runner.gather_tolerant(
            [(f"network:{region}", self.scan_region(region)) for region in target_regions]
        )
        s3_task = self.runner.run_blocking(self._fetch_s3_multipart_waste, set(target_regions))

        results = await gather_scoped(regional_tasks, s3_task)
        return [finding for batch in results for finding in batch]

    def _fetch_nat_gateways(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        # Note: describe_nat_gateways expects singular 'Filter', unlike describe_instances
        gateways = paginate_sync(
            client,
            "describe_nat_gateways",
            "NatGateways",
            capture=self.capture,
            Filter=[{"Name": "state", "Values": ["available"]}],
        )

        s3_endpoint_vpcs = self._get_vpcs_with_s3_gateway_endpoint(client, region)
        for gw in gateways:
            gw_id: str = gw["NatGatewayId"]
            if self.capture:
                self.capture.observe("nat_gateway", region, gw_id, gw)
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
                    state=gw.get("State", "unknown"),
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    tags=tags,
                    metadata={
                        "vpc_id": vpc_id,
                        "subnet_id": gw.get("SubnetId"),
                        "has_s3_gateway_endpoint": vpc_id in s3_endpoint_vpcs
                        if vpc_id and s3_endpoint_vpcs is not None
                        else None,
                    },
                )
            )
        return findings

    def _get_vpcs_with_s3_gateway_endpoint(
        self, client: BaseClient, region: str
    ) -> set[str] | None:
        """Return VPC IDs that already have a free S3 VPC Gateway Endpoint."""
        s3_service = f"com.amazonaws.{region}.s3"
        vpcs: set[str] = set()
        try:
            endpoints = paginate_sync(
                client,
                "describe_vpc_endpoints",
                "VpcEndpoints",
                require_complete=True,
            )
            for ep in endpoints:
                if not all(
                    isinstance(ep.get(k), str) and ep[k]
                    for k in ("ServiceName", "VpcEndpointType", "State", "VpcId")
                ):
                    return None
                if ep["ServiceName"] == s3_service and ep["VpcEndpointType"] == "Gateway":
                    if ep["State"] != "available":
                        return None
                    vpcs.add(ep["VpcId"])
        except _LOOKUP_ERRORS:
            return None
        return vpcs

    def _fetch_load_balancers(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        load_balancers = paginate_sync(
            client, "describe_load_balancers", "LoadBalancers", capture=self.capture
        )

        for lb in load_balancers:
            lb_arn: str = lb["LoadBalancerArn"]
            lb_name: str = lb.get("LoadBalancerName", lb_arn)
            lb_type: str = lb.get("Type", "application")
            state_code: str = lb.get("State", {}).get("Code", "unknown")
            if state_code not in {"active", "unknown"}:
                continue

            record = self.capture.load_balancer(region, lb_arn, lb) if self.capture else None
            total_targets = self._count_registered_targets(client, lb_arn, record)
            if record:
                self.capture.save(record)
            tags = self._fetch_lb_tags(client, lb_arn)
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.LOAD_BALANCER,
                region=region,
            )

            findings.append(
                ResourceFinding(
                    resource_id=lb_arn,
                    resource_type=ResourceType.LOAD_BALANCER,
                    region=region,
                    name=(tags or {}).get("Name") or lb_name,
                    instance_type_or_tier=lb_type,
                    state=state_code,
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    tags=tags or {},
                    metadata={
                        "tags_known": tags is not None,
                        "lb_name": lb_name,
                        "scheme": lb.get("Scheme"),
                        "vpc_id": lb.get("VpcId"),
                        "registered_targets": total_targets,
                    },
                )
            )
        return findings

    def _count_registered_targets(
        self, client: BaseClient, lb_arn: str, record: Record | None = None
    ) -> int | None:
        """Count every registration, retaining valid observations on partial failure."""
        total = 0
        complete = True
        seen = set()
        try:
            for tg in paginate_sync(
                client,
                "describe_target_groups",
                "TargetGroups",
                require_complete=True,
                LoadBalancerArn=lb_arn,
            ):
                if record:
                    record.observed_at = self.capture.timestamp()
                arn = tg.get("TargetGroupArn")
                if not isinstance(arn, str) or not arn or len(arn) > 256 or arn in seen:
                    if record:
                        record.gap(ASSOCIATION, "malformed", True)
                    complete = False
                    continue
                if len(seen) >= MAX_REQUESTS:
                    raise ProviderError(
                        "AWS request limit reached. Select fewer regions and retry."
                    )
                seen.add(arn)
                group = self.capture.group(record, tg) if record else None
                if record and not group:
                    complete = False
                    continue
                try:
                    targets = client.describe_target_health(TargetGroupArn=arn).get(
                        "TargetHealthDescriptions"
                    )
                    if group:
                        group.observed_at = self.capture.timestamp()
                    if not isinstance(targets, list):
                        complete = False
                        if group:
                            group.gap(TARGET, "missing_field" if targets is None else "malformed")
                        continue
                    total += len(targets)
                    for row in targets:
                        target = row.get("Target") if isinstance(row, dict) else None
                        if (
                            not isinstance(target, dict)
                            or not isinstance(target.get("Id"), str)
                            or not target["Id"].strip()
                        ):
                            complete = False
                            if group:
                                group.gap(TARGET, "malformed", True)
                        elif group and not group.overflow:
                            group.registration(target, tg.get("TargetType"))
                except _LOOKUP_ERRORS as exc:
                    complete = False
                    self._target_failure(group, TARGET, exc)
                finally:
                    if group:
                        self.capture.save(group)
        except _LOOKUP_ERRORS as exc:
            self._target_failure(record, ASSOCIATION, exc)
            return None
        return total if complete else None

    def _target_failure(self, record, name, exc):
        error = provider_error(exc)
        if isinstance(error, AuthenticationError):
            raise error from None
        if record:
            reason = (
                "permission_denied"
                if error.status == 403
                else ("pagination" if name == ASSOCIATION else "lookup_failed")
            )
            record.observed_at = self.capture.timestamp()
            record.gap(name, reason)

    def _fetch_lb_tags(self, client: BaseClient, lb_arn: str) -> dict[str, str] | None:
        try:
            resp = client.describe_tags(ResourceArns=[lb_arn])
            for entry in resp["TagDescriptions"]:
                if entry["ResourceArn"] == lb_arn:
                    return extract_tags(entry["Tags"])
        except _LOOKUP_ERRORS as exc:
            self._target_failure(None, None, exc)
            return None
        return None

    def _fetch_s3_multipart_waste(self, target_regions: set[str]) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        s3_client = create_boto_client("s3", S3_GLOBAL_ENDPOINT_REGION)
        cutoff = datetime.now(UTC) - timedelta(days=self.stale_multipart_days)

        try:
            buckets = list(
                paginate_sync(s3_client, "list_buckets", "Buckets", require_complete=True)
            )
        except _LOOKUP_ERRORS:
            self.runner.warnings.append(
                ScanWarning(scope="s3", code="INCOMPLETE", message="Bucket enumeration failed.")
            )
            return findings

        for bucket in buckets:
            bucket_name = bucket["Name"]
            region = self._resolve_bucket_region(s3_client, bucket_name)
            if region and region not in target_regions:
                continue
            lifecycle = None
            count, size, complete = 0, 0, False
            if region:
                lifecycle = self._has_abort_multipart_lifecycle(s3_client, bucket_name)
                count, size, complete = self._measure_stale_uploads(s3_client, bucket_name, cutoff)
                if complete and not count:
                    continue

            size_gb = round(size / BYTES_PER_GIB, 4)
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.S3_BUCKET,
                region=region or "unknown",
                size_gb=size_gb,
            )
            findings.append(
                ResourceFinding(
                    resource_id=bucket_name,
                    resource_type=ResourceType.S3_BUCKET,
                    region=region or "unknown",
                    name=bucket_name,
                    instance_type_or_tier="incomplete_multipart",
                    state="active" if region else "unknown",
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    metadata={
                        "has_abort_lifecycle": lifecycle,
                        "enumeration_complete": complete,
                        "stale_upload_count": count,
                        "stale_bytes": size,
                        "stale_size_gb": size_gb,
                    },
                )
            )
        return findings

    def _resolve_bucket_region(self, client: BaseClient, bucket_name: str) -> str | None:
        try:
            loc = client.get_bucket_location(Bucket=bucket_name)["LocationConstraint"]
            if loc is None:
                return "us-east-1"
            if isinstance(loc, str) and loc:
                return "eu-west-1" if loc == "EU" else loc
        except _LOOKUP_ERRORS:
            return None
        return None

    def _has_abort_multipart_lifecycle(self, client: BaseClient, bucket_name: str) -> bool | None:
        try:
            rules = client.get_bucket_lifecycle_configuration(Bucket=bucket_name)["Rules"]
            if not isinstance(rules, list) or not rules:
                return None
            for rule in rules:
                if rule["Status"] not in {"Enabled", "Disabled"}:
                    return None
                if rule["Status"] == "Enabled" and "AbortIncompleteMultipartUpload" in rule:
                    return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchLifecycleConfiguration":
                return False
            return None
        except _LOOKUP_ERRORS:
            return None
        return False

    def _measure_stale_uploads(
        self,
        client: BaseClient,
        bucket_name: str,
        cutoff: datetime,
    ) -> tuple[int, int, bool]:
        stale_count = stale_bytes = 0
        try:
            uploads = paginate_sync(
                client,
                "list_multipart_uploads",
                "Uploads",
                Bucket=bucket_name,
                require_complete=True,
            )
            for upload in uploads:
                initiated = upload["Initiated"]
                if not isinstance(initiated, datetime) or initiated.utcoffset() is None:
                    return stale_count, stale_bytes, False
                if initiated >= cutoff:
                    continue
                stale_count += 1
                parts = paginate_sync(
                    client,
                    "list_parts",
                    "Parts",
                    Bucket=bucket_name,
                    Key=upload["Key"],
                    UploadId=upload["UploadId"],
                    require_complete=True,
                )
                for part in parts:
                    if type(part["Size"]) is not int or part["Size"] < 0:
                        return stale_count, stale_bytes, False
                    stale_bytes += part["Size"]
        except _LOOKUP_ERRORS:
            return stale_count, stale_bytes, False
        return stale_count, stale_bytes, True
