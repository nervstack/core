"""Async regional scanner for EC2 instances, unattached EBS volumes, snapshots, and EIPs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.client import BaseClient

from cloudreaper.scanners.base import (
    BaseScanner,
    create_boto_client,
    extract_tags,
    gather_scoped,
    paginate_sync,
)
from cloudreaper.schemas import ResourceFinding, ResourceType

DEFAULT_STALE_SNAPSHOT_DAYS = 90


class EC2EBSScanner(BaseScanner):
    """Discovers running EC2 instances and orphaned EBS/snapshot/EIP waste per region."""

    def __init__(
        self,
        stale_snapshot_days: int = DEFAULT_STALE_SNAPSHOT_DAYS,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.stale_snapshot_days = stale_snapshot_days

    async def scan_region(self, region: str) -> list[ResourceFinding]:
        """Scan EC2, EBS volumes, snapshots, and Elastic IPs concurrently in one region."""
        client = create_boto_client("ec2", region)

        # Fetch unattached volumes first so snapshot scanning knows which source volumes are dead
        unattached_volumes = await self.runner.run_blocking(
            self._fetch_unattached_volumes, client, region
        )
        unattached_vol_ids = {vol.resource_id for vol in unattached_volumes}

        instances, gp2_volumes, snapshots, eips = await gather_scoped(
            self.runner.run_blocking(self._fetch_running_instances, client, region),
            self.runner.run_blocking(self._fetch_gp2_volumes, client, region),
            self.runner.run_blocking(
                self._fetch_stale_snapshots, client, region, unattached_vol_ids
            ),
            self.runner.run_blocking(self._fetch_unassociated_eips, client, region),
        )

        return [*instances, *unattached_volumes, *gp2_volumes, *snapshots, *eips]

    def _fetch_running_instances(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        reservations = paginate_sync(
            client,
            "describe_instances",
            "Reservations",
            Filters=[{"Name": "instance-state-name", "Values": ["running"]}],
        )

        for reservation in reservations:
            for inst in reservation.get("Instances", []):
                instance_id: str = inst["InstanceId"]
                instance_type: str = inst.get("InstanceType", "unknown")
                tags = extract_tags(inst.get("Tags"))
                monthly_cost = self.pricing.estimate_monthly_cost(
                    ResourceType.EC2_INSTANCE,
                    region=region,
                    instance_type_or_tier=instance_type,
                )
                launch_time = inst.get("LaunchTime")
                findings.append(
                    ResourceFinding(
                        resource_id=instance_id,
                        resource_type=ResourceType.EC2_INSTANCE,
                        region=region,
                        name=tags.get("Name"),
                        instance_type_or_tier=instance_type,
                        state=inst.get("State", {}).get("Name", "running"),
                        monthly_cost_usd=monthly_cost,
                        # Savings stay 0.0 until ML classifier rules out periodic batch jobs
                        estimated_monthly_savings_usd=0.0,
                        tags=tags,
                        metadata={
                            "availability_zone": inst.get("Placement", {}).get("AvailabilityZone"),
                            "vpc_id": inst.get("VpcId"),
                            "launch_time": launch_time.isoformat() if launch_time else None,
                        },
                    )
                )
        return findings

    def _fetch_unattached_volumes(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        volumes = paginate_sync(
            client,
            "describe_volumes",
            "Volumes",
            Filters=[{"Name": "status", "Values": ["available"]}],
        )

        for vol in volumes:
            vol_id: str = vol["VolumeId"]
            vol_type: str = vol.get("VolumeType", "gp3")
            size_gb: int = int(vol.get("Size", 0))
            tags = extract_tags(vol.get("Tags"))
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.EBS_VOLUME,
                region=region,
                size_gb=size_gb,
                volume_type=vol_type,
            )
            findings.append(
                ResourceFinding(
                    resource_id=vol_id,
                    resource_type=ResourceType.EBS_VOLUME,
                    region=region,
                    name=tags.get("Name"),
                    instance_type_or_tier=f"{vol_type}:{size_gb}GB",
                    state=vol.get("State", "available"),
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=monthly_cost,
                    tags=tags,
                    metadata={
                        "size_gb": size_gb,
                        "volume_type": vol_type,
                        "availability_zone": vol.get("AvailabilityZone"),
                    },
                )
            )
        return findings

    def _fetch_gp2_volumes(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        """Detect attached gp2 EBS volumes paying AWS's 20% legacy storage markup."""
        findings: list[ResourceFinding] = []
        volumes = paginate_sync(
            client,
            "describe_volumes",
            "Volumes",
            Filters=[
                {"Name": "status", "Values": ["in-use"]},
                {"Name": "volume-type", "Values": ["gp2"]},
            ],
        )
        for vol in volumes:
            attachments = vol.get("Attachments", [])
            if any(att.get("Device") in {"/dev/sda1", "/dev/xvda"} for att in attachments):
                continue
            vol_id: str = vol["VolumeId"]
            size_gb: int = int(vol.get("Size", 0))
            if size_gb <= 0:
                continue
            tags = extract_tags(vol.get("Tags"))
            gp2_cost = self.pricing.estimate_monthly_cost(
                ResourceType.EBS_VOLUME,
                region=region,
                size_gb=size_gb,
                volume_type="gp2",
            )
            gp3_cost = self.pricing.estimate_monthly_cost(
                ResourceType.EBS_VOLUME,
                region=region,
                size_gb=size_gb,
                volume_type="gp3",
            )
            savings = max(0.0, round(gp2_cost - gp3_cost, 2))
            findings.append(
                ResourceFinding(
                    resource_id=vol_id,
                    resource_type=ResourceType.EBS_VOLUME,
                    region=region,
                    name=tags.get("Name"),
                    instance_type_or_tier=f"gp2:{size_gb}GB",
                    state="in-use",
                    monthly_cost_usd=gp2_cost,
                    estimated_monthly_savings_usd=savings,
                    tags=tags,
                    metadata={
                        "size_gb": size_gb,
                        "volume_type": "gp2",
                        "target_volume_type": "gp3",
                        "availability_zone": vol.get("AvailabilityZone"),
                    },
                )
            )
        return findings

    def _fetch_stale_snapshots(
        self,
        client: BaseClient,
        region: str,
        unattached_vol_ids: set[str],
    ) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        cutoff = datetime.now(UTC) - timedelta(days=self.stale_snapshot_days)
        snapshots = paginate_sync(
            client,
            "describe_snapshots",
            "Snapshots",
            OwnerIds=["self"],
        )

        for snap in snapshots:
            snap_id: str = snap["SnapshotId"]
            source_vol_id: str = snap.get("VolumeId", "")
            start_time: datetime | None = snap.get("StartTime")
            if start_time and start_time.tzinfo is None:
                start_time = start_time.replace(tzinfo=UTC)

            is_aged = bool(start_time and start_time < cutoff)
            is_orphaned = source_vol_id in unattached_vol_ids
            if not (is_aged or is_orphaned):
                continue

            size_gb: int = int(snap.get("VolumeSize", 0))
            tags = extract_tags(snap.get("Tags"))
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.EBS_SNAPSHOT,
                region=region,
                size_gb=size_gb,
            )
            findings.append(
                ResourceFinding(
                    resource_id=snap_id,
                    resource_type=ResourceType.EBS_SNAPSHOT,
                    region=region,
                    name=tags.get("Name"),
                    instance_type_or_tier=f"snapshot:{size_gb}GB",
                    state=snap.get("State", "completed"),
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=monthly_cost,
                    tags=tags,
                    metadata={
                        "volume_id": source_vol_id,
                        "size_gb": size_gb,
                        "is_orphaned": is_orphaned,
                        "is_aged": is_aged,
                    },
                )
            )
        return findings

    def _fetch_unassociated_eips(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        addresses = paginate_sync(client, "describe_addresses", "Addresses")

        for addr in addresses:
            # Elastic IPs attached to an instance or NAT Gateway carry an AssociationId
            if addr.get("AssociationId"):
                continue

            alloc_id: str = addr.get("AllocationId") or addr.get("PublicIp", "unknown-eip")
            tags = extract_tags(addr.get("Tags"))
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.ELASTIC_IP,
                region=region,
            )
            findings.append(
                ResourceFinding(
                    resource_id=alloc_id,
                    resource_type=ResourceType.ELASTIC_IP,
                    region=region,
                    name=tags.get("Name") or addr.get("PublicIp"),
                    instance_type_or_tier="eip",
                    state="unassociated",
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=monthly_cost,
                    tags=tags,
                    metadata={"public_ip": addr.get("PublicIp")},
                )
            )
        return findings
