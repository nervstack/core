"""Async regional scanner for EC2 instances, unattached EBS volumes, snapshots, and EIPs."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from nervstack.aws_runtime import AuthenticationError, ProviderError, ScanWarning, provider_error
from nervstack.paths import PathError
from nervstack.scanners.base import (
    BaseScanner,
    create_boto_client,
    extract_tags,
    gather_scoped,
    paginate_sync,
)
from nervstack.schemas import ResourceFinding, ResourceType

DEFAULT_STALE_SNAPSHOT_DAYS = 90


def _inventory_tags(raw: list[dict[str, str]] | None) -> dict[str, str]:
    """An ignored or overwritten tag could hide a protection."""
    if raw is None:
        return {}
    if not isinstance(raw, list) or any(
        not isinstance(item, dict) or not item.get("Key") or not isinstance(item.get("Value"), str)
        for item in raw
    ):
        raise ValueError("Malformed inventory tags.")
    tags = extract_tags(raw)
    if len(tags) != len(raw):
        raise ValueError("Duplicate inventory tags.")
    return tags


class EC2EBSScanner(BaseScanner):
    """Collect running instances, storage and addresses in a region."""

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

        # Fetch unattached volumes first to annotate snapshot source state
        unattached_volumes = await self.runner.run_blocking(
            self._fetch_unattached_volumes, client, region
        )
        unattached_vol_ids = {
            vol.resource_id for vol in unattached_volumes if vol.state == "available"
        }

        instances, gp2_volumes, snapshots, eips = await gather_scoped(
            self.runner.run_blocking(self._fetch_running_instances, client, region),
            self.runner.run_blocking(self._fetch_gp2_volumes, client, region),
            self.runner.run_blocking(
                self._fetch_stale_snapshots, client, region, unattached_vol_ids
            ),
            self.runner.run_blocking(self._fetch_unassociated_eips, client, region),
        )

        # Corroborate a data attachment with the existing instance inventory.
        by_id = {instance.resource_id: instance for instance in instances}
        for volume in gp2_volumes:
            meta = volume.metadata
            instance = by_id.get(meta.get("instance_id", ""))
            meta["inventory_complete"] = (
                meta.get("inventory_complete") is True
                and instance is not None
                and instance.metadata.get("inventory_complete") is True
            )
            if instance and instance.state == "running":
                meta["instance_tags"] = instance.tags
                meta["root_device"] = instance.metadata.get("root_device")
                meta["instance_zone"] = instance.metadata.get("availability_zone")
        return [*instances, *unattached_volumes, *gp2_volumes, *snapshots, *eips]

    def _collect_inventory(
        self, region: str, operation: str, records: Iterator[ResourceFinding]
    ) -> list[ResourceFinding]:
        """Retain observations, but only a completed enumeration can support a gp3 review."""
        findings: dict[str, ResourceFinding] = {}
        complete = False
        try:
            for finding in records:
                if finding.resource_id in findings:
                    findings[finding.resource_id].metadata["identity_conflict"] = True
                    raise ValueError("Ambiguous inventory identity.")
                findings[finding.resource_id] = finding
            complete = True
        except PathError:
            raise
        except (
            BotoCoreError,
            ClientError,
            OSError,
            AttributeError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            error = provider_error(exc)
            if isinstance(error, AuthenticationError):
                raise error from None
            if self.capture:
                self.capture.gap(
                    "permission_denied" if error.status == 403 else "incomplete_inventory"
                )
            self.runner.warnings.append(
                ScanWarning(
                    scope=f"ec2:{region}:{operation}",
                    code="INCOMPLETE",
                    message="Incomplete EC2 inventory. Deferring gp3 review.",
                )
            )
        for finding in findings.values():
            finding.metadata["inventory_complete"] = complete
        return list(findings.values())

    def _fetch_running_instances(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        return self._collect_inventory(
            region, "describe_instances", self._running_instances(client, region)
        )

    def _running_instances(self, client: BaseClient, region: str) -> Iterator[ResourceFinding]:
        reservations = paginate_sync(
            client,
            "describe_instances",
            "Reservations",
            capture=self.capture,
            require_complete=True,
            Filters=[{"Name": "instance-state-name", "Values": ["running"]}],
        )

        for reservation in reservations:
            instances = reservation["Instances"]
            if not isinstance(instances, list) or not instances:
                raise ValueError("Missing or malformed EC2 instances.")
            for inst in instances:
                instance_id: str = inst["InstanceId"]
                instance_type: str = inst.get("InstanceType", "unknown")
                tags = _inventory_tags(inst.get("Tags"))
                monthly_cost = self.pricing.estimate_monthly_cost(
                    ResourceType.EC2_INSTANCE,
                    region=region,
                    instance_type_or_tier=instance_type,
                )
                launch_time = inst.get("LaunchTime")
                if self.capture:
                    self.capture.observe("ec2_instance", region, instance_id, inst)
                yield ResourceFinding(
                    resource_id=instance_id,
                    resource_type=ResourceType.EC2_INSTANCE,
                    region=region,
                    name=tags.get("Name"),
                    instance_type_or_tier=instance_type,
                    state=inst.get("State", {}).get("Name", "unknown"),
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    tags=tags,
                    metadata={
                        "availability_zone": inst.get("Placement", {}).get("AvailabilityZone"),
                        "vpc_id": inst.get("VpcId"),
                        "root_device": inst.get("RootDeviceName"),
                        "launch_time": launch_time.isoformat() if launch_time else None,
                    },
                )

    def _fetch_unattached_volumes(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        volumes = paginate_sync(
            client,
            "describe_volumes",
            "Volumes",
            capture=self.capture,
            Filters=[{"Name": "status", "Values": ["available"]}],
        )

        for vol in volumes:
            vol_id: str = vol["VolumeId"]
            vol_type: str = vol.get("VolumeType", "gp3")
            if self.capture:
                self.capture.observe("ebs_volume", region, vol_id, vol)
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
                    state="available"
                    if vol.get("State") == "available" and vol.get("Attachments") == []
                    else "unknown",
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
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
        """Collect gp2 data volumes and retain uncertain attachments for review."""
        volumes = self._collect_inventory(
            region, "describe_volumes", self._gp2_volumes(client, region)
        )
        # Check for conflicting IDs across all pages before excluding root devices.
        return [v for v in volumes if v.metadata["device"] not in ("/dev/sda1", "/dev/xvda")]

    def _gp2_volumes(self, client: BaseClient, region: str) -> Iterator[ResourceFinding]:
        volumes = paginate_sync(
            client,
            "describe_volumes",
            "Volumes",
            capture=self.capture,
            require_complete=True,
            Filters=[
                {"Name": "status", "Values": ["in-use"]},
                {"Name": "volume-type", "Values": ["gp2"]},
            ],
        )
        for vol in volumes:
            attachments = vol.get("Attachments")
            attachment = (
                attachments[0]
                if isinstance(attachments, list)
                and len(attachments) == 1
                and isinstance(attachments[0], dict)
                else {}
            )
            vol_id = vol["VolumeId"]
            if self.capture:
                self.capture.observe("ebs_volume", region, vol_id, vol)
            if attachment.get("VolumeId", vol_id) != vol_id or not isinstance(
                attachment.get("InstanceId"), str
            ):
                attachment = {}
            size_gb = vol.get("Size")
            if type(size_gb) is not int or size_gb <= 0:
                size_gb = 0
            tags = _inventory_tags(vol.get("Tags"))
            gp2_cost = self.pricing.estimate_monthly_cost(
                ResourceType.EBS_VOLUME,
                region=region,
                size_gb=size_gb,
                volume_type="gp2",
            )
            yield ResourceFinding(
                resource_id=vol_id,
                resource_type=ResourceType.EBS_VOLUME,
                region=region,
                name=tags.get("Name"),
                instance_type_or_tier=f"gp2:{size_gb}GB",
                state=vol.get("State", "unknown"),
                monthly_cost_usd=gp2_cost,
                estimated_monthly_savings_usd=0.0,
                tags=tags,
                metadata={
                    "size_gb": size_gb,
                    "volume_type": vol.get("VolumeType"),
                    "iops": vol.get("Iops"),
                    "multi_attach": vol.get("MultiAttachEnabled"),
                    "attachment_state": attachment.get("State"),
                    "device": attachment.get("Device"),
                    "instance_id": attachment.get("InstanceId"),
                    "availability_zone": vol.get("AvailabilityZone"),
                },
            )

    def _fetch_stale_snapshots(
        self,
        client: BaseClient,
        region: str,
        unattached_vol_ids: set[str],
    ) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=self.stale_snapshot_days)
        snapshots = paginate_sync(
            client,
            "describe_snapshots",
            "Snapshots",
            capture=self.capture,
            OwnerIds=["self"],
        )

        for snap in snapshots:
            snap_id: str = snap["SnapshotId"]
            source_vol_id = snap.get("VolumeId")
            start_time = snap.get("StartTime")
            if not isinstance(start_time, datetime):
                start_time = None
            elif start_time.tzinfo is None:
                start_time = start_time.replace(tzinfo=UTC)
            # Age and source state select inventory candidates only. Keep unknowns.
            if (
                start_time
                and start_time >= cutoff
                and source_vol_id
                and source_vol_id not in unattached_vol_ids
                and snap.get("State")
            ):
                continue
            size_gb = snap.get("VolumeSize")
            if type(size_gb) is not int or size_gb < 0:
                size_gb = None
            tags = extract_tags(snap.get("Tags"))
            if self.capture:
                self.capture.observe("ebs_snapshot", region, snap_id, snap)
            monthly_cost = self.pricing.estimate_monthly_cost(
                ResourceType.EBS_SNAPSHOT,
                region=region,
                size_gb=size_gb or 0,
            )
            findings.append(
                ResourceFinding(
                    resource_id=snap_id,
                    resource_type=ResourceType.EBS_SNAPSHOT,
                    region=region,
                    name=tags.get("Name"),
                    instance_type_or_tier=f"snapshot:{size_gb}GB" if size_gb else "snapshot",
                    state=snap.get("State") or "unknown",
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    tags=tags,
                    metadata={
                        "volume_id": source_vol_id,
                        "size_gb": size_gb,
                        "source_volume_state": "available"
                        if source_vol_id in unattached_vol_ids
                        else "unknown",
                        "age_days": (now - start_time).days if start_time else None,
                        "is_aged": start_time < cutoff if start_time else None,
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

            association_fields = (
                "AssociationId",
                "InstanceId",
                "NetworkInterfaceId",
                "PrivateIpAddress",
            )
            unassociated = (
                addr.get("Domain") == "vpc"
                and addr.get("AllocationId")
                and addr.get("PublicIp")
                and not any(key in addr for key in association_fields)
            )
            alloc_id = addr.get("AllocationId") or addr.get("PublicIp")
            if not alloc_id:
                raise ProviderError("Cannot verify an Elastic IP identifier.")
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
                    state="unassociated" if unassociated else "unknown",
                    monthly_cost_usd=monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    tags=tags,
                    metadata={"public_ip": addr.get("PublicIp")},
                )
            )
        return findings
