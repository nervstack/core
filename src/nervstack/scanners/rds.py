"""Async regional scanner for RDS database instances and idle read replicas."""

from __future__ import annotations

from botocore.client import BaseClient

from nervstack.scanners.base import (
    BaseScanner,
    create_boto_client,
    extract_tags,
    paginate_sync,
)
from nervstack.schemas import ResourceFinding, ResourceType

RDS_STORAGE_GB_MONTHLY_USD = 0.115
SKIPPED_DB_STATUSES = {"deleting", "stopped", "failed"}


class RDSScanner(BaseScanner):
    """Discovers active RDS primary instances and read replicas per region."""

    async def scan_region(self, region: str) -> list[ResourceFinding]:
        """Scan all RDS DB instances in a single AWS region."""
        client = create_boto_client("rds", region)
        return await self.runner.run_blocking(self._fetch_db_instances, client, region)

    def _fetch_db_instances(self, client: BaseClient, region: str) -> list[ResourceFinding]:
        findings: list[ResourceFinding] = []
        instances = paginate_sync(
            client, "describe_db_instances", "DBInstances", capture=self.capture
        )

        for db in instances:
            status: str = db.get("DBInstanceStatus", "unknown")
            if status.lower() in SKIPPED_DB_STATUSES:
                continue

            db_id: str = db["DBInstanceIdentifier"]
            if self.capture:
                self.capture.observe("rds_instance", region, db_id, db)
            db_class: str = db.get("DBInstanceClass", "unknown")
            engine: str = db.get("Engine", "unknown")
            allocated_gb: int = int(db.get("AllocatedStorage", 0))
            multi_az: bool = bool(db.get("MultiAZ", False))
            replica_source: str | None = db.get("ReadReplicaSourceDBInstanceIdentifier") or db.get(
                "ReadReplicaSourceDBClusterIdentifier"
            )
            tags = extract_tags(db.get("TagList"))

            compute_cost = self.pricing.estimate_monthly_cost(
                ResourceType.RDS_INSTANCE,
                region=region,
                instance_type_or_tier=db_class,
            )
            if multi_az:
                compute_cost *= 2.0

            storage_cost = float(allocated_gb) * RDS_STORAGE_GB_MONTHLY_USD
            total_monthly_cost = round(compute_cost + storage_cost, 2)

            findings.append(
                ResourceFinding(
                    resource_id=db_id,
                    resource_type=ResourceType.RDS_INSTANCE,
                    region=region,
                    name=tags.get("Name") or db_id,
                    instance_type_or_tier=db_class,
                    state=status,
                    monthly_cost_usd=total_monthly_cost,
                    estimated_monthly_savings_usd=0.0,
                    tags=tags,
                    metadata={
                        **({"arn": db["DBInstanceArn"]} if db.get("DBInstanceArn") else {}),
                        "engine": engine,
                        "engine_version": db.get("EngineVersion"),
                        "allocated_storage_gb": allocated_gb,
                        "multi_az": db.get("MultiAZ"),
                        "deletion_protection": db.get("DeletionProtection"),
                        "read_replicas": db.get("ReadReplicaDBInstanceIdentifiers"),
                        "replica_clusters": db.get("ReadReplicaDBClusterIdentifiers"),
                        "replica_mode": db.get("ReplicaMode"),
                        "secondary_availability_zone": db.get("SecondaryAvailabilityZone"),
                        "is_read_replica": replica_source is not None,
                        "replica_source": replica_source,
                    },
                )
            )
        return findings
