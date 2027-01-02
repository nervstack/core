"""Strict Pydantic v2 domain schemas and safety invariants for NervStack."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_validator,
    model_validator,
)


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def _ensure_utc(value: datetime) -> datetime:
    """Normalize naive or offset datetimes into UTC."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


UTCDatetime = Annotated[datetime, AfterValidator(_ensure_utc)]


class ResourceType(StrEnum):
    """Supported AWS resource categories."""

    EC2_INSTANCE = "ec2_instance"
    EBS_VOLUME = "ebs_volume"
    EBS_SNAPSHOT = "ebs_snapshot"
    ELASTIC_IP = "elastic_ip"
    RDS_INSTANCE = "rds_instance"
    NAT_GATEWAY = "nat_gateway"
    LOAD_BALANCER = "load_balancer"
    S3_BUCKET = "s3_bucket"


class WorkloadPattern(StrEnum):
    """Time-series behavior classifications produced by the ML pipeline."""

    ZOMBIE = "zombie"
    PERIODIC_BATCH = "periodic_batch"
    OVER_PROVISIONED = "over_provisioned"
    HEALTHY = "healthy"
    UNKNOWN = "unknown"


class ActionType(StrEnum):
    """Remediation recommendations for human review."""

    TERMINATE = "terminate"
    DELETE = "delete"
    RIGHTSIZE = "rightsize"
    SCHEDULE_STOP = "schedule_stop"
    RELEASE = "release"
    ABORT_MULTIPART = "abort_multipart"
    UPGRADE_GP3 = "upgrade_gp3"
    ADD_VPC_ENDPOINT = "add_vpc_endpoint"
    NO_ACTION = "no_action"


class EvidenceStatus(StrEnum):
    """Eligibility of an observation for a review proposal."""

    UNVERIFIED = "unverified"
    INSUFFICIENT = "insufficient"
    PROTECTED = "protected"
    OBSERVED = "observed"
    ELIGIBLE = "eligible"


class RiskLevel(StrEnum):
    """Blast-radius risk rating for a proposed Terraform change."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class StrictSchema(BaseModel):
    """Base model rejecting unknown fields and validating assignments."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class ResourceFinding(StrictSchema):
    """Normalized AWS resource inventory and cost-waste candidate."""

    resource_id: str = Field(min_length=1)
    resource_type: ResourceType
    cloud_provider: str = Field(default="aws", description="Cloud vendor (aws, gcp, azure)")
    region: str = Field(min_length=1)
    name: str | None = None
    instance_type_or_tier: str | None = None
    state: str = "running"
    monthly_cost_usd: float = Field(ge=0.0)
    estimated_monthly_savings_usd: float = Field(ge=0.0)
    tags: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    discovered_at: UTCDatetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _validate_savings_bound(self) -> ResourceFinding:
        if self.estimated_monthly_savings_usd > self.monthly_cost_usd:
            msg = (
                f"estimated_monthly_savings_usd ({self.estimated_monthly_savings_usd}) "
                f"cannot exceed monthly_cost_usd ({self.monthly_cost_usd})"
            )
            raise ValueError(msg)
        return self


def _observation_time(value: datetime) -> datetime:
    return value if value.utcoffset() is None else value.astimezone(UTC)


ObservationTime = Annotated[datetime, AfterValidator(_observation_time)]


class MetricSeries(StrictSchema):
    """Aligned CloudWatch time-series metric vector for a single resource."""

    resource_id: str = Field(min_length=1)
    metric_name: str = Field(min_length=1)
    unit: str = "Percent"
    period_seconds: int = Field(default=3600, ge=60, strict=True)
    region: str | None = None
    requested_start: ObservationTime | None = None
    requested_end: ObservationTime | None = None
    collection_complete: bool = Field(default=False, strict=True)
    collection_issue: str | None = None
    timestamps: list[ObservationTime] = Field(default_factory=list)
    values: list[float] = Field(default_factory=list)

    @field_validator("values", mode="before")
    @classmethod
    def numeric_samples(cls, values):
        if not isinstance(values, (list, tuple)) or any(
            type(v) not in (float, int) or (type(v) is int and abs(v) > 2**53) for v in values
        ):
            raise ValueError("Expected numeric samples without lossy integer conversion.")
        return values

    @field_validator("timestamps", "requested_start", "requested_end", mode="before")
    @classmethod
    def explicit_times(cls, value):
        # Legacy naive times stay naive and cannot pass the evidence gate.
        items = value if isinstance(value, (list, tuple)) else (value,)
        if any(
            t is not None
            and not isinstance(t, datetime)
            and (not isinstance(t, str) or "T" not in t)
            for t in items
        ):
            raise ValueError("Expected explicit observation times.")
        return value

    @model_validator(mode="after")
    def _validate_alignment(self) -> MetricSeries:
        if len(self.timestamps) != len(self.values):
            msg = (
                f"timestamps ({len(self.timestamps)}) and values ({len(self.values)}) "
                "must have identical length"
            )
            raise ValueError(msg)
        return self


class MLVerdict(StrictSchema):
    """Time-series ML classification and safety-guarded action verdict."""

    resource_id: str = Field(min_length=1)
    workload_pattern: WorkloadPattern
    recommended_action: ActionType
    confidence_score: float = Field(ge=0.0, le=1.0)
    weekly_autocorr: float = Field(default=0.0, ge=-1.0, le=1.0)
    burst_ratio_p99_mean: float = Field(default=1.0, ge=0.0)
    idle_streak_hours: int = Field(default=0, ge=0)
    rationale: str = Field(min_length=1)
    evidence_status: EvidenceStatus = EvidenceStatus.UNVERIFIED

    @model_validator(mode="after")
    def _protect_periodic_batch(self) -> MLVerdict:
        destructive = {ActionType.TERMINATE, ActionType.DELETE}
        if (
            self.workload_pattern == WorkloadPattern.PERIODIC_BATCH
            and self.recommended_action in destructive
        ):
            msg = (
                "Safety violation: periodic_batch workloads cannot be assigned "
                f"destructive action '{self.recommended_action}'"
            )
            raise ValueError(msg)
        return self


class TerraformPatch(StrictSchema):
    """Proposed HCL change for a source span, with estimated savings and recovery guidance."""

    finding_id: str = Field(min_length=1)
    target_file: str = Field(min_length=1)
    resource_block: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    action_type: ActionType
    original_hcl: str = Field(min_length=1)
    proposed_hcl: str = Field(min_length=1)
    unified_diff: str = Field(min_length=1)
    monthly_savings_usd: float = Field(ge=0.0)
    risk_level: RiskLevel
    rollback_steps: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_patch_integrity(self) -> TerraformPatch:
        if self.end_line < self.start_line:
            msg = f"end_line ({self.end_line}) cannot precede start_line ({self.start_line})"
            raise ValueError(msg)
        if self.original_hcl.strip() == self.proposed_hcl.strip():
            msg = "proposed_hcl must differ from original_hcl (no-op patch rejected)"
            raise ValueError(msg)
        return self


class ScanReport(StrictSchema):
    """Top-level report aggregating findings, ML verdicts, and IaC patches."""

    scan_id: str = Field(min_length=1)
    account_mode: str = Field(default="demo")
    regions: list[str] = Field(default_factory=list)
    started_at: UTCDatetime = Field(default_factory=utc_now)
    completed_at: UTCDatetime | None = None
    findings: list[ResourceFinding] = Field(default_factory=list)
    verdicts: list[MLVerdict] = Field(default_factory=list)
    patches: list[TerraformPatch] = Field(default_factory=list)
    warnings: list[dict[str, str]] = Field(default_factory=list)
    lookback_days: int | None = Field(default=None, ge=7, le=90)
    inventory_complete: bool | None = None
    telemetry_gaps: int | None = Field(default=None, ge=0)
    dependencies: dict[str, Any] = Field(default_factory=dict)
    collection_notes: list[str] = Field(default_factory=list)

    @computed_field
    def total_monthly_spend_usd(self) -> float:
        """Sum of monthly spend across all discovered resources."""
        return round(sum(f.monthly_cost_usd for f in self.findings), 2)

    @computed_field
    def total_potential_savings_usd(self) -> float:
        """Exclude stale estimates on unsupported or unverified actions."""
        from nervstack.policy import actionable_savings

        verdicts = {v.resource_id: v for v in self.verdicts}
        return round(
            sum(
                f.estimated_monthly_savings_usd
                for f in self.findings
                if actionable_savings(f, verdicts.get(f.resource_id))
                == f.estimated_monthly_savings_usd
            ),
            2,
        )
