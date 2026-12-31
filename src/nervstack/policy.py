"""Declarative .nervstack.yaml blast-radius and tag protection policy engine."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from nervstack.paths import PathError, read_text, regular_file
from nervstack.schemas import (
    ActionType,
    EvidenceStatus,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    WorkloadPattern,
)


class _PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        # A repeated key would silently replace an earlier exclusion or limit.
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError("Duplicate policy key.")
        return mapping


class BlastRadiusLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, strict=True)

    max_monthly_cost_usd_per_patch: float = Field(default=750.0, gt=0)
    max_patches_per_run: int = Field(default=25, ge=1)


class NervStackPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(default=1, strict=True, ge=1, le=1)
    organization: str = "InfraNerv"
    excluded_tags: dict[str, list[str]] = Field(
        default_factory=lambda: {
            "NervStackIgnore": ["true", "1", "yes"],
            "ReaperIgnore": ["true", "1", "yes"],
            "DisasterRecovery": ["true", "warm-standby"],
        }
    )
    protected_environments: list[str] = Field(default_factory=lambda: ["production", "prod"])
    blocked_actions_in_protected_env: list[ActionType] = Field(
        default_factory=lambda: [a for a in ActionType if a != ActionType.NO_ACTION]
    )
    excluded_name_prefixes: list[str] = Field(default_factory=lambda: ["core-", "prod-db-"])
    blast_radius: BlastRadiusLimits = Field(default_factory=BlastRadiusLimits)

    @classmethod
    def load(cls, path: Path | None = None) -> NervStackPolicy:
        target = regular_file(path or Path(".nervstack.yaml"))
        if path is None and not target.exists():
            target = regular_file(Path(".cloudreaper.yaml"))
        raw_text = (
            DEFAULT_POLICY_YAML
            if path is None and not target.exists()
            else read_text(target, 256 * 1024)
        )
        try:
            # Reject aliases before construction to bound YAML expansion.
            if any(isinstance(token, yaml.AliasToken) for token in yaml.scan(raw_text)):
                raise PathError("Policy aliases are unsupported.")
            loader = _PolicyLoader(raw_text)
            try:
                return cls.model_validate(loader.get_single_data())
            finally:
                loader.dispose()
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise PathError("Invalid local policy configuration.") from exc


DEFAULT_POLICY_YAML = yaml.safe_dump(NervStackPolicy().model_dump(mode="json"), sort_keys=False)

SNAPSHOT_PROTECTION = (
    "Protected recovery snapshot. Retention policies, backup ownership, AMI references, "
    "recovery requirements and cross-account dependencies are unverified."
)


def _tag_sets(finding: ResourceFinding) -> list[dict[str, str]]:
    tags = [finding.tags]
    attached = finding.metadata.get("instance_tags")
    if finding.resource_type == ResourceType.EBS_VOLUME and isinstance(attached, dict):
        tags.append(attached)
    return tags


def protection_reason(finding: ResourceFinding) -> str | None:
    """Mandatory protections, independent of configurable exclusions and ML scores."""
    if finding.resource_type == ResourceType.EBS_SNAPSHOT:
        return SNAPSHOT_PROTECTION
    meta = finding.metadata
    if finding.resource_type == ResourceType.RDS_INSTANCE and any(
        meta.get(key)
        for key in (
            "is_read_replica",
            "replica_source",
            "read_replicas",
            "replica_clusters",
            "replica_mode",
            "deletion_protection",
            "multi_az",
            "secondary_availability_zone",
        )
    ):
        return "RDS replica, standby or deletion protection detected."
    if any(
        meta.get(k)
        for k in ("disaster_recovery", "is_standby", "protected", "is_replica", "is_backup")
    ):
        return "Recovery or protection metadata detected."
    for tags in _tag_sets(finding):
        for key, value in tags.items():
            name = str(key).lower().replace("-", "").replace("_", "")
            flag = str(value).strip().lower().replace("_", "-")
            if name in {"nervstackignore", "reaperignore"} and flag in {"true", "1", "yes"}:
                return "Resource excluded by ignore tag."
            if (
                name
                in {
                    "disasterrecovery",
                    "dr",
                    "recovery",
                    "standby",
                    "backup",
                    "protected",
                    "replica",
                    "readreplica",
                }
                and flag not in {"false", "no", "0"}
            ) or (
                flag in {"dr", "backup", "recovery", "disaster-recovery", "replica"}
                or "standby" in flag
                or "replica" in flag.split("-")
            ):
                return "Recovery or standby tag detected."
    return None


def gp3_throughput(size_gb: int) -> int:
    """Preserve gp2 maximum throughput in MiB/s for the supported sizes."""
    return 128 if size_gb <= 170 else 250


def _confirmed_data_attachment(finding: ResourceFinding) -> bool:
    meta = finding.metadata
    device = meta.get("device")
    root = meta.get("root_device")
    zone = meta.get("availability_zone")
    return (
        finding.state == "in-use"
        and meta.get("inventory_complete") is True
        and re.fullmatch(r"vol-[a-z0-9][a-z0-9-]*", finding.resource_id) is not None
        and meta.get("multi_attach") is False
        and meta.get("attachment_state") == "attached"
        and isinstance(meta.get("instance_id"), str)
        and re.fullmatch(r"i-[a-z0-9][a-z0-9-]*", meta["instance_id"]) is not None
        and isinstance(device, str)
        and re.fullmatch(r"/dev/(?:sd|xvd)[f-p]", device) is not None
        and root in ("/dev/sda1", "/dev/sda", "/dev/xvda", "/dev/xvda1")
        and isinstance(zone, str)
        and re.fullmatch(re.escape(finding.region) + "[a-z]", zone) is not None
        and zone == meta.get("instance_zone")
    )


def gp3_savings(finding: ResourceFinding) -> float:
    """Model one owner-requested data-volume review, preserving gp2 peak performance."""
    meta = finding.metadata
    size = meta.get("size_gb")
    attached = meta.get("instance_tags")
    env = finding.tags.get("Environment")
    owner = finding.tags.get("Owner", "").strip()
    if (
        finding.resource_type != ResourceType.EBS_VOLUME
        or finding.cloud_provider != "aws"
        or not _confirmed_data_attachment(finding)
        or not finding.name
        or finding.tags.get("Name") != finding.name
        or finding.tags.get("NervStackReview") != "gp3"
        or not owner
        or owner.lower() in {"unknown", "none", "unassigned"}
        or env not in {"development", "dev", "test", "sandbox", "staging"}
        or not isinstance(attached, dict)
        or attached.get("Owner") != owner
        or attached.get("Environment") != env
        or meta.get("volume_type") != "gp2"
        or type(size) is not int
        or not 1 <= size <= 1000
        or type(meta.get("iops")) is not int
        or meta["iops"] != max(100, 3 * size)
        or finding.monthly_cost_usd != round(size * 0.10, 2)
        or protection_reason(finding)
    ):
        return 0.0
    # Fixed example rates, including gp3 throughput above the 125 MiB/s baseline.
    throughput = gp3_throughput(size)
    return max(0.0, round(size * 0.02 - (throughput - 125) * 0.04, 2))


def actionable_savings(finding: ResourceFinding, verdict: MLVerdict | None) -> float:
    """Allow only supported action/evidence pairs, even after unvalidated model copies."""
    if (
        verdict is None
        or verdict.resource_id != finding.resource_id
        or verdict.evidence_status != EvidenceStatus.ELIGIBLE
        or verdict.workload_pattern != WorkloadPattern.OVER_PROVISIONED
        or verdict.recommended_action != ActionType.UPGRADE_GP3
    ):
        return 0.0
    return gp3_savings(finding)


def _policy_reason(f: ResourceFinding, v: MLVerdict, policy: NervStackPolicy) -> str | None:
    if reason := protection_reason(f):
        return reason
    protected_envs = {e.lower() for e in policy.protected_environments}
    blocked = policy.blocked_actions_in_protected_env
    for tags in _tag_sets(f):
        for key, excluded in policy.excluded_tags.items():
            if key in tags and str(tags[key]).lower() in {val.lower() for val in excluded}:
                return f"Blocked by policy tag {key}."
        for key, value in tags.items():
            if (
                str(key).lower() in {"environment", "env"}
                and str(value).strip().lower() in protected_envs
                and blocked
                and v.recommended_action in (*blocked, ActionType.NO_ACTION)
            ):
                return "Protected environment."
        if (tags.get("Name") or "").startswith(tuple(policy.excluded_name_prefixes)):
            return "Excluded resource name."
    if (f.name or "").startswith(tuple(policy.excluded_name_prefixes)):
        return "Excluded resource name."
    if f.monthly_cost_usd > policy.blast_radius.max_monthly_cost_usd_per_patch:
        return "Monthly cost exceeds the per-patch limit."
    return None


def enforce_policy_guardrails(
    findings: list[ResourceFinding],
    verdicts: list[MLVerdict],
    policy: NervStackPolicy,
) -> tuple[list[ResourceFinding], list[MLVerdict], list[str]]:
    """Reconcile actions and savings after mandatory checks and operator policy."""
    by_id = {f.resource_id: f for f in findings}
    counts = Counter(v.resource_id for v in verdicts)
    inventory = Counter(f.resource_id for f in findings)
    savings: dict[str, float] = {}
    notes = []
    updated = []
    for v in verdicts:
        f = by_id.get(v.resource_id)
        reason = _policy_reason(f, v, policy) if f else None
        status = EvidenceStatus.PROTECTED
        if not reason and (not f or counts[v.resource_id] != 1 or inventory[v.resource_id] != 1):
            reason = "Missing or ambiguous resource identity."
            status = EvidenceStatus.INSUFFICIENT
        if not reason and v.recommended_action != ActionType.NO_ACTION:
            amount = actionable_savings(f, v)
            if not amount:
                reason = "Insufficient evidence for the requested action."
                status = EvidenceStatus.INSUFFICIENT
            elif len(savings) >= policy.blast_radius.max_patches_per_run:
                reason = "Exceeded max_patches_per_run."
            else:
                savings[v.resource_id] = amount
        if reason and (v.evidence_status != status or v.recommended_action != ActionType.NO_ACTION):
            notes.append(f"[{v.resource_id}] {reason}")
            # Never repeat an unsupported recommendation from an imported verdict.
            rationale = (
                f"{v.rationale} {reason}"
                if v.recommended_action == ActionType.NO_ACTION
                else reason
            )
            v = MLVerdict.model_validate(
                {
                    **v.model_dump(),
                    "recommended_action": ActionType.NO_ACTION,
                    "evidence_status": status,
                    "rationale": rationale,
                }
            )
        updated.append(v)
    return (
        [
            f.model_copy(update={"estimated_monthly_savings_usd": savings.get(f.resource_id, 0.0)})
            for f in findings
        ],
        updated,
        notes,
    )
