"""Declarative .nervstack.yaml blast-radius and tag protection policy engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from nervstack.paths import PathError, read_text, regular_file
from nervstack.schemas import ActionType, MLVerdict, ResourceFinding

DEFAULT_POLICY_YAML = """\
version: 1
organization: InfraNerv
excluded_tags:
  NervStackIgnore: ["true", "1", "yes"]
  ReaperIgnore: ["true", "1", "yes"]
  DisasterRecovery: ["true", "warm-standby"]
protected_environments:
  - production
  - prod
blocked_actions_in_protected_env:
  - terminate
excluded_name_prefixes:
  - core-
  - prod-db-
blast_radius:
  max_monthly_cost_usd_per_patch: 750.0
  max_patches_per_run: 25
"""


class BlastRadiusLimits(BaseModel):
    max_monthly_cost_usd_per_patch: float = Field(default=750.0, gt=0)
    max_patches_per_run: int = Field(default=25, ge=1)


class NervStackPolicy(BaseModel):
    version: int = 1
    organization: str = "InfraNerv"
    excluded_tags: dict[str, list[str]] = Field(default_factory=dict)
    protected_environments: list[str] = Field(default_factory=list)
    blocked_actions_in_protected_env: list[ActionType] = Field(default_factory=list)
    excluded_name_prefixes: list[str] = Field(default_factory=list)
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
            data: dict[str, Any] = yaml.safe_load(raw_text) or {}
            return cls.model_validate(data)
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise PathError("Invalid local policy configuration.") from exc


def enforce_policy_guardrails(
    findings: list[ResourceFinding],
    verdicts: list[MLVerdict],
    policy: NervStackPolicy,
) -> tuple[list[ResourceFinding], list[MLVerdict], list[str]]:
    """Block/downgrade verdicts violating tag, environment, or blast-radius guardrails."""
    by_id = {f.resource_id: f for f in findings}
    blocked_ids: set[str] = set()
    audit_notes: list[str] = []
    accepted_patches = 0
    protected_envs = {e.lower() for e in policy.protected_environments}

    updated_verdicts: list[MLVerdict] = []
    for v in verdicts:
        f = by_id.get(v.resource_id)
        if f is None or v.recommended_action == ActionType.NO_ACTION:
            updated_verdicts.append(v)
            continue

        reason: str | None = None
        for tag_k, blocked_vals in policy.excluded_tags.items():
            val = str(f.tags.get(tag_k, "")).lower()
            if val and val in {b.lower() for b in blocked_vals}:
                reason = f"Blocked by policy tag {tag_k}={f.tags.get(tag_k)}"
                break

        if not reason and any(f.name.startswith(pfx) for pfx in policy.excluded_name_prefixes):
            reason = f"Blocked by excluded_name_prefixes rule ({f.name})"

        env = str(f.tags.get("Environment", f.tags.get("env", ""))).lower()
        if (
            not reason
            and env in protected_envs
            and v.recommended_action in set(policy.blocked_actions_in_protected_env)
        ):
            reason = (
                f"Action '{v.recommended_action.value}' prohibited in protected Environment={env}"
            )

        if not reason and f.monthly_cost_usd > policy.blast_radius.max_monthly_cost_usd_per_patch:
            reason = (
                f"Monthly cost ${f.monthly_cost_usd:.2f} exceeds per-patch cap "
                f"${policy.blast_radius.max_monthly_cost_usd_per_patch:.2f}"
            )

        if not reason and accepted_patches >= policy.blast_radius.max_patches_per_run:
            reason = f"Exceeded max_patches_per_run ({policy.blast_radius.max_patches_per_run})"

        if reason:
            blocked_ids.add(f.resource_id)
            audit_notes.append(f"[{f.resource_id}] {reason}")
            updated_verdicts.append(
                v.model_copy(
                    update={
                        "recommended_action": ActionType.NO_ACTION,
                        "rationale": f"{v.rationale} | POLICY GUARDRAIL: {reason}.",
                    }
                )
            )
        else:
            accepted_patches += 1
            updated_verdicts.append(v)

    updated_findings = [
        f.model_copy(update={"estimated_monthly_savings_usd": 0.0})
        if f.resource_id in blocked_ids
        else f
        for f in findings
    ]
    return updated_findings, updated_verdicts, audit_notes
