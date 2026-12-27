"""Terraform proposal rendering, HCL syntax checks and unified diffs."""

from __future__ import annotations

import difflib
import logging
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hcl2
from lark.exceptions import UnexpectedInput

from nervstack.demo import SAMPLE_INFRA
from nervstack.paths import PathError, directory, read_text, regular_file
from nervstack.schemas import (
    ActionType,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    RiskLevel,
    TerraformPatch,
)

_RESOURCE_TYPE_TO_TF: dict[ResourceType, tuple[str, ...]] = {
    ResourceType.EC2_INSTANCE: ("aws_instance",),
    ResourceType.EBS_VOLUME: ("aws_ebs_volume",),
    ResourceType.EBS_SNAPSHOT: ("aws_ebs_snapshot",),
    ResourceType.ELASTIC_IP: ("aws_eip",),
    ResourceType.RDS_INSTANCE: ("aws_db_instance",),
    ResourceType.NAT_GATEWAY: ("aws_nat_gateway",),
    ResourceType.LOAD_BALANCER: ("aws_lb", "aws_alb"),
    ResourceType.S3_BUCKET: ("aws_s3_bucket",),
}

_INSTANCE_DOWNSIZE_MAP: dict[str, str] = {
    "m5.4xlarge": "m5.2xlarge",
    "m5.2xlarge": "m5.xlarge",
    "m5.xlarge": "m5.large",
    "m5.large": "t3.medium",
    "c5.4xlarge": "c5.2xlarge",
    "c5.2xlarge": "c5.xlarge",
    "c5.xlarge": "c5.large",
    "c6i.2xlarge": "c6i.xlarge",
    "c6i.xlarge": "c6i.large",
    "r5.2xlarge": "r5.xlarge",
    "r5.xlarge": "r5.large",
    "t3.xlarge": "t3.large",
    "t3.large": "t3.medium",
    "t3.medium": "t3.small",
    "db.r5.2xlarge": "db.r5.xlarge",
    "db.r5.xlarge": "db.r5.large",
    "db.m5.2xlarge": "db.m5.xlarge",
    "db.m5.xlarge": "db.m5.large",
    "db.t3.large": "db.t3.medium",
    "db.t3.medium": "db.t3.small",
}

_HEADER_RE = re.compile(
    r'^\s*resource\s+"(?P<tf_type>[A-Za-z0-9_-]+)"\s+"(?P<tf_name>[A-Za-z0-9_-]+)"\s*\{'
)


def _unquote(value: Any) -> str:
    """Strip literal HCL string quotes returned by python-hcl2 v7+."""
    text = str(value).strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


@dataclass(frozen=True)
class IndexedTerraformBlock:
    """AST-parsed Terraform resource block with exact 1-based file line bounds."""

    file_path: Path
    relative_path: str
    tf_type: str
    tf_name: str
    start_line: int
    end_line: int
    raw_hcl: str
    attributes: dict[str, Any]

    @property
    def address(self) -> str:
        """Return canonical Terraform resource address (e.g., aws_instance.zombie_etl_1)."""
        return f"{self.tf_type}.{self.tf_name}"


class TerraformPreviewError(ValueError):
    """A workspace or syntax error safe to report without revealing source text."""


_MAX_SOURCE = 2 * 1024 * 1024
_MAX_TOTAL = 16 * 1024 * 1024
_MAX_ENTRIES = 10000
_SKIP_DIRS = {"node_modules", "venv", "__pycache__", "terraform.tfstate.d"}


def _ignored(name: str) -> bool:
    return name.startswith(".") or name in _SKIP_DIRS


def _read_source(path: Path) -> str:
    try:
        return read_text(path, _MAX_SOURCE)
    except PathError as exc:
        raise TerraformPreviewError(
            "Cannot read Terraform source. Check file permissions and UTF-8 encoding."
        ) from exc


def _check_syntax(source: str) -> None:
    try:
        hcl2.loads(source)
    except Exception as exc:
        # Parser exceptions can include source lines and literals.
        raise TerraformPreviewError(
            "Cannot validate proposed HCL syntax. Review the workspace."
        ) from exc


class TerraformPatchEngine:
    """Maps recommendations to in-memory Terraform proposals with HCL syntax checks."""

    def __init__(self, tf_dir: Path | str = SAMPLE_INFRA) -> None:
        try:
            self.tf_dir = directory(Path(tf_dir))
        except PathError as exc:
            raise TerraformPreviewError("Invalid Terraform workspace directory.") from exc

    def _sources(self) -> list[Path]:
        """Bound directory enumeration, including skipped entries, before parsing any HCL."""
        files = []
        pending = [self.tf_dir]
        entries = total = 0
        try:
            while pending:
                root = directory(pending.pop(), required=True)
                if len(root.relative_to(self.tf_dir).parts) > 32:
                    raise PathError("Workspace exceeds the directory depth limit.")
                with os.scandir(root) as children:
                    for entry in children:
                        entries += 1
                        if entries > _MAX_ENTRIES:
                            raise PathError("Workspace exceeds the entry limit.")
                        path = root / entry.name
                        if _ignored(entry.name) or path == SAMPLE_INFRA:
                            continue
                        if entry.is_symlink():
                            raise PathError("Workspace links are unsupported.")
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(path)
                        elif entry.name.endswith(".tf"):
                            info = regular_file(path, required=True).lstat()
                            total += info.st_size
                            if (
                                info.st_size > _MAX_SOURCE
                                or total > _MAX_TOTAL
                                or len(files) >= 512
                            ):
                                raise PathError("Workspace exceeds the source limit.")
                            files.append(path)
        except (OSError, PathError) as exc:
            raise TerraformPreviewError(
                "Cannot index workspace. Check links, file types, permissions and size limits."
            ) from exc
        return sorted(files)

    def index_workspace(self) -> list[IndexedTerraformBlock]:
        """Parse regular .tf sources and locate exact block line spans."""
        indexed: list[IndexedTerraformBlock] = []
        skipped_invalid = False
        for tf_file in self._sources():
            source = _read_source(tf_file)
            try:
                parsed = hcl2.loads(source)
            except UnexpectedInput:
                logging.getLogger(__name__).warning("Skipping file with invalid HCL syntax.")
                skipped_invalid = True
                continue
            except Exception as exc:
                raise TerraformPreviewError("Cannot parse Terraform source for preview.") from exc
            ast_lookup = self._build_ast_lookup(parsed)
            spans = self._extract_block_spans(source)

            for tf_type, tf_name, start_line, end_line, raw_hcl in spans:
                attrs = ast_lookup.get((tf_type, tf_name), {})
                rel_path = str(tf_file.relative_to(self.tf_dir.parent))
                indexed.append(
                    IndexedTerraformBlock(
                        file_path=tf_file,
                        relative_path=rel_path,
                        tf_type=tf_type,
                        tf_name=tf_name,
                        start_line=start_line,
                        end_line=end_line,
                        raw_hcl=raw_hcl,
                        attributes=attrs,
                    )
                )
        if skipped_invalid and not indexed:
            raise TerraformPreviewError("No resources could be indexed. Check HCL syntax.")
        return indexed

    def generate_patches(
        self,
        findings: Sequence[ResourceFinding],
        verdicts: Sequence[MLVerdict],
        *,
        blocks: list[IndexedTerraformBlock] | None = None,
    ) -> list[TerraformPatch]:
        """Generate Terraform proposals for actionable verdicts matching .tf blocks."""
        if blocks is None:
            blocks = self.index_workspace()
        if not blocks:
            return []

        verdict_by_id = {v.resource_id: v for v in verdicts}
        claimed_addresses: set[str] = set()
        patches: list[TerraformPatch] = []

        for finding in findings:
            verdict = verdict_by_id.get(finding.resource_id)
            if verdict is None or verdict.recommended_action == ActionType.NO_ACTION:
                continue

            matched = self._match_finding_to_block(finding, blocks, claimed_addresses)
            if matched is None:
                continue

            patch = self._build_verified_patch(finding, verdict, matched)
            if patch is not None:
                claimed_addresses.add(matched.address)
                patches.append(patch)

        return patches

    def preview_patched_files(self, patches: Sequence[TerraformPatch]) -> dict[str, str]:
        """Render patches in memory and check each resulting file for HCL syntax."""
        by_file: dict[str, list[TerraformPatch]] = {}
        for patch in patches:
            by_file.setdefault(patch.target_file, []).append(patch)

        rendered: dict[str, str] = {}
        for rel_file, file_patches in by_file.items():
            try:
                target_path = self.resolve_patch_file(rel_file)
            except OSError as exc:
                raise TerraformPreviewError(
                    "Cannot locate Terraform source. Check the selected workspace."
                ) from exc
            lines = _read_source(target_path).splitlines(keepends=True)

            # Apply bottom-up so earlier line spans remain valid
            for patch in sorted(file_patches, key=lambda p: p.start_line, reverse=True):
                replacement = patch.proposed_hcl
                if not replacement.endswith("\n"):
                    replacement += "\n"
                lines[patch.start_line - 1 : patch.end_line] = [replacement]

            new_source = "".join(lines)
            _check_syntax(new_source)
            rendered[rel_file] = new_source

        return rendered

    def resolve_patch_file(self, target_file: str) -> Path:
        """Resolve the workspace-prefixed paths produced by index_workspace, never via CWD."""
        target = Path(target_file)
        if (
            target.is_absolute()
            or target.drive
            or len(target.parts) < 2
            or target.parts[0] != self.tf_dir.name
            or not target.name.endswith(".tf")
            or any(_ignored(part) for part in target.parts[1:])
        ):
            raise FileNotFoundError("Invalid Terraform target.")
        candidate = self.tf_dir.parent / target
        if self.tf_dir != SAMPLE_INFRA and candidate.is_relative_to(SAMPLE_INFRA):
            raise FileNotFoundError("Invalid Terraform target.")
        try:
            return regular_file(candidate, required=True)
        except PathError as exc:
            raise FileNotFoundError("Invalid Terraform target.") from exc

    def _match_finding_to_block(
        self,
        finding: ResourceFinding,
        blocks: Sequence[IndexedTerraformBlock],
        claimed: set[str],
    ) -> IndexedTerraformBlock | None:
        allowed_tf_types = _RESOURCE_TYPE_TO_TF.get(finding.resource_type, ())
        candidates = [
            b for b in blocks if b.tf_type in allowed_tf_types and b.address not in claimed
        ]
        if not candidates:
            return None

        # 1. Exact resource_id / identifier / bucket match
        for block in candidates:
            identifier = _unquote(block.attributes.get("identifier", ""))
            bucket = _unquote(block.attributes.get("bucket", ""))
            if finding.resource_id in {identifier, bucket}:
                return block

        # 2. Exact tags.Name match (handles dict or single-item list from python-hcl2)
        if finding.name:
            for block in candidates:
                tags = self._extract_tags_dict(block.attributes.get("tags"))
                if _unquote(tags.get("Name", "")) == finding.name:
                    return block

        return None

    def _build_verified_patch(
        self,
        finding: ResourceFinding,
        verdict: MLVerdict,
        block: IndexedTerraformBlock,
    ) -> TerraformPatch | None:
        action = verdict.recommended_action
        proposed_hcl: str | None = None
        risk = RiskLevel.LOW
        rollback_steps: list[str] = []

        if action in {ActionType.TERMINATE, ActionType.DELETE, ActionType.RELEASE}:
            proposed_hcl = self._render_removed_block(block, verdict)
            risk = (
                RiskLevel.HIGH
                if finding.resource_type == ResourceType.RDS_INSTANCE
                else RiskLevel.MEDIUM
            )
            rollback_steps = [
                "Review dependencies, retention rules and tested backups with the resource owner.",
                "Recovery may be impossible. Reverting source cannot restore deleted resources.",
            ]
        elif action == ActionType.SCHEDULE_STOP:
            proposed_hcl = self._render_schedule_stop_block(block, verdict)
            risk = RiskLevel.LOW
            rollback_steps = [
                "Review prior schedules and workload availability with the service owner.",
            ]
        elif action == ActionType.RIGHTSIZE:
            proposed_hcl = self._render_rightsize_block(block, finding)
            risk = RiskLevel.MEDIUM
            rollback_steps = [
                "Review prior capacity, tier availability and downtime with the service owner.",
            ]
        elif action == ActionType.ABORT_MULTIPART:
            proposed_hcl = self._render_s3_lifecycle_block(block)
            risk = RiskLevel.LOW
            rollback_steps = [
                "Review prior lifecycle rules and whether interrupted uploads can be restarted.",
            ]
        elif action == ActionType.UPGRADE_GP3:
            proposed_hcl = re.sub(r'(\btype\s*=\s*)"gp2"', r'\g<1>"gp3"', block.raw_hcl, count=1)
            risk = RiskLevel.LOW
            rollback_steps = [
                "Review volume compatibility, performance requirements and backup availability.",
            ]
        elif action == ActionType.ADD_VPC_ENDPOINT:
            vpc = f"{block.address}.vpc_id"
            sub = _unquote(block.attributes.get("subnet_id", "")).strip("${}")
            if sub.startswith("aws_subnet.") and sub.endswith(".id"):
                vpc = sub[:-3] + ".vpc_id"
            proposed_hcl = (
                f"{block.raw_hcl}\n\n"
                f'resource "aws_vpc_endpoint" "{block.tf_name}_s3_gateway" {{\n'
                f"  vpc_id            = {vpc}\n"
                f'  service_name      = "com.amazonaws.{finding.region}.s3"\n'
                f'  vpc_endpoint_type = "Gateway"\n}}'
            )
            risk = RiskLevel.LOW
            rollback_steps = [
                "Review prior routes, endpoint policies and fallback connectivity with the owner.",
            ]

        if proposed_hcl is None or proposed_hcl.strip() == block.raw_hcl.strip():
            return None

        # Validate standalone snippet + full file round-trip with python-hcl2
        _check_syntax(proposed_hcl)

        diff_lines = list(
            difflib.unified_diff(
                block.raw_hcl.splitlines(keepends=True),
                proposed_hcl.splitlines(keepends=True),
                fromfile=f"a/{block.relative_path}",
                tofile=f"b/{block.relative_path}",
                lineterm="",
            )
        )
        unified_diff = "\n".join(diff_lines) if diff_lines else f"- {block.address}\n+ updated"

        patch = TerraformPatch(
            finding_id=finding.resource_id,
            target_file=block.relative_path,
            resource_block=block.address,
            start_line=block.start_line,
            end_line=block.end_line,
            action_type=action,
            original_hcl=block.raw_hcl,
            proposed_hcl=proposed_hcl,
            unified_diff=unified_diff,
            monthly_savings_usd=finding.estimated_monthly_savings_usd,
            risk_level=risk,
            rollback_steps=rollback_steps,
        )

        # Confirm the full .tf file still parses cleanly with this patch applied
        self.preview_patched_files([patch])
        return patch

    @staticmethod
    def _render_removed_block(block: IndexedTerraformBlock, verdict: MLVerdict) -> str:
        return (
            f"# NervStack ({verdict.workload_pattern.value}): {verdict.rationale}\n"
            "removed {\n"
            f"  from = {block.address}\n\n"
            "  lifecycle {\n"
            "    destroy = true\n"
            "  }\n"
            "}"
        )

    @staticmethod
    def _render_schedule_stop_block(block: IndexedTerraformBlock, verdict: MLVerdict) -> str:
        updated_block = block.raw_hcl
        if "tags = {" in updated_block and "AutoSchedule" not in updated_block:
            updated_block = updated_block.replace(
                "tags = {",
                'tags = {\n    AutoSchedule = "nervstack-sunday-batch"',
                1,
            )

        provider_line = ""
        if "provider" in block.attributes:
            provider_val = _unquote(block.attributes["provider"]).strip("${}")
            provider_line = f"  provider            = {provider_val}\n"

        scheduler_hcl = (
            f"\n\n# NervStack ({verdict.workload_pattern.value}): "
            "non-destructive Sunday batch stop/start schedule\n"
            f'resource "aws_cloudwatch_event_rule" "{block.tf_name}_stop" {{\n'
            f"{provider_line}"
            f'  name                = "{block.tf_name}-weekday-stop"\n'
            f'  description         = "Stop {block.address} outside Sunday batch window"\n'
            '  schedule_expression = "cron(0 8 ? * SUN *)"\n'
            "}\n\n"
            f'resource "aws_cloudwatch_event_rule" "{block.tf_name}_start" {{\n'
            f"{provider_line}"
            f'  name                = "{block.tf_name}-sunday-start"\n'
            f'  description         = "Start {block.address} ahead of Sunday batch window"\n'
            '  schedule_expression = "cron(30 1 ? * SUN *)"\n'
            "}"
        )
        return updated_block + scheduler_hcl

    @staticmethod
    def _render_rightsize_block(
        block: IndexedTerraformBlock,
        finding: ResourceFinding,
    ) -> str | None:
        raw_tier = (
            block.attributes.get("instance_type")
            or block.attributes.get("instance_class")
            or finding.instance_type_or_tier
            or ""
        )
        current_tier = _unquote(raw_tier)
        target_tier = _INSTANCE_DOWNSIZE_MAP.get(current_tier)
        if not target_tier or target_tier == current_tier:
            return None

        updated = re.sub(
            rf'(\b(?:instance_type|instance_class)\s*=\s*"){re.escape(current_tier)}(")',
            rf"\g<1>{target_tier}\g<2>",
            block.raw_hcl,
            count=1,
        )
        return updated if updated != block.raw_hcl else None

    @staticmethod
    def _render_s3_lifecycle_block(block: IndexedTerraformBlock) -> str:
        return (
            f"{block.raw_hcl}\n\n"
            f'resource "aws_s3_bucket_lifecycle_configuration" "{block.tf_name}_abort_mpu" {{\n'
            f"  bucket = {block.address}.id\n\n"
            "  rule {\n"
            '    id     = "nervstack-abort-incomplete-multipart"\n'
            '    status = "Enabled"\n\n'
            "    abort_incomplete_multipart_upload {\n"
            "      days_after_initiation = 7\n"
            "    }\n"
            "  }\n"
            "}"
        )

    @staticmethod
    def _extract_tags_dict(raw_tags: Any) -> dict[str, Any]:
        if isinstance(raw_tags, dict):
            return {_unquote(k): v for k, v in raw_tags.items()}
        if isinstance(raw_tags, list):
            merged: dict[str, Any] = {}
            for item in raw_tags:
                if isinstance(item, dict):
                    merged.update({_unquote(k): v for k, v in item.items()})
            return merged
        return {}

    @staticmethod
    def _build_ast_lookup(parsed: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
        """Normalize python-hcl2 resource AST across both dict and list top-level shapes."""
        lookup: dict[tuple[str, str], dict[str, Any]] = {}
        raw_resources = parsed.get("resource", [])
        entries = [raw_resources] if isinstance(raw_resources, dict) else raw_resources
        if not isinstance(entries, list):
            return lookup

        for res_entry in entries:
            if not isinstance(res_entry, dict):
                continue
            for tf_type, instances in res_entry.items():
                clean_type = _unquote(tf_type)
                instance_dicts = [instances] if isinstance(instances, dict) else instances
                if not isinstance(instance_dicts, list):
                    continue
                for inst_map in instance_dicts:
                    if not isinstance(inst_map, dict):
                        continue
                    for tf_name, body in inst_map.items():
                        clean_name = _unquote(tf_name)
                        if isinstance(body, dict):
                            lookup[(clean_type, clean_name)] = {
                                _unquote(k): v for k, v in body.items()
                            }
        return lookup

    @staticmethod
    def _extract_block_spans(source: str) -> list[tuple[str, str, int, int, str]]:
        """Locate 1-based (start_line, end_line) spans for all top-level resource blocks."""
        lines = source.splitlines()
        spans: list[tuple[str, str, int, int, str]] = []
        i = 0
        n = len(lines)

        while i < n:
            match = _HEADER_RE.match(lines[i])
            if not match:
                i += 1
                continue

            tf_type = match.group("tf_type")
            tf_name = match.group("tf_name")
            start_idx = i
            depth = 0
            in_string = False
            escape = False
            end_idx = n - 1

            for line_idx in range(start_idx, n):
                line = lines[line_idx]
                j = 0
                while j < len(line):
                    ch = line[j]
                    if escape:
                        escape = False
                        j += 1
                        continue
                    if ch == "\\" and in_string:
                        escape = True
                        j += 1
                        continue
                    if ch == '"':
                        in_string = not in_string
                        j += 1
                        continue
                    if not in_string:
                        if ch == "#" or line[j : j + 2] == "//":
                            break
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                end_idx = line_idx
                                break
                    j += 1
                if depth == 0 and line_idx >= start_idx:
                    break

            raw_hcl = "\n".join(lines[start_idx : end_idx + 1])
            spans.append((tf_type, tf_name, start_idx + 1, end_idx + 1, raw_hcl))
            i = end_idx + 1

        return spans
