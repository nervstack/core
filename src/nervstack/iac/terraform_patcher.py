"""Terraform proposal rendering, HCL syntax checks and unified diffs."""

from __future__ import annotations

import difflib
import logging
import os
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hcl2
from lark.exceptions import UnexpectedInput

from nervstack.demo import SAMPLE_INFRA
from nervstack.paths import PathError, directory, read_text, regular_file
from nervstack.policy import (
    NervStackPolicy,
    actionable_savings,
    enforce_policy_guardrails,
    gp3_throughput,
)
from nervstack.schemas import (
    ActionType,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    RiskLevel,
    TerraformPatch,
)

_REVIEW_GUIDANCE = "Review identity, performance, dependencies and recovery with the owner."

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


def _check_syntax(source: str) -> dict[str, Any]:
    try:
        return hcl2.loads(source)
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
        policy: NervStackPolicy | None = None,
    ) -> list[TerraformPatch]:
        """Generate Terraform proposals for actionable verdicts matching .tf blocks."""
        if blocks is None:
            blocks = self.index_workspace()
        if not blocks:
            return []

        findings, verdicts, _ = enforce_policy_guardrails(
            list(findings), list(verdicts), policy or NervStackPolicy.load()
        )
        verdict_by_id = {v.resource_id: v for v in verdicts}
        names = Counter(f.name for f in findings if f.resource_type == ResourceType.EBS_VOLUME)
        patches = []
        for finding in findings:
            verdict = verdict_by_id.get(finding.resource_id)
            if not actionable_savings(finding, verdict) or names[finding.name] != 1:
                continue
            matches = [
                b
                for b in blocks
                if b.tf_type == "aws_ebs_volume"
                and _unquote(self._extract_tags_dict(b.attributes.get("tags")).get("Name", ""))
                == finding.name
            ]
            if len(matches) != 1:
                continue
            patch = self._build_verified_patch(finding, verdict, matches[0])
            if patch is not None:
                patches.append(patch)

        return patches

    def preview_patched_files(self, patches: Sequence[TerraformPatch]) -> dict[str, str]:
        """Render patches in memory and check each resulting file for HCL syntax."""
        by_file: dict[str, list[TerraformPatch]] = {}
        for patch in patches:
            if not self.is_gp3_preview(patch):
                raise TerraformPreviewError("Unsupported or inconsistent Terraform proposal.")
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
                current = "".join(lines[patch.start_line - 1 : patch.end_line]).rstrip("\r\n")
                if current != patch.original_hcl:
                    raise TerraformPreviewError("Terraform source changed. Run a new scan.")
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

    @staticmethod
    def _gp3_hcl(source: str, size: int) -> str | None:
        # Only rewrite a single literal type assignment. Preserve the gp2 throughput
        # ceiling instead of silently accepting a lower gp3 default.
        updated, count = re.subn(
            r'(?m)^([ \t]*)(type[ \t]*=[ \t]*)"gp2"[ \t]*$',
            rf'\1\2"gp3"\n\1throughput = {gp3_throughput(size)}',
            source,
        )
        return updated if count == 1 else None

    @classmethod
    def is_gp3_preview(cls, patch: TerraformPatch, finding: ResourceFinding | None = None) -> bool:
        """Reject legacy actions and substituted HCL at preview and export boundaries."""
        if (
            patch.action_type != ActionType.UPGRADE_GP3
            or patch.rollback_steps != [_REVIEW_GUIDANCE]
            or patch.risk_level != RiskLevel.MEDIUM
        ):
            return False
        spans = cls._extract_block_spans(patch.original_hcl)
        if len(spans) != 1:
            return False
        kind, name, _, end, raw = spans[0]
        if (
            kind != "aws_ebs_volume"
            or patch.resource_block != f"{kind}.{name}"
            or raw != patch.original_hcl
            or end != patch.end_line - patch.start_line + 1
        ):
            return False
        attrs = cls._build_ast_lookup(_check_syntax(raw)).get((kind, name), {})
        size = attrs.get("size")
        if (
            type(size) is not int
            or not 1 <= size <= 1000
            or _unquote(attrs.get("type")) != "gp2"
            or {"count", "for_each", "iops", "throughput", "lifecycle"} & attrs.keys()
            or patch.proposed_hcl != cls._gp3_hcl(raw, size)
        ):
            return False
        if finding is not None:
            tags = cls._extract_tags_dict(attrs.get("tags"))
            if (
                finding.resource_id != patch.finding_id
                or size != finding.metadata.get("size_gb")
                or _unquote(attrs.get("availability_zone"))
                != finding.metadata.get("availability_zone")
                or _unquote(tags.get("Name")) != finding.name
                or any(_unquote(value) != finding.tags.get(key) for key, value in tags.items())
            ):
                return False
        after = cls._build_ast_lookup(_check_syntax(patch.proposed_hcl)).get((kind, name), {})
        return (
            _unquote(after.get("type")) == "gp3"
            and after.get("throughput") == gp3_throughput(size)
            and patch.unified_diff == cls._diff(raw, patch.proposed_hcl, patch.target_file)
        )

    @staticmethod
    def _diff(original: str, proposed: str, path: str) -> str:
        return "\n".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                proposed.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                lineterm="",
            )
        )

    def _build_verified_patch(
        self,
        finding: ResourceFinding,
        verdict: MLVerdict,
        block: IndexedTerraformBlock,
    ) -> TerraformPatch | None:
        amount = actionable_savings(finding, verdict)
        attrs = block.attributes
        tags = self._extract_tags_dict(attrs.get("tags"))
        if (
            not amount
            or block.tf_type != "aws_ebs_volume"
            or _unquote(attrs.get("type")) != "gp2"
            or attrs.get("size") != finding.metadata["size_gb"]
            or _unquote(attrs.get("availability_zone")) != finding.metadata["availability_zone"]
            or any(_unquote(value) != finding.tags.get(key) for key, value in tags.items())
            or {"count", "for_each", "iops", "throughput", "lifecycle"} & attrs.keys()
        ):
            return None
        proposed_hcl = self._gp3_hcl(block.raw_hcl, attrs["size"])
        if proposed_hcl is None:
            return None
        unified_diff = self._diff(block.raw_hcl, proposed_hcl, block.relative_path)
        patch = TerraformPatch(
            finding_id=finding.resource_id,
            target_file=block.relative_path,
            resource_block=block.address,
            start_line=block.start_line,
            end_line=block.end_line,
            action_type=ActionType.UPGRADE_GP3,
            original_hcl=block.raw_hcl,
            proposed_hcl=proposed_hcl,
            unified_diff=unified_diff,
            monthly_savings_usd=amount,
            risk_level=RiskLevel.MEDIUM,
            rollback_steps=[_REVIEW_GUIDANCE],
        )

        # Confirm the full .tf file still parses cleanly with this patch applied
        self.preview_patched_files([patch])
        return patch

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
