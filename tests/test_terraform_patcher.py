"""Unit and integration tests for the in-memory Terraform proposal engine."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import hcl2
import pytest

from nervstack.config import Settings
from nervstack.demo import SAMPLE_INFRA
from nervstack.demo.seed_moto import synthetic_aws
from nervstack.iac.terraform_patcher import TerraformPatchEngine, TerraformPreviewError
from nervstack.ml.detector import WorkloadDetector
from nervstack.scanners.cloudwatch import CloudWatchMetricsFetcher
from nervstack.scanners.ec2_ebs import EC2EBSScanner
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import (
    ActionType,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    TerraformPatch,
    WorkloadPattern,
)


def _check_recovery_guidance(patches: list[TerraformPatch]) -> None:
    for patch in patches:
        guidance = " ".join(patch.rollback_steps)
        assert "review" in guidance.lower()
        assert not re.search(r"\b(terraform|tofu|git|aws)\s+|-target=", guidance, re.I)


def test_terraform_patcher_end_to_end_moto_and_hcl2_roundtrip() -> None:
    """The eight indexed synthetic blocks do not justify any proposals."""

    original = (SAMPLE_INFRA / "main.tf").read_bytes()

    async def _run() -> list[object]:
        with synthetic_aws() as seeded:
            cfg = Settings(demo_mode=True)
            ec2, rds, net = await asyncio.gather(
                EC2EBSScanner(settings=cfg).scan_all_regions(),
                RDSScanner(settings=cfg).scan_all_regions(),
                NetworkS3Scanner(settings=cfg).scan_all_regions(),
            )
            findings = [*ec2, *rds, *net]
            metrics = await CloudWatchMetricsFetcher(settings=cfg).fetch_for_findings(
                findings, lookback_days=14, end_time=seeded.metric_end
            )
            updated, verdicts = WorkloadDetector().analyze_findings(
                findings, metrics, observation_time=seeded.metric_end
            )
            engine = TerraformPatchEngine(SAMPLE_INFRA)
            patches = engine.generate_patches(updated, verdicts)
            rendered = engine.preview_patched_files(patches)
            return [patches, rendered]

    patches, rendered = asyncio.run(_run())  # type: ignore[misc]
    assert patches == [] and rendered == {}
    assert (SAMPLE_INFRA / "main.tf").read_bytes() == original


def test_terraform_patcher_rightsize_and_s3_lifecycle(tmp_path: Path) -> None:
    """Caller-supplied actions cannot authorize rightsizing or bucket-wide changes."""
    tf_dir = tmp_path / "infra"
    tf_dir.mkdir()
    tf_file = tf_dir / "workloads.tf"
    tf_file.write_text(
        """
resource "aws_instance" "app_api" {
  ami           = "ami-12345678"
  instance_type = "m5.2xlarge"

  tags = {
    Name = "core-api-server"
  }
}

resource "aws_s3_bucket" "data_lake" {
  bucket = "nervstack-raw-telemetry-2026"
}
""".strip()
        + "\n",
        encoding="utf-8",
    )

    findings = [
        ResourceFinding(
            resource_id="i-api-01",
            resource_type=ResourceType.EC2_INSTANCE,
            region="us-east-1",
            name="core-api-server",
            instance_type_or_tier="m5.2xlarge",
            monthly_cost_usd=280.32,
            estimated_monthly_savings_usd=140.16,
        ),
        ResourceFinding(
            resource_id="nervstack-raw-telemetry-2026",
            resource_type=ResourceType.S3_BUCKET,
            region="us-east-1",
            name="nervstack-raw-telemetry-2026",
            monthly_cost_usd=45.0,
            estimated_monthly_savings_usd=45.0,
        ),
    ]
    verdicts = [
        MLVerdict(
            resource_id="i-api-01",
            workload_pattern=WorkloadPattern.OVER_PROVISIONED,
            recommended_action=ActionType.RIGHTSIZE,
            confidence_score=0.88,
            rationale="Steady 11% CPU utilization.",
        ),
        MLVerdict(
            resource_id="nervstack-raw-telemetry-2026",
            workload_pattern=WorkloadPattern.ZOMBIE,
            recommended_action=ActionType.ABORT_MULTIPART,
            confidence_score=0.96,
            rationale="Incomplete multipart uploads detected.",
        ),
    ]

    original = tf_file.read_bytes()
    engine = TerraformPatchEngine(tf_dir)
    patches = engine.generate_patches(findings, verdicts)
    assert patches == []
    assert tf_file.read_bytes() == original


def test_valid_gp3_preview_and_source_integrity(
    tmp_path: Path, gp2_volume: ResourceFinding
) -> None:
    from nervstack.cli import _write_pr_bundle
    from nervstack.schemas import ScanReport
    from nervstack.storage.lakehouse import FinOpsLakehouse

    tf_dir = tmp_path / "infra"
    tf_dir.mkdir()
    tf_file = tf_dir / "main.tf"
    tf_file.write_text(
        'resource "aws_ebs_volume" "data" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  size = 100\n"
        '  type = "gp2"\n'
        '  tags = { Name = "app-data-gp2" }\n'
        "}\n"
    )
    original = tf_file.read_bytes()
    engine = TerraformPatchEngine(tf_dir)
    findings, verdicts = WorkloadDetector().analyze_findings([gp2_volume], {})
    patches = engine.generate_patches(findings, verdicts)
    assert len(patches) == 1
    assert patches[0].monthly_savings_usd == 1.88
    _check_recovery_guidance(patches)
    rendered = engine.preview_patched_files(patches)
    assert "throughput = 128" in rendered["infra/main.tf"]
    assert "resource" in hcl2.loads(rendered["infra/main.tf"])
    report = ScanReport(
        scan_id="data-review", findings=findings, verdicts=verdicts, patches=patches
    )
    assert report.total_potential_savings_usd == 1.88
    with FinOpsLakehouse(Settings(data_dir=tmp_path / "lake")) as lake:
        lake.ingest_report(report)
        assert lake.get_patches_for_scan()[0]["proposed_hcl"] == patches[0].proposed_hcl
        assert lake.get_scan_trend()[0]["total_potential_savings_usd"] == 1.88
    _write_pr_bundle(tmp_path / "bundle", report, patches, rendered)
    assert '+  type = "gp3"' in (tmp_path / "bundle/remediation.patch").read_text()
    for change in ({"proposed_hcl": "private_field = {"}, {"action_type": ActionType.DELETE}):
        invalid = patches[0].model_copy(update=change)
        with pytest.raises(TerraformPreviewError) as error:
            engine.preview_patched_files([invalid])
        assert "private_field" not in str(error.value)
    assert tf_file.read_bytes() == original
    tf_file.write_bytes(original + b"private_field = {")
    with pytest.raises(TerraformPreviewError, match="HCL syntax") as error:
        engine.preview_patched_files(patches)
    assert "private_field" not in str(error.value)
    tf_file.write_bytes(original.replace(b"size = 100", b"size = 200"))
    assert engine.generate_patches(findings, verdicts) == []
    with pytest.raises(TerraformPreviewError, match="changed"):
        engine.preview_patched_files(patches)


def test_demo_is_not_part_of_an_enclosing_workspace() -> None:
    """Scanning a checkout or installed package must not discover its demo as customer HCL."""
    assert TerraformPatchEngine(SAMPLE_INFRA.parent).index_workspace() == []
    assert len(TerraformPatchEngine(SAMPLE_INFRA).index_workspace()) == 8


def test_index_propagates_unexpected_parser_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_parse(source: str) -> None:
        raise RuntimeError(source)

    original = b"# private content"
    source = tmp_path / "main.tf"
    source.write_bytes(original)
    monkeypatch.setattr(hcl2, "loads", fail_parse)
    with pytest.raises(TerraformPreviewError, match="Cannot parse") as error:
        TerraformPatchEngine(tmp_path).index_workspace()
    assert "private content" not in str(error.value)
    assert source.read_bytes() == original


def test_workspace_links_cannot_escape_to_other_source(tmp_path: Path) -> None:
    workspace = tmp_path / "infra"
    workspace.mkdir()
    external = tmp_path / "main.tf"
    original = (SAMPLE_INFRA / "main.tf").read_bytes()
    external.write_bytes(original)
    (workspace / "main.tf").symlink_to(external)
    engine = TerraformPatchEngine(workspace)
    with pytest.raises(TerraformPreviewError, match="links"):
        engine.index_workspace()
    with pytest.raises(FileNotFoundError):
        engine.resolve_patch_file("../main.tf")
    assert external.read_bytes() == original


@pytest.mark.parametrize("original", [b"\xff", b'resource "aws_instance" "broken" {{{'])
def test_unusable_source_fails_indexing(tmp_path: Path, original: bytes) -> None:
    source = tmp_path / "main.tf"
    source.write_bytes(original)
    with pytest.raises(TerraformPreviewError):
        TerraformPatchEngine(tmp_path).index_workspace()
    assert source.read_bytes() == original
