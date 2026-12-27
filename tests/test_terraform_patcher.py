"""Unit and integration tests for the AST-validated Terraform HCL patch engine."""

from __future__ import annotations

import asyncio
from pathlib import Path

import hcl2

from cloudreaper.config import Settings
from cloudreaper.demo import SAMPLE_INFRA
from cloudreaper.demo.seed_moto import synthetic_aws
from cloudreaper.iac.terraform_patcher import TerraformPatchEngine
from cloudreaper.ml.detector import WorkloadDetector
from cloudreaper.scanners.cloudwatch import CloudWatchMetricsFetcher
from cloudreaper.scanners.ec2_ebs import EC2EBSScanner
from cloudreaper.scanners.network_s3 import NetworkS3Scanner
from cloudreaper.scanners.rds import RDSScanner
from cloudreaper.schemas import (
    ActionType,
    MLVerdict,
    ResourceFinding,
    ResourceType,
    RiskLevel,
    WorkloadPattern,
)


def test_terraform_patcher_end_to_end_moto_and_hcl2_roundtrip() -> None:
    """Verify all 8 sample_infra blocks patch cleanly and round-trip through python-hcl2."""

    async def _run() -> list[object]:
        with synthetic_aws():
            cfg = Settings(demo_mode=True)
            ec2, rds, net = await asyncio.gather(
                EC2EBSScanner(settings=cfg).scan_all_regions(),
                RDSScanner(settings=cfg).scan_all_regions(),
                NetworkS3Scanner(settings=cfg).scan_all_regions(),
            )
            findings = [*ec2, *rds, *net]
            metrics = await CloudWatchMetricsFetcher(settings=cfg).fetch_for_findings(
                findings, lookback_days=14
            )
            updated, verdicts = WorkloadDetector().analyze_findings(findings, metrics)
            engine = TerraformPatchEngine(SAMPLE_INFRA)
            patches = engine.generate_patches(updated, verdicts)
            rendered = engine.preview_patched_files(patches)
            return [patches, rendered]

    patches, rendered = asyncio.run(_run())  # type: ignore[misc]
    assert len(patches) == 8
    assert "sample_infra/main.tf" in rendered

    by_addr = {p.resource_block: p for p in patches}

    # Periodic batch worker gets non-destructive EventBridge schedule, NOT removed{}
    batch_patch = by_addr["aws_instance.sunday_billing_batch"]
    assert batch_patch.action_type == ActionType.SCHEDULE_STOP
    assert batch_patch.risk_level == RiskLevel.LOW
    assert 'AutoSchedule = "cloudreaper-sunday-batch"' in batch_patch.proposed_hcl
    assert "aws_cloudwatch_event_rule" in batch_patch.proposed_hcl
    assert "removed {" not in batch_patch.proposed_hcl

    # Zombie EC2 instances get Terraform 1.7+ removed{} blocks
    zombie_patch = by_addr["aws_instance.zombie_etl_1"]
    assert zombie_patch.action_type == ActionType.TERMINATE
    assert "from = aws_instance.zombie_etl_1" in zombie_patch.proposed_hcl
    assert "destroy = true" in zombie_patch.proposed_hcl

    # Idle RDS gets HIGH blast-radius risk rating
    rds_patch = by_addr["aws_db_instance.idle_reporting_db"]
    assert rds_patch.action_type == ActionType.DELETE
    assert rds_patch.risk_level == RiskLevel.HIGH

    # Full patched file parses cleanly in python-hcl2
    parsed_after = hcl2.loads(rendered["sample_infra/main.tf"])
    assert "resource" in parsed_after


def test_terraform_patcher_rightsize_and_s3_lifecycle(tmp_path: Path) -> None:
    """Verify in-place tier rightsizing and S3 incomplete multipart lifecycle injection."""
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
  bucket = "infranerv-raw-telemetry-2026"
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
            resource_id="infranerv-raw-telemetry-2026",
            resource_type=ResourceType.S3_BUCKET,
            region="us-east-1",
            name="infranerv-raw-telemetry-2026",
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
            resource_id="infranerv-raw-telemetry-2026",
            workload_pattern=WorkloadPattern.ZOMBIE,
            recommended_action=ActionType.ABORT_MULTIPART,
            confidence_score=0.96,
            rationale="Incomplete multipart uploads detected.",
        ),
    ]

    engine = TerraformPatchEngine(tf_dir)
    patches = engine.generate_patches(findings, verdicts)
    assert len(patches) == 2

    rendered = engine.preview_patched_files(patches)
    patched_hcl = rendered["infra/workloads.tf"]
    assert 'instance_type = "m5.xlarge"' in patched_hcl
    assert "aws_s3_bucket_lifecycle_configuration" in patched_hcl
    assert "days_after_initiation = 7" in patched_hcl
    hcl2.loads(patched_hcl)


def test_demo_is_not_part_of_an_enclosing_workspace() -> None:
    """Scanning a checkout or installed package must not discover its demo as customer HCL."""
    assert TerraformPatchEngine(SAMPLE_INFRA.parent).index_workspace() == []
    assert len(TerraformPatchEngine(SAMPLE_INFRA).index_workspace()) == 8
