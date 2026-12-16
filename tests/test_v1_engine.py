"""Tests for v1.0 runtime resilience, anti-AWS-tax patchers, TTL cache, and doctor CLI."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from cloudreaper.cli import app
from cloudreaper.config import Settings
from cloudreaper.iac.terraform_patcher import TerraformPatchEngine
from cloudreaper.ml.detector import WorkloadDetector
from cloudreaper.scanners.base import AsyncScanRunner
from cloudreaper.schemas import ActionType, MetricSeries, ResourceFinding, ResourceType
from cloudreaper.storage.lakehouse import FinOpsLakehouse


def test_tolerant_runner_and_metric_ttl_cache(tmp_path: Path) -> None:
    """Verify regional error isolation and DuckDB metric TTL caching."""

    async def _ok() -> list[str]:
        return ["us-east-1:ok"]

    async def _fail() -> list[str]:
        msg = "OptInRequired"
        raise RuntimeError(msg)

    runner = AsyncScanRunner(max_concurrency=4, max_workers=2)
    try:
        items = asyncio.run(runner.gather_tolerant([("east", _ok()), ("ap-south", _fail())]))
    finally:
        runner.shutdown()

    assert items == ["us-east-1:ok"]
    assert len(runner.warnings) == 1
    assert runner.warnings[0].scope == "ap-south"

    settings = Settings(
        demo_mode=False,
        data_dir=tmp_path,
        duckdb_path=tmp_path / "cache.duckdb",
        parquet_dir=tmp_path / "lake",
    )
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    series = MetricSeries(
        resource_id="i-cache01",
        metric_name="CPUUtilization",
        unit="Percent",
        timestamps=[now - timedelta(hours=1), now],
        values=[1.2, 1.4],
    )
    with FinOpsLakehouse(settings=settings) as lake:
        lake.put_cached_metrics("cw:14:abc", {"i-cache01": series})
        hit = lake.get_cached_metrics("cw:14:abc", ttl_minutes=30)
        miss = lake.get_cached_metrics("cw:14:abc", ttl_minutes=0)

    assert hit is not None and hit["i-cache01"].values == [1.2, 1.4]
    assert miss is None


def test_gp2_upgrade_and_nat_s3_endpoint_hcl_patches(tmp_path: Path) -> None:
    """Verify gp2->gp3 and NAT->S3 VPC Gateway Endpoint verdicts and AST-valid HCL."""
    tf_file = tmp_path / "network_storage.tf"
    tf_file.write_text(
        'resource "aws_ebs_volume" "app_data" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  size              = 100\n"
        '  type              = "gp2"\n'
        '  tags              = { Name = "app-data-gp2" }\n'
        "}\n\n"
        'resource "aws_nat_gateway" "egress_nat" {\n'
        "  subnet_id = aws_subnet.public_a.id\n"
        '  tags      = { Name = "prod-egress-nat" }\n'
        "}\n",
        encoding="utf-8",
    )
    vol = ResourceFinding(
        resource_id="vol-gp201",
        resource_type=ResourceType.EBS_VOLUME,
        region="us-east-1",
        name="app-data-gp2",
        state="in-use",
        monthly_cost_usd=10.0,
        estimated_monthly_savings_usd=2.0,
        metadata={"volume_type": "gp2", "size_gb": 100},
    )
    nat = ResourceFinding(
        resource_id="nat-active01",
        resource_type=ResourceType.NAT_GATEWAY,
        region="us-east-1",
        name="prod-egress-nat",
        monthly_cost_usd=32.85,
        estimated_monthly_savings_usd=0.0,
        metadata={"vpc_id": "vpc-111", "has_s3_gateway_endpoint": False},
    )
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    nat_series = MetricSeries(
        resource_id="nat-active01",
        metric_name="BytesOutToDestination",
        unit="Bytes",
        timestamps=[now - timedelta(hours=167 - i) for i in range(168)],
        values=[50_000.0] * 168,
    )

    findings, verdicts = WorkloadDetector().analyze_findings(
        [vol, nat], {"nat-active01": nat_series}
    )
    by_id = {v.resource_id: v for v in verdicts}
    assert by_id["vol-gp201"].recommended_action == ActionType.UPGRADE_GP3
    assert by_id["nat-active01"].recommended_action == ActionType.ADD_VPC_ENDPOINT

    engine = TerraformPatchEngine(tmp_path)
    rendered = engine.preview_patched_files(engine.generate_patches(findings, verdicts))
    patched_hcl = next(iter(rendered.values()))
    assert 'type              = "gp3"' in patched_hcl
    assert 'resource "aws_vpc_endpoint" "egress_nat_s3_gateway"' in patched_hcl


def test_doctor_cli_demo_mode(tmp_path: Path) -> None:
    """Verify cloudreaper doctor validates DuckDB, Terraform AST, and demo mode."""
    res = CliRunner().invoke(app, ["doctor", "--demo", "--data-dir", str(tmp_path), "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert all(item["status"] == "ok" for item in payload["checks"])


def test_policy_guardrails_and_commitment_fusion(tmp_path: Path) -> None:
    """Verify .cloudreaper.yaml blocks protected prod/tag resources and computes SP advisory."""
    from cloudreaper.policy import ReaperPolicy, enforce_policy_guardrails
    from cloudreaper.scanners.commitments import CommitmentAdvisor
    from cloudreaper.schemas import MLVerdict, WorkloadPattern

    pol = ReaperPolicy.load()
    prod_ec2 = ResourceFinding(
        resource_id="i-prod01",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-east-1",
        name="api-prod-1",
        monthly_cost_usd=200.0,
        estimated_monthly_savings_usd=200.0,
        tags={"Environment": "production"},
    )
    ignored_ebs = ResourceFinding(
        resource_id="vol-keep01",
        resource_type=ResourceType.EBS_VOLUME,
        region="us-east-1",
        name="dr-replica",
        monthly_cost_usd=50.0,
        estimated_monthly_savings_usd=50.0,
        tags={"ReaperIgnore": "true"},
    )
    verdicts = [
        MLVerdict(
            resource_id="i-prod01",
            workload_pattern=WorkloadPattern.ZOMBIE,
            recommended_action=ActionType.TERMINATE,
            confidence_score=0.95,
            rationale="Idle",
        ),
        MLVerdict(
            resource_id="vol-keep01",
            workload_pattern=WorkloadPattern.ZOMBIE,
            recommended_action=ActionType.DELETE,
            confidence_score=0.95,
            rationale="Unattached",
        ),
    ]
    upd_f, upd_v, notes = enforce_policy_guardrails([prod_ec2, ignored_ebs], verdicts, pol)
    assert all(v.recommended_action == ActionType.NO_ACTION for v in upd_v)
    assert all(f.estimated_monthly_savings_usd == 0.0 for f in upd_f)
    assert len(notes) == 2

    adv = CommitmentAdvisor().analyze(upd_f, upd_v, demo_mode=True)
    assert adv["savings_plans_coverage_pct"] == 64.2
    res = CliRunner().invoke(app, ["policy-check", "--json"])
    assert res.exit_code == 0 and json.loads(res.stdout)["organization"] == "InfraNerv"
