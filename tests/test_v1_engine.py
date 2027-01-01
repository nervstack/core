"""Tests for v1.0 runtime resilience, anti-AWS-tax patchers, TTL cache, and doctor CLI."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from nervstack.cli import app
from nervstack.config import Settings
from nervstack.demo.seed_moto import build_hourly_series
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.ml.detector import WorkloadDetector
from nervstack.scanners.base import AsyncScanRunner
from nervstack.schemas import ActionType, MetricSeries, ResourceFinding, ResourceType
from nervstack.storage.lakehouse import FinOpsLakehouse
from tests.test_evidence import with_secondaries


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
    series = build_hourly_series("i-cache01", "CPUUtilization", "Percent", 336, "zombie", now)
    with FinOpsLakehouse(settings=settings) as lake:
        lake.put_cached_metrics("cw:14:abc", {"i-cache01": series})
        hit = lake.get_cached_metrics("cw:14:abc", ttl_minutes=30)
        miss = lake.get_cached_metrics("cw:14:abc", ttl_minutes=0)

        assert hit is not None and hit["i-cache01"] == series
        legacy = MetricSeries(
            resource_id=series.resource_id,
            metric_name=series.metric_name,
            unit=series.unit,
            period_seconds=3600,
            timestamps=series.timestamps,
            values=series.values,
        )
        lake.put_cached_metrics("legacy", {legacy.resource_id: legacy})
        assert lake.get_cached_metrics("legacy", 30) is None
        for change in (
            {"collection_complete": False},
            {"requested_start": None},
            {"requested_end": now - timedelta(hours=1)},
        ):
            lake.put_cached_metrics("test", {"i-cache01": series.model_copy(update=change)})
            assert lake.get_cached_metrics("test", 30) is None
        lake._conn.execute(
            "UPDATE metric_cache SET cached_at = CURRENT_TIMESTAMP - INTERVAL '31 minutes'"
        )
        assert lake.get_cached_metrics("cw:14:abc", 30) is None
    assert miss is None


def test_gp2_upgrade_and_nat_s3_endpoint_hcl_patches(
    tmp_path: Path, gp2_volume: ResourceFinding
) -> None:
    """Only the data volume supports a proposal. Egress cannot attribute traffic to S3."""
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
    nat_series = build_hourly_series(
        "nat-active01", "BytesOutToDestination", "Bytes", 168, "zero", now
    )
    nat_series.values = [50_000.0] * 168
    findings, verdicts = WorkloadDetector().analyze_findings(
        [gp2_volume, nat], {"nat-active01": with_secondaries(nat, nat_series)}, observation_time=now
    )
    assert verdicts[0].recommended_action == ActionType.UPGRADE_GP3
    assert verdicts[1].recommended_action == ActionType.NO_ACTION
    assert verdicts[1].workload_pattern == "healthy" and "S3 traffic" in verdicts[1].rationale
    assert findings[1].estimated_monthly_savings_usd == 0

    engine = TerraformPatchEngine(tmp_path)
    original = tf_file.read_bytes()
    patches = engine.generate_patches(findings, verdicts)
    assert len(patches) == 1
    for patch in patches:
        guidance = " ".join(patch.rollback_steps).lower()
        assert "review" in guidance and "terraform " not in guidance and "git " not in guidance
    rendered = engine.preview_patched_files(patches)
    assert tf_file.read_bytes() == original
    patched_hcl = next(iter(rendered.values()))
    assert 'type              = "gp3"' in patched_hcl
    assert "aws_vpc_endpoint" not in patched_hcl


def test_doctor_cli_demo_mode(tmp_path: Path) -> None:
    """Verify nervstack doctor validates DuckDB, Terraform AST, and demo mode."""
    res = CliRunner().invoke(app, ["doctor", "--demo", "--data-dir", str(tmp_path), "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert all(item["status"] == "ok" for item in payload["checks"])


def test_policy_guardrails_and_commitment_fusion(tmp_path: Path) -> None:
    """Verify .nervstack.yaml blocks protected prod/tag resources and computes SP advisory."""
    from nervstack.policy import NervStackPolicy, enforce_policy_guardrails
    from nervstack.scanners.commitments import CommitmentAdvisor
    from nervstack.schemas import MLVerdict, WorkloadPattern

    pol = NervStackPolicy.load()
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
