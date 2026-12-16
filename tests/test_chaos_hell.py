"""Adversarial chaos tests for HCL splicing, corrupt files, NaN signals, and throttling."""

from __future__ import annotations

import asyncio
import math
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cloudreaper.iac.terraform_patcher import TerraformPatchEngine
from cloudreaper.ml.detector import WorkloadDetector
from cloudreaper.policy import BlastRadiusLimits, ReaperPolicy, enforce_policy_guardrails
from cloudreaper.scanners.base import AsyncScanRunner
from cloudreaper.schemas import ActionType, MetricSeries, ResourceFinding, ResourceType


def test_hcl_chaos_same_file_multi_patch_and_corrupt_files(tmp_path: Path) -> None:
    """Verify multiple patches in one .tf file splice cleanly and corrupt HCL is skipped."""
    (tmp_path / "corrupt.tf").write_text('resource "aws_instance" "broken" {{{', encoding="utf-8")
    main_tf = tmp_path / "stack.tf"
    main_tf.write_text(
        'resource "aws_instance" "zombie_box" {\n'
        '  ami           = "ami-12345678"\n'
        '  instance_type = "m5.2xlarge"\n'
        '  tags          = { Name = "zombie-box" }\n'
        "}\n\n"
        'resource "aws_ebs_volume" "legacy_vol" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  size              = 200\n"
        '  type              = "gp2"\n'
        '  tags              = { Name = "legacy-vol" }\n'
        "}\n\n"
        'resource "aws_nat_gateway" "core_nat" {\n'
        "  subnet_id = aws_subnet.pub.id\n"
        '  tags      = { Name = "core-nat" }\n'
        "}\n",
        encoding="utf-8",
    )
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    ts = [now - timedelta(hours=167 - i) for i in range(168)]
    findings = [
        ResourceFinding(
            resource_id="i-z1",
            resource_type=ResourceType.EC2_INSTANCE,
            region="us-east-1",
            name="zombie-box",
            monthly_cost_usd=280.0,
            estimated_monthly_savings_usd=280.0,
            metadata={"instance_type": "m5.2xlarge"},
        ),
        ResourceFinding(
            resource_id="vol-g1",
            resource_type=ResourceType.EBS_VOLUME,
            region="us-east-1",
            name="legacy-vol",
            state="in-use",
            monthly_cost_usd=20.0,
            estimated_monthly_savings_usd=4.0,
            metadata={"volume_type": "gp2", "size_gb": 200},
        ),
        ResourceFinding(
            resource_id="nat-n1",
            resource_type=ResourceType.NAT_GATEWAY,
            region="us-east-1",
            name="core-nat",
            monthly_cost_usd=32.85,
            estimated_monthly_savings_usd=0.0,
            metadata={"vpc_id": "vpc-99", "has_s3_gateway_endpoint": False},
        ),
    ]
    metrics = {
        "i-z1": MetricSeries(
            resource_id="i-z1",
            metric_name="CPUUtilization",
            unit="Percent",
            timestamps=ts,
            values=[0.05] * 168,
        ),
        "nat-n1": MetricSeries(
            resource_id="nat-n1",
            metric_name="BytesOutToDestination",
            unit="Bytes",
            timestamps=ts,
            values=[90_000.0] * 168,
        ),
    }
    upd_f, verdicts = WorkloadDetector().analyze_findings(findings, metrics)
    engine = TerraformPatchEngine(tmp_path)
    patches = engine.generate_patches(upd_f, verdicts)
    assert len(patches) == 3
    rendered = engine.preview_patched_files(patches)
    patched = next(iter(rendered.values()))
    assert 'type              = "gp3"' in patched
    assert 'resource "aws_vpc_endpoint" "core_nat_s3_gateway"' in patched


def test_detector_adversarial_signals_and_blast_radius_flood() -> None:
    """Verify NaN/Inf series never crash ML and 40-zombie flood obeys blast-radius caps."""
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    toxic_values = [0.0, float("nan"), float("inf"), float("-inf"), -5.0, 12.0] * 28
    ec2 = ResourceFinding(
        resource_id="i-toxic",
        resource_type=ResourceType.EC2_INSTANCE,
        region="us-east-1",
        name="toxic-node",
        monthly_cost_usd=100.0,
        estimated_monthly_savings_usd=0.0,
        metadata={"instance_type": "t3.large"},
    )
    series = MetricSeries(
        resource_id="i-toxic",
        metric_name="CPUUtilization",
        unit="Percent",
        timestamps=[now - timedelta(hours=167 - i) for i in range(168)],
        values=toxic_values,
    )
    _, verdicts = WorkloadDetector().analyze_findings([ec2], {"i-toxic": series})
    assert len(verdicts) == 1
    assert not math.isnan(verdicts[0].confidence_score)

    # Flood 15 zombies against max_patches_per_run=5
    flood_f = [
        ResourceFinding(
            resource_id=f"i-flood-{idx}",
            resource_type=ResourceType.EC2_INSTANCE,
            region="us-east-1",
            name=f"worker-{idx}",
            monthly_cost_usd=50.0,
            estimated_monthly_savings_usd=50.0,
        )
        for idx in range(15)
    ]
    flood_v = [
        verdicts[0].model_copy(
            update={"resource_id": f"i-flood-{idx}", "recommended_action": ActionType.TERMINATE}
        )
        for idx in range(15)
    ]
    pol = ReaperPolicy(blast_radius=BlastRadiusLimits(max_patches_per_run=5))
    _, capped_v, notes = enforce_policy_guardrails(flood_f, flood_v, pol)
    active = [v for v in capped_v if v.recommended_action != ActionType.NO_ACTION]
    assert len(active) == 5
    assert len(notes) == 10


def test_runner_throttling_storm_isolation() -> None:
    """Verify 429 ThrottlingException storm across 5 regions isolates failures cleanly."""

    async def _throttled(r: str) -> list[str]:
        msg = f"ThrottlingException: Rate exceeded in {r}"
        raise RuntimeError(msg)

    async def _healthy() -> list[str]:
        return ["us-west-2:clean"]

    runner = AsyncScanRunner(max_concurrency=4, max_workers=2)
    try:
        coros = [(f"r-{i}", _throttled(f"r-{i}")) for i in range(5)] + [("us-west-2", _healthy())]
        res = asyncio.run(runner.gather_tolerant(coros))
    finally:
        runner.shutdown()

    assert res == ["us-west-2:clean"]
    assert len(runner.warnings) == 5
