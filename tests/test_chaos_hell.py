"""Adversarial chaos tests for HCL splicing, corrupt files, NaN signals, and throttling."""

from __future__ import annotations

import asyncio
import math
from datetime import UTC, datetime, timedelta
from pathlib import Path

from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.ml.detector import WorkloadDetector
from nervstack.policy import BlastRadiusLimits, NervStackPolicy, enforce_policy_guardrails
from nervstack.scanners.base import AsyncScanRunner
from nervstack.schemas import ActionType, MetricSeries, ResourceFinding, ResourceType


def test_hcl_chaos_same_file_multi_patch_and_corrupt_files(
    tmp_path: Path, gp2_volume: ResourceFinding
) -> None:
    """Verify multiple patches in one .tf file splice cleanly and corrupt HCL is skipped."""
    (tmp_path / "corrupt.tf").write_text('resource "aws_instance" "broken" {{{', encoding="utf-8")
    main_tf = tmp_path / "stack.tf"
    main_tf.write_text(
        "".join(
            f'resource "aws_ebs_volume" "legacy_vol_{i}" {{\n'
            '  availability_zone = "us-east-1a"\n'
            "  size              = 100\n"
            '  type              = "gp2"\n'
            f'  tags              = {{ Name = "legacy-vol-{i}" }}\n'
            "}\n\n"
            for i in range(3)
        ),
        encoding="utf-8",
    )
    findings = [
        gp2_volume.model_copy(
            update={
                "resource_id": f"vol-{i}",
                "name": f"legacy-vol-{i}",
                "tags": {**gp2_volume.tags, "Name": f"legacy-vol-{i}"},
            }
        )
        for i in range(3)
    ]
    metrics = {}
    upd_f, verdicts = WorkloadDetector().analyze_findings(findings, metrics)
    engine = TerraformPatchEngine(tmp_path)
    patches = engine.generate_patches(upd_f, verdicts)
    assert len(patches) == 3
    rendered = engine.preview_patched_files(patches)
    patched = next(iter(rendered.values()))
    assert 'type              = "gp3"' in patched
    assert patched.count("throughput = 128") == 3


def test_detector_adversarial_signals_and_blast_radius_flood(gp2_volume: ResourceFinding) -> None:
    """Verify NaN/Inf series never crash ML and eligible proposal flood obeys blast-radius caps."""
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

    assert verdicts[0].recommended_action == ActionType.NO_ACTION
    flood_f = [
        gp2_volume.model_copy(update={"resource_id": f"vol-flood-{idx}"}) for idx in range(15)
    ]
    flood_f, flood_v = WorkloadDetector().analyze_findings(flood_f, {})
    pol = NervStackPolicy(blast_radius=BlastRadiusLimits(max_patches_per_run=5))
    capped_f, capped_v, notes = enforce_policy_guardrails(flood_f, flood_v, pol)
    active = [v for v in capped_v if v.recommended_action != ActionType.NO_ACTION]
    assert len(active) == 5
    assert len(notes) == 10
    assert all(f.estimated_monthly_savings_usd == 0 for f in capped_f[5:])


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
