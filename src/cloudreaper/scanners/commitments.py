"""AWS Cost Optimization Hub and Cost Explorer Savings Plans coverage fusion."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from cloudreaper.scanners.base import create_boto_client
from cloudreaper.schemas import ActionType, MLVerdict, ResourceFinding, ResourceType, utc_now


class CommitmentAdvisor:
    """Fuses Cost Explorer Savings Plans coverage with live zombie remediation."""

    def analyze(
        self,
        findings: Sequence[ResourceFinding],
        verdicts: Sequence[MLVerdict],
        *,
        demo_mode: bool = False,
        primary_region: str = "us-east-1",
    ) -> dict[str, Any]:
        """Compute Savings Plans coverage and stranded-commitment guardrails."""
        by_id = {v.resource_id: v for v in verdicts}
        reclaimable_compute = sum(
            f.estimated_monthly_savings_usd
            for f in findings
            if f.resource_type == ResourceType.EC2_INSTANCE
            and by_id.get(f.resource_id) is not None
            and by_id[f.resource_id].recommended_action
            in {ActionType.TERMINATE, ActionType.RIGHTSIZE}
        )
        if demo_mode:
            return {
                "source": "demo_fusion",
                "savings_plans_coverage_pct": 64.2,
                "coh_recommendations_count": 3,
                "reclaimable_compute_before_sp_usd": round(reclaimable_compute, 2),
                "advisory": (
                    f"Terminate/rightsize ${reclaimable_compute:.2f}/mo of EC2 waste BEFORE "
                    "purchasing 1-yr Compute Savings Plans to avoid stranded commitments."
                ),
            }

        coverage_pct: float | None = None
        coh_count = 0
        try:
            ce = create_boto_client("ce", "us-east-1")
            end_d = utc_now().date()
            start_d = end_d - timedelta(days=30)
            resp = ce.get_savings_plans_coverage(  # type: ignore[attr-defined]
                TimePeriod={"Start": start_d.isoformat(), "End": end_d.isoformat()},
                Granularity="MONTHLY",
            )
            rows = resp.get("SavingsPlansCoverages", [])
            if rows:
                cov = rows[-1].get("Coverage", {}).get("CoveragePercentage")
                if cov is not None:
                    coverage_pct = round(float(cov), 2)
        except (BotoCoreError, ClientError, OSError, ValueError):
            coverage_pct = None

        try:
            coh = create_boto_client("cost-optimization-hub", primary_region)
            recs = coh.list_recommendations(maxResults=25)  # type: ignore[attr-defined]
            coh_count = len(recs.get("items", []))
        except (BotoCoreError, ClientError, OSError):
            coh_count = 0

        return {
            "source": "aws_ce_coh",
            "savings_plans_coverage_pct": coverage_pct,
            "coh_recommendations_count": coh_count,
            "reclaimable_compute_before_sp_usd": round(reclaimable_compute, 2),
            "advisory": (
                f"Reclaim ${reclaimable_compute:.2f}/mo of EC2 waste before "
                "locking new Savings Plans."
            ),
        }
