"""AWS Cost Optimization Hub and Cost Explorer Savings Plans coverage fusion."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from nervstack.scanners.base import create_boto_client
from nervstack.schemas import MLVerdict, ResourceFinding, utc_now


class CommitmentAdvisor:
    """Summarize commitment context without inferring compute savings."""

    def analyze(
        self,
        findings: Sequence[ResourceFinding],
        verdicts: Sequence[MLVerdict],
        *,
        demo_mode: bool = False,
        primary_region: str = "us-east-1",
    ) -> dict[str, Any]:
        """Compute Savings Plans coverage and stranded-commitment guardrails."""
        # CPU alone cannot substantiate compute savings or a change in commitments.
        advisory = "No verified EC2 savings. Review usage and commitments separately."
        if demo_mode:
            return {
                "source": "demo_fusion",
                "savings_plans_coverage_pct": 64.2,
                "coh_recommendations_count": 3,
                "reclaimable_compute_before_sp_usd": 0.0,
                "advisory": advisory,
            }

        coverage_pct: float | None = None
        coh_count = None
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
            coh_count = len(recs["items"]) if isinstance(recs.get("items"), list) else None
        except (BotoCoreError, ClientError, OSError):
            coh_count = None

        return {
            "source": "aws_ce_coh",
            "savings_plans_coverage_pct": coverage_pct,
            "coh_recommendations_count": coh_count,
            "reclaimable_compute_before_sp_usd": 0.0,
            "advisory": advisory,
        }
