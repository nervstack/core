"""Bounded Linux benchmark. Only synthetic inputs, in-process responses and temporary files."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import resource
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from threading import Lock
from unittest.mock import patch

from botocore.exceptions import ClientError

from nervstack.config import Settings
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.ml.detector import WorkloadDetector
from nervstack.ml.seasonality import SeasonalState, assess_seasonality
from nervstack.policy import NervStackPolicy, enforce_policy_guardrails
from nervstack.scanners import cloudwatch
from nervstack.scanners.base import AsyncScanRunner
from nervstack.schemas import ResourceFinding, ScanReport
from nervstack.storage.lakehouse import FinOpsLakehouse
from nervstack.telemetry import metric_specs

END = datetime(2026, 10, 1, tzinfo=UTC)
HOURS = 720
REGIONS = ("us-east-1", "us-west-2", "eu-west-1", "ap-south-1")
KINDS = ("ec2_instance", "ec2_instance", "ec2_instance", "rds_instance", "nat_gateway")


def inventory(size, workspace, dense=False):
    """Meter every row in dense mode, or one quarter alongside structural findings."""
    rows = []
    source = []
    for i in range(size):
        slot = i % (5 if dense else 20)
        region = REGIONS[(i // 20) % len(REGIONS)]
        row = dict(
            region=region,
            resource_id=f"r-{i}",
            monthly_cost_usd=10,
            estimated_monthly_savings_usd=0,
            discovered_at=END,
        )
        if slot < len(KINDS):
            row.update(resource_type=KINDS[slot])
        elif i % 200 == 5:
            name = f"data-{i}"
            tags = {"Owner": "team", "Environment": "test"}
            row.update(
                resource_type="ebs_volume",
                state="in-use",
                resource_id=f"vol-{i}",
                name=name,
                tags={**tags, "Name": name, "NervStackReview": "gp3"},
                metadata=dict(
                    volume_type="gp2",
                    size_gb=100,
                    iops=300,
                    inventory_complete=True,
                    multi_attach=False,
                    attachment_state="attached",
                    instance_id=f"i-{i}",
                    instance_tags=tags,
                    device="/dev/sdf",
                    root_device="/dev/xvda",
                    availability_zone=region + "a",
                    instance_zone=region + "a",
                ),
            )
            source.append(f'''resource "aws_ebs_volume" "data_{i}" {{
  size = 100
  availability_zone = "{region}a"
  type = "gp2"
  tags = {{ Name = "{name}" }}
}}
''')
        else:
            row.update(
                resource_type=("ebs_snapshot", "ebs_volume", "elastic_ip")[i % 3], state="unknown"
            )
        rows.append(ResourceFinding(**row))
    (workspace / "main.tf").write_text("".join(source), encoding="utf-8")
    return rows


class Provider:
    """Model pagination, a throttled continuation, then a successful independent retry."""

    def __init__(self, unique, dense=False):
        self.dense = dense
        self.unique = unique
        self.lock = Lock()
        self.requests = self.pages = self.active = self.peak = 0
        self.fail = True

    def get_metric_data(self, **request):
        with self.lock:
            self.requests += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            start = int(request.get("NextToken", "0"))
            if start and self.fail:
                raise ClientError({"Error": {"Code": "Throttling"}}, "GetMetricData")
            stop = min(start + 180, HOURS)
            stamps = [request["StartTime"] + timedelta(hours=h) for h in range(start, stop)]
            results = []
            for q in request["MetricDataQueries"]:
                rid = q["MetricStat"]["Metric"]["Dimensions"][0]["Value"]
                i = int(rid.split("-")[1])
                slot = i % (5 if self.dense else 20)
                offset = i / 10000 if self.unique else (i // 20 % 4) / 10
                if slot < 3 and q["MetricStat"]["Unit"] == "Bytes":
                    values = [1 if slot == 2 else 0] * len(stamps)
                elif slot == 0:
                    values = [50 + h % 9 + offset for h in range(start, stop)]
                elif slot == 1:
                    values = [90 if h % 168 < 3 else 1 + offset for h in range(start, stop)]
                elif slot == 2:
                    values = [80 if h == 321 else 0.5 + offset for h in range(start, stop)]
                elif slot == 3:
                    values = [0] * len(stamps)
                else:
                    values = [1] * len(stamps)
                    if not start:
                        values[0] = -1
                results.append(
                    dict(Id=q["Id"], Timestamps=stamps, Values=values, StatusCode="Complete")
                )
            with self.lock:
                self.pages += 1
            page = {"MetricDataResults": results}
            if stop < HOURS:
                page["NextToken"] = str(stop)
            return page
        finally:
            with self.lock:
                self.active -= 1


async def collect(rows, settings, provider):
    runner = AsyncScanRunner(max_concurrency=4, max_workers=4)
    fetcher = cloudwatch.CloudWatchMetricsFetcher(runner, settings)
    try:
        with patch.object(cloudwatch, "create_boto_client", return_value=provider):
            interrupted = (await fetcher.fetch_for_findings(rows[:1], 30, END))["r-0"][
                "CPUUtilization"
            ]
            if interrupted.collection_complete or len(interrupted.values) != 180:
                raise RuntimeError("Interrupted collection was not retained as incomplete")
            provider.fail = False
            return await fetcher.fetch_for_findings(rows, 30, END)
    finally:
        runner.shutdown()


def run(size, unique=False, dense=False):
    stages = {}

    @contextmanager
    def measure(name):
        wall, cpu = time.perf_counter(), time.process_time()
        yield
        elapsed = time.perf_counter() - wall
        used = time.process_time() - cpu
        stages[name] = dict(
            wall_s=round(elapsed, 5), cpu_s=round(used, 5), cpu_pct=round(100 * used / elapsed, 1)
        )

    with tempfile.TemporaryDirectory() as tmp, measure("total"):
        root = Path(tmp)
        workspace = root / "infra"
        workspace.mkdir()
        settings = Settings(
            _env_file=None,
            _env_prefix="NERVSTACK_BENCHMARK_",
            demo_mode=True,
            data_dir=root / "data",
            duckdb_path=root / "data/benchmark.duckdb",
            parquet_dir=root / "data/lake",
        )
        policy = NervStackPolicy()
        provider = Provider(unique, dense)
        with measure("fixtures"):
            rows = inventory(size, workspace, dense)
        with measure("provider"):
            series = asyncio.run(collect(rows, settings, provider))
        points = sum(len(s.values) for group in series.values() for s in group.values())
        planned = sum(len(metric_specs(f.resource_type)) for f in rows)
        with measure("seasonal_including_quality"):
            seasonal = Counter(
                assess_seasonality(f, series[f.resource_id], END, 30)[1].state
                for f in rows
                if f.resource_id in series
            )
            invalid = seasonal[SeasonalState.INSUFFICIENT]
        with measure("classification_including_evidence"):
            findings, verdicts = WorkloadDetector().analyze_findings(
                rows, series, observation_time=END, lookback_days=30
            )
        with measure("policy"):
            findings, verdicts, _ = enforce_policy_guardrails(findings, verdicts, policy)
        with measure("proposals"):
            engine = TerraformPatchEngine(workspace)
            proposals = engine.generate_patches(findings, verdicts, policy=policy)
            engine.preview_patched_files(proposals)
        report = ScanReport(
            scan_id="synthetic",
            started_at=END,
            lookback_days=30,
            completed_at=END,
            findings=findings,
            verdicts=verdicts,
            patches=proposals,
        )
        with FinOpsLakehouse(settings) as lake:
            with measure("ingest"):
                counts = lake.ingest_report(report, series, policy=policy)
            for phase in ("query_first", "query_repeat"):
                with measure(phase):
                    totals = lake.get_waste_summary_by_service()
                    lake.get_top_offenders(limit=50)
                    trend = lake.get_scan_trend()
            with measure("parquet"):
                lake.export_parquet_lake(report.scan_id)
        db = settings.duckdb_path.stat().st_size
        parquet = sum(p.stat().st_size for p in settings.parquet_dir.rglob("*.parquet"))
        expected = 0 if dense else min(25, (size + 199) // 200)
        metered = size if dense else size // 4
        evidence = Counter(v.evidence_status for v in verdicts)
        if not (
            len(rows) == counts["findings"] == counts["verdicts"] == size
            and counts["metrics"] == points == planned * HOURS
            and invalid == metered // 5
            and seasonal[SeasonalState.OBSERVED] == metered // 5
            and not seasonal[SeasonalState.POSSIBLE]
            and evidence["observed"] == metered - invalid
            and len(proposals) == evidence["eligible"] == expected
            and report.total_potential_savings_usd
            == trend[0]["total_potential_savings_usd"]
            == round(expected * 1.88, 2)
            and sum(t["resource_count"] for t in totals) == size
            and all(
                v.evidence_status == "protected"
                for f, v in zip(findings, verdicts, strict=True)
                if f.resource_type == "ebs_snapshot"
            )
            and all(
                not f.estimated_monthly_savings_usd
                for f, v in zip(findings, verdicts, strict=True)
                if v.evidence_status != "eligible"
            )
        ):
            raise RuntimeError("Unexpected evidence, recovery, storage or savings result")
    return dict(
        resources=size,
        unique_cpu=unique,
        metered=metered,
        hours=HOURS,
        metric_series=sum(map(len, series.values())),
        expected_points=planned * HOURS,
        points=points,
        requests=provider.requests,
        pages=provider.pages,
        throttled=1,
        peak_calls=provider.peak,
        workers=4,
        evidence=evidence,
        observed_recurrence=seasonal[SeasonalState.OBSERVED],
        possible_recurrence=seasonal[SeasonalState.POSSIBLE],
        proposals=expected,
        savings=report.total_potential_savings_usd,
        duckdb_bytes=db,
        parquet_bytes=parquet,
        stages=stages,
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", type=int, choices=(100, 1000, 5000, 10000), default=100)
    parser.add_argument("--unique", action="store_true", help="Distinct CPU vectors per resource")
    parser.add_argument("--dense", action="store_true", help="Meter every resource")
    args = parser.parse_args()
    print(
        json.dumps(
            dict(
                platform=platform.platform(),
                cpus=os.cpu_count(),
                python=platform.python_version(),
                packages={
                    k: version(k)
                    for k in (
                        "duckdb",
                        "pyarrow",
                        "numpy",
                        "scipy",
                        "scikit-learn",
                        "statsmodels",
                        "pydantic",
                        "python-hcl2",
                        "botocore",
                    )
                },
            )
        ),
        flush=True,
    )
    print(json.dumps(run(args.size, args.unique, args.dense)))
