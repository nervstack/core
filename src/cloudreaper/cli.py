"""Command-line interface for CloudReaper by InfraNerv."""

from __future__ import annotations

import asyncio
import json
from contextlib import nullcontext
from pathlib import Path
from typing import Annotated

import typer
from botocore.exceptions import BotoCoreError, ClientError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cloudreaper.aws_runtime import AWSReadOnlyViolation, AWSScanInProgress, exclusive_aws_access
from cloudreaper.config import Settings, get_settings
from cloudreaper.demo import SAMPLE_INFRA
from cloudreaper.iac.terraform_patcher import TerraformPatchEngine
from cloudreaper.ml.detector import WorkloadDetector
from cloudreaper.policy import ReaperPolicy, enforce_policy_guardrails
from cloudreaper.scanners.base import AsyncScanRunner, create_boto_client, gather_scoped
from cloudreaper.scanners.cloudwatch import CloudWatchMetricsFetcher
from cloudreaper.scanners.commitments import CommitmentAdvisor
from cloudreaper.scanners.ec2_ebs import EC2EBSScanner
from cloudreaper.scanners.network_s3 import NetworkS3Scanner
from cloudreaper.scanners.rds import RDSScanner
from cloudreaper.schemas import MetricSeries, ResourceFinding, ScanReport, TerraformPatch, utc_now
from cloudreaper.storage.lakehouse import FinOpsLakehouse

app = typer.Typer(
    name="cloudreaper",
    help="CloudReaper by InfraNerv — FinOps telemetry lakehouse, ML detector, and IaC patcher.",
    no_args_is_help=True,
)
console = Console()


def _build_settings(
    demo: bool | None = None,
    regions: str | None = None,
    lookback_days: int | None = None,
    data_dir: Path | None = None,
) -> Settings:
    base = get_settings()
    updates: dict[str, object] = {}
    if demo is not None:
        updates["demo_mode"] = demo
    if regions:
        updates["aws_regions"] = [r.strip() for r in regions.split(",") if r.strip()]
    if lookback_days is not None:
        updates["lookback_days"] = lookback_days
    if data_dir is not None:
        updates["data_dir"] = data_dir
        updates["duckdb_path"] = data_dir / "cloudreaper.duckdb"
        updates["parquet_dir"] = data_dir / "lake"
    return base.model_copy(update=updates) if updates else base


def _terraform_dir(tf_dir: Path | None, demo: bool) -> Path:
    """Use bundled examples only in demo mode. Preserve the live workspace default."""
    if tf_dir is not None:
        return tf_dir
    return SAMPLE_INFRA if demo else Path("demo/sample_infra")


def _write_pr_bundle(
    output_dir: Path,
    report: ScanReport,
    patches: list[TerraformPatch],
    patched_files: dict[str, str],
) -> None:
    """Write PR dry-run bundle artifacts (patches.json, remediation.patch, PR_SUMMARY.md)."""
    output_dir.mkdir(parents=True, exist_ok=True)

    patches_payload = [p.model_dump(mode="json") for p in patches]
    (output_dir / "patches.json").write_text(
        json.dumps(patches_payload, indent=2),
        encoding="utf-8",
    )

    combined_diff = "\n".join(p.unified_diff for p in patches if p.unified_diff)
    (output_dir / "remediation.patch").write_text(
        (combined_diff + "\n") if combined_diff else "",
        encoding="utf-8",
    )

    total_patch_savings = round(sum(p.monthly_savings_usd for p in patches), 2)
    lines = [
        f"# CloudReaper by InfraNerv — Remediation PR ({report.scan_id})",
        "",
        f"- **Monthly Spend Audited:** ${report.total_monthly_spend_usd:,.2f}",
        f"- **Total Recoverable Savings:** ${report.total_potential_savings_usd:,.2f}/mo",
        f"- **IaC-Backed Patch Savings:** ${total_patch_savings:,.2f}/mo "
        f"across {len(patches)} patch(es)",
        "",
        "## Proposed Terraform Changes",
        "",
        "| Resource Block | Action | Risk | Est. Savings (/mo) |",
        "| :--- | :--- | :--- | ---: |",
    ]
    for patch in patches:
        lines.append(
            f"| `{patch.resource_block}` | `{patch.action_type.value}` | "
            f"`{patch.risk_level.value}` | ${patch.monthly_savings_usd:,.2f} |"
        )

    if patched_files:
        lines.extend(["", "## AST-Validated Target Files", ""])
        for rel_path in sorted(patched_files):
            lines.append(f"- `{rel_path}`")

    if report.account_mode == "demo":
        lines.insert(2, "**Synthetic demo data. Do not deploy these changes.**\n")
    (output_dir / "PR_SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


async def _execute_scan(
    settings: Settings,
    tf_dir: Path,
) -> tuple[ScanReport, dict[str, MetricSeries]]:
    started_at = utc_now()
    scan_id = f"scan-{started_at.strftime('%Y%m%d-%H%M%S')}"

    if settings.demo_mode:
        from cloudreaper.demo.seed_moto import synthetic_aws

        scope = synthetic_aws()
    else:
        scope = exclusive_aws_access()

    with scope:
        runner = AsyncScanRunner(settings.max_concurrency, settings.max_worker_threads)
        try:
            ec2, rds, net = await gather_scoped(
                EC2EBSScanner(runner=runner, settings=settings).scan_all_regions(),
                RDSScanner(runner=runner, settings=settings).scan_all_regions(),
                NetworkS3Scanner(runner=runner, settings=settings).scan_all_regions(),
            )
            raw_findings: list[ResourceFinding] = [*ec2, *rds, *net]
            cache = nullcontext() if settings.demo_mode else FinOpsLakehouse(settings=settings)
            with cache as cache_lake:
                metrics = await CloudWatchMetricsFetcher(
                    runner=runner, settings=settings
                ).fetch_for_findings(
                    raw_findings, lookback_days=settings.lookback_days, lakehouse=cache_lake
                )
        finally:
            runner.shutdown()

        classified_findings, verdicts = WorkloadDetector().analyze_findings(raw_findings, metrics)
        policy = ReaperPolicy.load(Path(".cloudreaper.yaml"))
        classified_findings, verdicts, policy_notes = enforce_policy_guardrails(
            classified_findings, verdicts, policy
        )
        sp_info = CommitmentAdvisor().analyze(
            classified_findings,
            verdicts,
            demo_mode=settings.demo_mode,
            primary_region=settings.aws_regions[0],
        )
    patches = TerraformPatchEngine(tf_dir).generate_patches(classified_findings, verdicts)
    warnings = [{"scope": w.scope, "code": w.code, "message": w.message} for w in runner.warnings]
    for note in policy_notes:
        warnings.append({"scope": "policy_guardrail", "code": "BLOCKED_BY_POLICY", "message": note})
    warnings.append(
        {"scope": "savings_plans", "code": "SP_FUSION", "message": str(sp_info["advisory"])}
    )

    report = ScanReport(
        scan_id=scan_id,
        account_mode="demo" if settings.demo_mode else "live",
        regions=list(settings.aws_regions),
        started_at=started_at,
        completed_at=utc_now(),
        findings=classified_findings,
        verdicts=verdicts,
        patches=patches,
        warnings=warnings,
    )

    with FinOpsLakehouse(settings=settings) as lake:
        lake.ingest_report(report, metrics)
        lake.export_parquet_lake(scan_id)

    return report, metrics


def _run_cli_scan(settings: Settings, tf_dir: Path) -> ScanReport:
    try:
        report, _ = asyncio.run(_execute_scan(settings=settings, tf_dir=tf_dir))
    except (AWSReadOnlyViolation, AWSScanInProgress) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
    return report


@app.command()
def scan(
    demo: Annotated[
        bool,
        typer.Option("--demo", help="Run against synthetic data in an offline Moto sandbox."),
    ] = False,
    regions: Annotated[
        str | None,
        typer.Option("--regions", help="Comma-separated AWS regions (e.g., us-east-1,us-west-2)."),
    ] = None,
    lookback_days: Annotated[
        int,
        typer.Option("--lookback-days", min=7, max=90, help="CloudWatch lookback window in days."),
    ] = 14,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="Directory for DuckDB store and Parquet lake."),
    ] = None,
    tf_dir: Annotated[
        Path | None,
        typer.Option("--tf-dir", help="Terraform workspace directory to match for patches."),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option("--output-dir", help="Export GitHub PR dry-run bundle artifacts here."),
    ] = None,
) -> None:
    """Scan AWS resources, run hybrid ML workload detection, and persist to lakehouse."""
    settings = _build_settings(
        demo=demo,
        regions=regions,
        lookback_days=lookback_days,
        data_dir=data_dir,
    )
    tf_dir = _terraform_dir(tf_dir, demo)
    if demo:
        console.print("[bold]Synthetic demo · offline AWS sandbox[/bold]")
    report = _run_cli_scan(settings, tf_dir)

    engine = TerraformPatchEngine(tf_dir)
    patched_files = engine.preview_patched_files(report.patches) if report.patches else {}
    if output_dir is not None:
        _write_pr_bundle(output_dir, report, report.patches, patched_files)

    verdict_by_id = {v.resource_id: v for v in report.verdicts}
    table = Table(title=f"CloudReaper Scan Summary ({report.scan_id})")
    table.add_column("Resource", style="bold")
    table.add_column("Type")
    table.add_column("Region")
    table.add_column("Pattern")
    table.add_column("Action")
    table.add_column("Spend/mo", justify="right")
    table.add_column("Savings/mo", justify="right", style="green")

    for finding in report.findings:
        verdict = verdict_by_id.get(finding.resource_id)
        pattern = verdict.workload_pattern.value if verdict else "unknown"
        action = verdict.recommended_action.value if verdict else "no_action"
        label = finding.name or finding.resource_id
        table.add_row(
            label,
            finding.resource_type.value,
            finding.region,
            pattern,
            action,
            f"${finding.monthly_cost_usd:,.2f}",
            f"${finding.estimated_monthly_savings_usd:,.2f}",
        )

    console.print(table)
    console.print(
        Panel(
            f"Monthly Spend: [bold]${report.total_monthly_spend_usd:,.2f}[/bold] | "
            f"Recoverable Savings: [bold green]"
            f"${report.total_potential_savings_usd:,.2f}/mo[/bold green] | "
            f"Terraform Patches: [bold]{len(report.patches)}[/bold]",
            title="CloudReaper by InfraNerv",
        )
    )


@app.command()
def report(
    scan_id: Annotated[
        str | None,
        typer.Option("--scan-id", help="Target scan ID (defaults to most recent scan)."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, max=100, help="Maximum top offenders to display."),
    ] = 10,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="Directory containing DuckDB store and Parquet lake."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit structured JSON output instead of Rich tables."),
    ] = False,
) -> None:
    """Query DuckDB lakehouse for waste summary by service, top offenders, and scan trends."""
    settings = _build_settings(data_dir=data_dir)
    with FinOpsLakehouse(settings=settings) as lake:
        by_service = lake.get_waste_summary_by_service(scan_id=scan_id)
        offenders = lake.get_top_offenders(scan_id=scan_id, limit=limit)
        trend = lake.get_scan_trend(limit=15)

    if as_json:
        payload = {
            "waste_by_service": by_service,
            "top_offenders": offenders,
            "scan_trend": trend,
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    svc_table = Table(title="Spend & Recoverable Savings by Service")
    svc_table.add_column("Cloud")
    svc_table.add_column("Resource Type")
    svc_table.add_column("Count", justify="right")
    svc_table.add_column("Monthly Spend", justify="right")
    svc_table.add_column("Potential Savings", justify="right", style="green")
    for row in by_service:
        svc_table.add_row(
            row["cloud_provider"],
            row["resource_type"],
            str(row["resource_count"]),
            f"${row['monthly_spend_usd']:,.2f}",
            f"${row['potential_savings_usd']:,.2f}",
        )
    console.print(svc_table)

    off_table = Table(title=f"Top {limit} Cost Offenders")
    off_table.add_column("Resource")
    off_table.add_column("Region")
    off_table.add_column("Pattern")
    off_table.add_column("Action")
    off_table.add_column("Savings/mo", justify="right", style="green")
    for row in offenders:
        off_table.add_row(
            str(row["name"] or row["resource_id"]),
            row["region"],
            row["workload_pattern"],
            row["recommended_action"],
            f"${row['estimated_monthly_savings_usd']:,.2f}",
        )
    console.print(off_table)


@app.command()
def patch(
    demo: Annotated[
        bool,
        typer.Option("--demo", help="Run against synthetic data in an offline Moto sandbox."),
    ] = False,
    tf_dir: Annotated[
        Path | None,
        typer.Option("--tf-dir", help="Terraform workspace directory to patch."),
    ] = None,
    apply: Annotated[
        bool,
        typer.Option("--apply", help="Write AST-validated HCL changes to target .tf files."),
    ] = False,
    output_dir: Annotated[
        Path | None,
        typer.Option("--output-dir", help="Export PR dry-run bundle artifacts here."),
    ] = None,
) -> None:
    """Generate AST-validated Terraform HCL patches and unified diffs."""
    settings = _build_settings(demo=demo)
    tf_dir = _terraform_dir(tf_dir, demo)
    if apply and tf_dir.resolve() == SAMPLE_INFRA:
        raise typer.BadParameter("Specify --tf-dir with a writable copy of the demo fixture")
    if demo:
        console.print("[bold]Synthetic demo · offline AWS sandbox[/bold]")
    report_obj = _run_cli_scan(settings, tf_dir)
    engine = TerraformPatchEngine(tf_dir)
    patched_files = engine.preview_patched_files(report_obj.patches) if report_obj.patches else {}

    if output_dir is not None:
        _write_pr_bundle(output_dir, report_obj, report_obj.patches, patched_files)

    if apply and patched_files:
        for rel_file, new_content in patched_files.items():
            target = engine.resolve_patch_file(rel_file)
            target.write_text(new_content, encoding="utf-8")
            console.print(f"[green]Applied AST-validated HCL to {target}[/green]")
    else:
        for p in report_obj.patches:
            console.print(f"[bold]{p.resource_block}[/bold] ({p.action_type.value})")
            console.print(p.unified_diff)


@app.command("export-ddl")
def export_ddl(
    bucket: Annotated[
        str | None,
        typer.Option("--bucket", help="S3 bucket name hosting Hive-partitioned Parquet lake."),
    ] = None,
    database: Annotated[
        str,
        typer.Option("--database", help="Athena/Glue database name."),
    ] = "cloudreaper_finops",
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Optional path to write SQL DDL file."),
    ] = None,
) -> None:
    """Generate AWS Athena DDL for querying the Hive-partitioned Parquet lake."""
    settings = _build_settings()
    with FinOpsLakehouse(settings=settings) as lake:
        ddl = lake.generate_athena_ddl(s3_bucket=bucket, database_name=database)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(ddl, encoding="utf-8")
        console.print(f"[green]Wrote Athena DDL to {output}[/green]")
    else:
        typer.echo(ddl)


@app.command()
def doctor(
    demo: Annotated[bool, typer.Option("--demo")] = False,
    tf_dir: Annotated[Path | None, typer.Option("--tf-dir")] = None,
    data_dir: Annotated[Path | None, typer.Option("--data-dir")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Run pre-flight health checks for DuckDB, AWS STS auth, and Terraform AST."""
    settings = _build_settings(demo=demo, data_dir=data_dir)
    tf_dir = _terraform_dir(tf_dir, demo)
    checks: list[dict[str, str]] = []
    try:
        with FinOpsLakehouse(settings=settings):
            checks.append(
                {"check": "duckdb_lakehouse", "status": "ok", "detail": str(settings.duckdb_path)}
            )
    except (OSError, RuntimeError, ValueError) as exc:
        checks.append({"check": "duckdb_lakehouse", "status": "fail", "detail": str(exc)})
    try:
        blocks = TerraformPatchEngine(tf_dir).index_workspace()
        checks.append(
            {
                "check": "terraform_ast",
                "status": "ok" if blocks else "warn",
                "detail": f"{len(blocks)} block(s) in {tf_dir}",
            }
        )
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        checks.append({"check": "terraform_ast", "status": "fail", "detail": str(exc)})
    if settings.demo_mode:
        checks.append(
            {
                "check": "aws_identity",
                "status": "ok",
                "detail": "Offline synthetic Moto sandbox. Live identity check skipped.",
            }
        )
    else:
        try:
            with exclusive_aws_access():
                sts = create_boto_client("sts", settings.aws_regions[0])
                ident = sts.get_caller_identity()  # type: ignore[attr-defined]
            checks.append(
                {
                    "check": "aws_identity",
                    "status": "ok",
                    "detail": f"Account {ident.get('Account')}",
                }
            )
        except (AWSReadOnlyViolation, AWSScanInProgress) as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from None
        except (BotoCoreError, ClientError, OSError) as exc:
            checks.append({"check": "aws_identity", "status": "warn", "detail": str(exc)})
    if as_json:
        typer.echo(json.dumps({"checks": checks}, indent=2))
        return
    tbl = Table(title="CloudReaper by InfraNerv — Pre-Flight Doctor")
    for col in ("Check", "Status", "Detail"):
        tbl.add_column(col)
    for c in checks:
        tbl.add_row(c["check"], c["status"].upper(), c["detail"])
    console.print(tbl)


@app.command("policy-check")
def policy_check(
    policy_file: Annotated[Path, typer.Option("--policy")] = Path(".cloudreaper.yaml"),
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Validate .cloudreaper.yaml blast-radius and tag protection rules."""
    pol = ReaperPolicy.load(policy_file)
    if as_json:
        typer.echo(pol.model_dump_json(indent=2))
        return
    tbl = Table(title=f"{pol.organization} — Active Blast-Radius Policy")
    tbl.add_column("Rule")
    tbl.add_column("Value")
    tbl.add_row("Protected Envs", ", ".join(pol.protected_environments))
    tbl.add_row("Blocked in Prod", ", ".join(a.value for a in pol.blocked_actions_in_protected_env))
    tbl.add_row("Max Cost / Patch", f"${pol.blast_radius.max_monthly_cost_usd_per_patch:.2f}/mo")
    tbl.add_row("Max Patches / Run", str(pol.blast_radius.max_patches_per_run))
    console.print(tbl)


def main() -> None:
    """Entry point for console script execution."""
    app()


if __name__ == "__main__":
    main()
