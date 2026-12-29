"""Command-line interface for NervStack."""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import socket
import sys
import webbrowser
from collections.abc import Iterable
from contextlib import AbstractContextManager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import Annotated

import duckdb
import typer
from botocore.exceptions import BotoCoreError, ClientError
from pydantic_settings import SettingsError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from nervstack import __version__
from nervstack import aws_runtime as aws
from nervstack.aws_runtime import AWSReadOnlyViolation, AWSScanInProgress
from nervstack.config import Settings, get_settings
from nervstack.demo import SAMPLE_INFRA
from nervstack.iac.terraform_patcher import TerraformPatchEngine, TerraformPreviewError
from nervstack.ml.detector import WorkloadDetector
from nervstack.paths import PathError, directory, make_directory, regular_file, separate, writable
from nervstack.policy import NervStackPolicy, enforce_policy_guardrails
from nervstack.scanners.base import (
    AsyncScanRunner,
    PricingCatalog,
    gather_scoped,
)
from nervstack.scanners.cloudwatch import CloudWatchMetricsFetcher, telemetry_issue
from nervstack.scanners.commitments import CommitmentAdvisor
from nervstack.scanners.ec2_ebs import EC2EBSScanner
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import (
    MetricSeries,
    ResourceFinding,
    ResourceType,
    ScanReport,
    TerraformPatch,
    utc_now,
)
from nervstack.storage.lakehouse import (
    FinOpsLakehouse,
    last_report,
    managed_storage,
    remember_report,
    validate_partitions,
    validate_storage,
)

app = typer.Typer(
    name="nervstack",
    help="NervStack — Proof before delete. Investigate AWS costs and preview Terraform changes.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
console = Console()


def _version(value: bool) -> None:
    if value:
        typer.echo(f"nervstack {__version__}")
        raise typer.Exit()


@app.callback()
def main_options(
    ctx: typer.Context,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    """Global CLI options."""
    if os.name == "posix" and ctx.invoked_subcommand in {
        "start",
        "serve",
        "scan",
        "patch",
        "doctor",
    }:
        # Set the process mask once, before starting workers. DuckDB can create a new
        # journal at any commit, including when the database itself already exists.
        previous = os.umask(0o077)
        os.umask(previous | 0o077)
        ctx.call_on_close(lambda: os.umask(previous))


def _build_settings(
    demo: bool | None = None,
    regions: str | None = None,
    lookback_days: int | None = None,
    data_dir: Path | None = None,
) -> Settings:
    try:
        base = get_settings()
    except (ValueError, OSError, SettingsError) as exc:
        typer.echo(
            "Invalid NervStack settings. Check regions, data paths and XDG_DATA_HOME.",
            err=True,
        )
        raise typer.Exit(code=1) from exc
    updates: dict[str, object] = {}
    if demo is not None:
        updates["demo_mode"] = demo
    if regions is not None:
        updates["aws_regions"] = [r.strip() for r in regions.split(",")]
    if lookback_days is not None:
        updates["lookback_days"] = lookback_days
    if data_dir is not None:
        updates["data_dir"] = data_dir
        updates["duckdb_path"] = data_dir / "nervstack.duckdb"
        updates["parquet_dir"] = data_dir / "lake"
    return base.model_copy(update=updates) if updates else base


def _terraform_dir(tf_dir: Path | None, demo: bool) -> Path | None:
    """Live CLI scans can collect inventory without a local Terraform workspace."""
    if tf_dir is not None:
        return directory(tf_dir, required=True)
    if demo:
        return directory(SAMPLE_INFRA, required=True)
    return None


class ExportError(ValueError):
    """An artifact destination is unsafe or could not be written."""


_COST_SCOPE = (
    "Modeled costs cover scan findings only. The scanner excludes some resources, "
    "including attached gp3 volumes. See AWS billing for total account spend."
)
_BUNDLE_FILES = ("patches.json", "remediation.patch", "PR_SUMMARY.md")


def _export_directory(path: Path, members: Iterable[str] = _BUNDLE_FILES) -> Path:
    try:
        members = tuple(members)
        root = directory(writable(path), output=True, private="patches.json" in members)
        for name in members:
            if not name or name in {".", ".."} or Path(name).name != name:
                raise ExportError("Invalid export filename.")
            regular_file(writable(root / name))
        return root
    except PathError as exc:
        raise ExportError(f"Cannot export artifacts. {exc}") from exc


def _export_text(directory: Path, artifacts: dict[str, str]) -> None:
    """Stage every member before publishing regular files one at a time."""
    try:
        directory = make_directory(_export_directory(directory, artifacts))
        with TemporaryDirectory(dir=directory) as staging:
            for name, content in artifacts.items():
                staged = Path(staging) / name
                staged.touch(mode=0o600, exist_ok=False)
                staged.write_text(content, encoding="utf-8")
            _export_directory(directory, artifacts)
            for name in artifacts:
                (Path(staging) / name).replace(directory / name)
    except (OSError, UnicodeError, PathError) as exc:
        raise ExportError("Cannot export artifacts. Check the directory and permissions.") from exc


def _write_pr_bundle(
    output_dir: Path,
    report: ScanReport,
    patches: list[TerraformPatch],
    patched_files: dict[str, str],
) -> None:
    """Export proposals and estimated savings for human review."""
    inventory = {f.resource_id: f for f in report.findings}
    checked, verdicts, _ = enforce_policy_guardrails(
        report.findings, report.verdicts, NervStackPolicy.load()
    )
    if verdicts != report.verdicts or len({p.finding_id for p in patches}) != len(patches):
        raise ExportError("Policy or proposals changed. Run a new scan.")
    amounts = {f.resource_id: f.estimated_monthly_savings_usd for f in checked}
    if patches != report.patches or any(
        not amounts.get(p.finding_id)
        or p.monthly_savings_usd != amounts[p.finding_id]
        or not TerraformPatchEngine.is_gp3_preview(p, inventory[p.finding_id])
        for p in patches
    ):
        raise ExportError("Cannot export unverified proposals.")
    patches_payload = [p.model_dump(mode="json") for p in patches]
    combined_diff = "\n".join(p.unified_diff for p in patches if p.unified_diff)
    total_patch_savings = round(sum(p.monthly_savings_usd for p in patches), 2)

    def label(value: str) -> str:
        # Keep file names and generated labels inside a single Markdown code span.
        return re.sub(r"[\x00-\x1f`|<>]", "_", value)

    lines = [
        f"# NervStack — Terraform proposals ({label(report.scan_id)})",
        "",
        "For review only. No source or infrastructure was changed. Savings are estimates.",
        "HCL syntax checks do not verify resource identity, provider behavior or safety.",
        "",
        _COST_SCOPE,
        "",
        f"- **Modeled monthly cost of findings** ${report.total_monthly_spend_usd:,.2f}",
        f"- **Estimated Potential Savings:** ${report.total_potential_savings_usd:,.2f}/mo",
        f"- **Estimated Savings from Proposals:** ${total_patch_savings:,.2f}/mo "
        f"across {len(patches)} patch(es)",
        "",
        "## Proposed Terraform Changes",
        "",
        "| Resource Block | Action | Risk | Est. Savings (/mo) |",
        "| :--- | :--- | :--- | ---: |",
    ]
    for patch in patches:
        lines.append(
            f"| `{label(patch.resource_block)}` | `{patch.action_type.value}` | "
            f"`{patch.risk_level.value}` | ${patch.monthly_savings_usd:,.2f} |"
        )

    if report.verdicts:
        lines.extend(["", "## Evidence and limitations", ""])
        for verdict in report.verdicts:
            lines.append(
                f"- `{label(verdict.resource_id)}` ({verdict.evidence_status.value}) "
                f"`{label(verdict.rationale)}`"
            )
    if patched_files:
        lines.extend(["", "## Files Previewed in Memory (HCL Syntax Only)", ""])
        for rel_path in sorted(patched_files):
            lines.append(f"- `{label(rel_path)}`")

    if report.account_mode == "demo":
        lines.insert(2, "**Synthetic demo data. Do not deploy these changes.**\n")
    _export_text(
        output_dir,
        {
            "patches.json": json.dumps(patches_payload, indent=2),
            "remediation.patch": combined_diff + "\n" if combined_diff else "",
            "PR_SUMMARY.md": "\n".join(lines) + "\n",
        },
    )


def _validate_locations(settings: Settings, workspace: Path | None, output: Path | None) -> None:
    root, db, lake = validate_storage(settings)
    if workspace is not None:
        workspace = directory(workspace, required=True)
        separate(root, workspace)
    if output is not None:
        bundle = _export_directory(output)
        if workspace is not None:
            separate(bundle, workspace)
        # A CLI operator can keep a bundle under --data-dir . outside managed files.
        if bundle == root or root.is_relative_to(bundle):
            raise PathError("Choose a dedicated export directory.")
        for location in (lake, db, root / "pricing_cache.json"):
            separate(location, bundle)


async def _execute_scan(
    settings: Settings,
    tf_dir: Path | None,
    *,
    profile: str | None = None,
    expected: aws.Identity | None = None,
    managed: bool = False,
) -> tuple[ScanReport, dict[str, MetricSeries]]:
    _validate_locations(settings, tf_dir, None)
    if not managed:
        validate_partitions(settings.parquet_dir)
    policy = NervStackPolicy.load()
    engine = TerraformPatchEngine(tf_dir) if tf_dir else None
    blocks = engine.index_workspace() if engine else []
    started_at = utc_now()
    scan_id = f"scan-{started_at.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(16)}"

    aws.validate_regions(settings.aws_regions)
    scope: AbstractContextManager[object]
    base = settings
    account = "demo"
    if settings.demo_mode:
        from nervstack.demo.seed_moto import synthetic_aws

        scope = synthetic_aws(end_time=started_at)
    else:
        scope = aws.live_access(profile, settings.aws_regions[0], expected)

    with scope as identity:
        if managed:
            if not settings.demo_mode:
                if not isinstance(identity, aws.Identity):
                    raise aws.ProviderError("AWS identity unavailable. Reconnect before scanning.")
                account = identity.account
            settings = managed_storage(base, account)
            validate_partitions(settings.parquet_dir)
            if settings.duckdb_path.exists():
                with FinOpsLakehouse(settings, read_only=True):
                    pass
        pricing = PricingCatalog(
            cache_path=settings.data_dir / "pricing_cache.json",
            enable_live_api=not settings.demo_mode,
            use_disk_cache=not settings.demo_mode,
        )
        runner = AsyncScanRunner(settings.max_concurrency, settings.max_worker_threads)
        try:
            ec2, rds, net = await gather_scoped(
                EC2EBSScanner(runner=runner, settings=settings, pricing=pricing).scan_all_regions(),
                RDSScanner(runner=runner, settings=settings, pricing=pricing).scan_all_regions(),
                NetworkS3Scanner(
                    runner=runner, settings=settings, pricing=pricing
                ).scan_all_regions(),
            )
            raw_findings: list[ResourceFinding] = [*ec2, *rds, *net]
            if len({f.resource_id for f in raw_findings}) != len(raw_findings):
                raise aws.ProviderError(
                    "Conflicting resource identifiers. Analyze one region at a time to avoid "
                    "combining unrelated evidence."
                )
            metrics = await CloudWatchMetricsFetcher(
                runner=runner, settings=settings
            ).fetch_for_findings(
                raw_findings,
                lookback_days=settings.lookback_days,
                end_time=started_at,
            )
        finally:
            runner.shutdown()

        classified_findings, verdicts = WorkloadDetector().analyze_findings(
            raw_findings, metrics, observation_time=started_at, lookback_days=settings.lookback_days
        )
        classified_findings, verdicts, policy_notes = enforce_policy_guardrails(
            classified_findings, verdicts, policy
        )
        sp_info = CommitmentAdvisor().analyze(
            classified_findings,
            verdicts,
            demo_mode=settings.demo_mode,
            primary_region=settings.aws_regions[0],
        )
        notes = aws.operation_notes()
    partial = bool(runner.warnings) or any(
        f.metadata.get("inventory_complete") is False
        or f.metadata.get("enumeration_complete") is False
        for f in classified_findings
    )
    gaps = sum(
        telemetry_issue(f, metrics.get(f.resource_id), started_at, settings.lookback_days)
        is not None
        for f in classified_findings
        if f.resource_type
        in {ResourceType.EC2_INSTANCE, ResourceType.RDS_INSTANCE, ResourceType.NAT_GATEWAY}
    )
    for warning in runner.warnings:
        notes.append(f"Incomplete inventory in {warning.scope}. Check IAM, network and throttling.")
    if gaps:
        notes.append(
            f"{gaps} resources have telemetry gaps. Check CloudWatch access and resource age."
        )
    patches = (
        engine.generate_patches(classified_findings, verdicts, blocks=blocks, policy=policy)
        if engine
        else []
    )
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
        lookback_days=settings.lookback_days,
        inventory_complete=not partial,
        telemetry_gaps=gaps,
        collection_notes=notes,
    )

    with FinOpsLakehouse(settings=settings) as lake:
        lake.ingest_report(report, metrics, policy=policy)
        lake.export_parquet_lake(scan_id)
    if managed:
        remember_report(base, account)

    return report, metrics


DB_HELP = "Cannot open the report database. Close other writers and check database compatibility."
PATH_HELP = "Choose a private directory you own (0700) without links or shared writable parents."


def _run_cli_scan(
    settings: Settings, tf_dir: Path | None, output_dir: Path | None, profile: str | None = None
) -> ScanReport:
    if settings.demo_mode:
        console.print("[bold]Synthetic demo · offline AWS sandbox[/bold]")
    else:
        typer.echo("The AWS SDK may run your configured credential process. API charges may apply.")
    try:
        tf_dir = _terraform_dir(tf_dir, settings.demo_mode)
        if settings.managed and output_dir is not None:
            separate(directory(settings.data_dir), directory(output_dir))
        _validate_locations(settings, tf_dir, output_dir)
        report, _ = asyncio.run(
            _execute_scan(
                settings=settings, tf_dir=tf_dir, profile=profile, managed=settings.managed
            )
        )
        rendered = {}
        if report.patches and tf_dir:
            engine = TerraformPatchEngine(tf_dir)
            if engine.generate_patches(report.findings, report.verdicts) != report.patches:
                raise TerraformPreviewError("Proposals changed. Run a new scan.")
            rendered = engine.preview_patched_files(report.patches)
        if output_dir is not None:
            _write_pr_bundle(output_dir, report, report.patches, rendered)
    except duckdb.Error:
        typer.echo(DB_HELP, err=True)
        raise typer.Exit(1) from None
    except (KeyboardInterrupt, asyncio.CancelledError):
        typer.echo("Analysis interrupted. Check saved history before retrying.", err=True)
        raise typer.Exit(130) from None
    except (
        aws.ProviderError,
        AWSReadOnlyViolation,
        AWSScanInProgress,
        TerraformPreviewError,
        ExportError,
        PathError,
    ) as exc:
        typer.echo(str(exc), err=True)
        if isinstance(exc, aws.ProviderError) and exc.guidance:
            typer.echo(exc.guidance, err=True)
        if isinstance(exc, PathError):
            typer.echo(PATH_HELP, err=True)
        raise typer.Exit(code=1) from None
    except OSError:
        typer.echo("Cannot access local files. " + PATH_HELP, err=True)
        raise typer.Exit(1) from None
    except Exception:
        typer.echo("Analysis failed unexpectedly. Check saved history before retrying.", err=True)
        raise typer.Exit(1) from None
    return report


@app.command()
def scan(
    profile: Annotated[
        str | None, typer.Option("--profile", help="Existing trusted AWS profile.")
    ] = None,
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
        typer.Option("--output-dir", help="Export a local proposal bundle for review."),
    ] = None,
) -> None:
    """Scan AWS resources, run hybrid ML workload detection, and persist to lakehouse."""
    settings = _build_settings(
        demo=demo,
        regions=regions,
        lookback_days=lookback_days,
        data_dir=data_dir,
    )
    report = _run_cli_scan(settings, tf_dir, output_dir, profile)

    verdict_by_id = {v.resource_id: v for v in report.verdicts}
    table = Table(title=f"NervStack Scan Summary ({report.scan_id})")
    table.add_column("Resource", style="bold")
    table.add_column("Type")
    table.add_column("Region")
    table.add_column("Pattern")
    table.add_column("Action")
    table.add_column("Cost/mo", justify="right")
    table.add_column("Savings/mo", justify="right", style="green")

    for finding in report.findings:
        verdict = verdict_by_id.get(finding.resource_id)
        pattern = verdict.workload_pattern.value if verdict else "unknown"
        if pattern == "zombie":
            pattern = "low activity"
        action = verdict.recommended_action.value if verdict else "no_action"
        label = finding.name or finding.resource_id
        table.add_row(
            Text(label),
            finding.resource_type.value,
            finding.region,
            pattern,
            action,
            f"${finding.monthly_cost_usd:,.2f}",
            f"${finding.estimated_monthly_savings_usd:,.2f}",
        )

    console.print(table)
    if report.inventory_complete is False:
        typer.echo("Partial inventory. Modeled totals may be incomplete.")
    for note in report.collection_notes:
        typer.echo(note)
    for finding, verdict in zip(report.findings, report.verdicts, strict=True):
        console.print(
            f"{finding.name or finding.resource_id} [{verdict.evidence_status.value}] "
            f"{verdict.rationale}",
            markup=False,
            highlight=False,
        )
    console.print(
        Panel(
            f"Modeled cost of findings [bold]${report.total_monthly_spend_usd:,.2f}/mo[/bold] | "
            f"Actionable Estimated Savings: [bold green]"
            f"${report.total_potential_savings_usd:,.2f}/mo[/bold green] | "
            f"Terraform Previews: [bold]{len(report.patches)}[/bold]",
            title="NervStack",
        )
    )
    typer.echo(_COST_SCOPE)


@app.command()
def report(
    account: Annotated[
        str | None, typer.Option("--account", help="Saved 12-digit AWS account.")
    ] = None,
    demo: Annotated[bool, typer.Option("--demo", help="Select managed synthetic history.")] = False,
    scan_id: Annotated[
        str | None,
        typer.Option("--scan-id", help="Target scan ID (defaults to most recent scan)."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, max=100, help="Maximum observations to display."),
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
    """Show modeled costs of scan findings, evidence and reviewable savings estimates."""
    settings = _build_settings(data_dir=data_dir)
    try:
        managed = settings.managed
        if (demo and account) or (not managed and (demo or account)):
            raise PathError("Choose only one of --account, --demo or explicit storage.")
        if managed:
            selection = "demo" if demo else account or last_report(settings)
            settings = managed_storage(settings, selection)
            settings.demo_mode = selection == "demo"
            if not settings.duckdb_path.exists():
                raise PathError("No report saved here. Run an analysis or select another account.")
            if not as_json:
                typer.echo(f"Stored results · {selection} · {settings.data_dir}")
        with FinOpsLakehouse(settings=settings, read_only=True, legacy_cli=not managed) as lake:
            by_service = lake.get_waste_summary_by_service(scan_id=scan_id)
            offenders = lake.get_top_offenders(scan_id=scan_id, limit=limit)
            trend = lake.get_scan_trend(limit=15)
            selected = lake.get_scan_trend(limit=1, scan_id=scan_id) if scan_id else trend[-1:]
            if scan_id and not selected:
                raise PathError("No matching scan. Check the selected account and scan ID.")
    except PathError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    except (OSError, ValueError, duckdb.Error) as exc:
        typer.echo(DB_HELP, err=True)
        raise typer.Exit(code=1) from exc

    if as_json:
        payload = {
            "cost_scope": _COST_SCOPE,
            "waste_by_service": by_service,
            "top_offenders": offenders,
            "scan_trend": trend,
            "selected_scan": selected[0] if selected else None,
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    if selected:
        record = selected[0]
        typer.echo(f"Stored {record['account_mode']} evidence from {record['started_at']}")
        if record["inventory_complete"] is False:
            typer.echo("Partial inventory. Modeled totals may be incomplete.")
        elif record["inventory_complete"] is None:
            typer.echo("Inventory completeness unavailable for this report.")
        for note in record["collection_notes"] or []:
            typer.echo(note)
    typer.echo(_COST_SCOPE)
    svc_table = Table(title="Modeled Costs and Actionable Savings by Resource Type")
    svc_table.add_column("Cloud")
    svc_table.add_column("Resource Type")
    svc_table.add_column("Count", justify="right")
    svc_table.add_column("Cost/mo", justify="right")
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

    off_table = Table(title=f"Top {limit} Findings by Estimated Savings")
    off_table.add_column("Resource")
    off_table.add_column("Region")
    off_table.add_column("Pattern")
    off_table.add_column("Action")
    off_table.add_column("Savings/mo", justify="right", style="green")
    for row in offenders:
        off_table.add_row(
            Text(str(row["name"] or row["resource_id"])),
            row["region"],
            "low activity" if row["workload_pattern"] == "zombie" else row["workload_pattern"],
            row["recommended_action"],
            f"${row['estimated_monthly_savings_usd']:,.2f}",
        )
    console.print(off_table)
    for row in offenders:
        console.print(
            f"{row['name'] or row['resource_id']} [{row['evidence_status']}] {row['rationale']}",
            markup=False,
            highlight=False,
        )


@app.command()
def patch(
    profile: Annotated[str | None, typer.Option("--profile")] = None,
    demo: Annotated[
        bool,
        typer.Option("--demo", help="Run against synthetic data in an offline Moto sandbox."),
    ] = False,
    tf_dir: Annotated[
        Path | None,
        typer.Option("--tf-dir", help="Terraform workspace to read for proposals."),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option("--output-dir", help="Export a local proposal bundle for review."),
    ] = None,
) -> None:
    """Preview Terraform proposals as unified diffs. Only HCL syntax is checked."""
    settings = _build_settings(demo=demo)
    if demo and "lookback_days" not in settings.model_fields_set:
        settings.lookback_days = 14
    report = _run_cli_scan(settings, tf_dir, output_dir, profile)
    if not report.patches:
        typer.echo("No eligible Terraform proposals. See the scan report for evidence limitations.")
    for patch in report.patches:
        console.print(f"[bold]{patch.resource_block}[/bold] ({patch.action_type.value})")
        console.print(patch.unified_diff, markup=False, highlight=False)


@app.command("export-ddl")
def export_ddl(
    bucket: Annotated[
        str | None,
        typer.Option("--bucket", help="S3 bucket name hosting Hive-partitioned Parquet lake."),
    ] = None,
    database: Annotated[
        str,
        typer.Option("--database", help="Athena/Glue database name."),
    ] = "nervstack_finops",
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Optional path to write SQL DDL file."),
    ] = None,
) -> None:
    """Generate AWS Athena DDL for querying the Hive-partitioned Parquet lake."""
    settings = _build_settings()
    try:
        ddl = FinOpsLakehouse.athena_ddl(bucket or settings.s3_lake_bucket, database)
        if output is None:
            typer.echo(ddl)
            return
        target = writable(output)
        if target.suffix.lower() not in {".sql", ".txt"}:
            raise ExportError("Choose a .sql or .txt export file.")
        separate(target, directory(settings.data_dir))
        _export_text(target.parent, {target.name: ddl})
        typer.echo(f"Wrote Athena DDL to {output}")
    except ValueError as exc:
        typer.echo(f"Cannot export DDL. {exc}", err=True)
        raise typer.Exit(code=1) from None


@app.command()
def doctor(
    profile: Annotated[str | None, typer.Option("--profile")] = None,
    demo: Annotated[bool, typer.Option("--demo")] = False,
    tf_dir: Annotated[Path | None, typer.Option("--tf-dir")] = None,
    data_dir: Annotated[Path | None, typer.Option("--data-dir")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Run pre-flight health checks for DuckDB, AWS STS auth, and Terraform HCL syntax."""
    settings = _build_settings(demo=demo, data_dir=data_dir)
    checks: list[dict[str, str]] = []
    try:
        if settings.managed:
            settings = (
                managed_storage(settings, "demo")
                if demo
                else settings.at_directory(settings.data_dir / "diagnostics")
            )
        tf_dir = _terraform_dir(tf_dir, demo)
        _validate_locations(settings, tf_dir, None)
        blocks = TerraformPatchEngine(tf_dir).index_workspace() if tf_dir else []
        checks.append(
            {
                "check": "terraform_ast",
                "status": "ok" if blocks else "warn",
                "detail": f"{len(blocks)} block(s) in {tf_dir}",
            }
        )
    except (OSError, RuntimeError, ValueError, KeyError):
        checks.append(
            {
                "check": "terraform_ast",
                "status": "fail",
                "detail": "Check workspace syntax and paths. " + PATH_HELP,
            }
        )
    if checks[-1]["status"] != "fail":
        try:
            with FinOpsLakehouse(settings=settings):
                checks.append(
                    {
                        "check": "duckdb_lakehouse",
                        "status": "ok",
                        "detail": str(settings.duckdb_path),
                    }
                )
        except (OSError, RuntimeError, ValueError, duckdb.Error):
            checks.append({"check": "duckdb_lakehouse", "status": "fail", "detail": DB_HELP})
    if checks[-1]["status"] == "fail":
        if as_json:
            typer.echo(json.dumps({"checks": checks}, indent=2))
        else:
            typer.echo(checks[-1]["detail"], err=True)
        raise typer.Exit(code=1)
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
            aws.validate_regions(settings.aws_regions)
            with aws.live_access(profile, settings.aws_regions[0]) as identity:
                account = identity.account
            checks.append(
                {
                    "check": "aws_identity",
                    "status": "ok",
                    "detail": f"Account {account}",
                }
            )
        except (aws.ProviderError, AWSReadOnlyViolation, AWSScanInProgress) as exc:
            typer.echo(str(exc), err=True)
            if isinstance(exc, aws.ProviderError) and exc.guidance:
                typer.echo(exc.guidance, err=True)
            raise typer.Exit(code=1) from None
        except (BotoCoreError, ClientError, OSError) as exc:
            checks.append({"check": "aws_identity", "status": "warn", "detail": type(exc).__name__})
    if as_json:
        typer.echo(json.dumps({"checks": checks}, indent=2))
        return
    tbl = Table(title="NervStack — Pre-Flight Doctor")
    for col in ("Check", "Status", "Detail"):
        tbl.add_column(col)
    for c in checks:
        tbl.add_row(c["check"], c["status"].upper(), c["detail"])
    console.print(tbl)


@app.command("policy-check")
def policy_check(
    policy_file: Annotated[Path | None, typer.Option("--policy")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Validate .nervstack.yaml blast-radius and tag protection rules."""
    try:
        pol = NervStackPolicy.load(policy_file)
    except PathError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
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


@app.command()
def storage() -> None:
    """Show the active data root without opening a database or contacting AWS."""
    settings = _build_settings()
    try:
        root, _, _ = validate_storage(settings)
        typer.echo(f"Data root: {root}")
        if settings.managed:
            typer.echo("Synthetic: demo/   AWS: accounts/<account-id>/")
    except PathError:
        typer.echo(PATH_HELP, err=True)
        raise typer.Exit(1) from None


def _show_token(value: str) -> None:
    # Keep the launch secret out of redirected stdout/stderr, logs and child environments.
    try:
        with open("CONOUT$" if os.name == "nt" else "/dev/tty", "w", encoding="utf-8") as terminal:
            terminal.write(f"Local dashboard token (paste once to unlock)\n{value}\n")
    except OSError:
        typer.echo("Use an interactive terminal or set a private NERVSTACK_API_TOKEN.", err=True)
        raise typer.Exit(1) from None


def _open_dashboard(url: str) -> None:
    try:
        if webbrowser.open(url):
            return
    except (OSError, webbrowser.Error):
        pass
    typer.echo("Browser unavailable. Open the local address above.")


@app.command()
def start(
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8000,
    no_browser: Annotated[bool, typer.Option("--no-browser")] = False,
) -> None:
    """Open the authenticated local dashboard with guided AWS setup."""
    import uvicorn

    from nervstack.api.server import create_app

    generated = None if "NERVSTACK_API_TOKEN" in os.environ else secrets.token_urlsafe(32)
    api = create_app(port, guided=True, session_token=generated)
    if api.state.local is None:
        typer.echo(
            "Check API token and directory settings, including XDG_DATA_HOME. " + PATH_HELP,
            err=True,
        )
        raise typer.Exit(1)
    root = api.state.local.base.data_dir
    try:
        make_directory(root)
        directory(root, required=True, private=True)
    except (OSError, PathError):
        typer.echo(PATH_HELP, err=True)
        raise typer.Exit(1) from None

    host = "127.0.0.1"
    url = f"http://{host}:{port}/"
    try:
        # Use the platform's TCP restart behavior without allowing port sharing.
        listener = socket.create_server((host, port), reuse_port=False)
    except OSError:
        typer.echo(f"Local port {port} unavailable. Choose another with --port.", err=True)
        raise typer.Exit(1) from None
    with listener:
        typer.echo(f"Data root: {root}\nOpen {url}")
        if generated:
            _show_token(generated)
        else:
            typer.echo("Unlock with your configured NERVSTACK_API_TOKEN.")
        if not no_browser and (
            sys.platform in {"darwin", "win32"}
            or os.getenv("DISPLAY")
            or os.getenv("WAYLAND_DISPLAY")
        ):
            Thread(target=_open_dashboard, args=(url,), daemon=True).start()
        config = uvicorn.Config(
            api,
            host=host,
            port=port,
            workers=1,
            proxy_headers=False,
            access_log=False,
            ws="none",
            server_header=False,
        )
        try:
            uvicorn.Server(config).run(sockets=[listener])
        except OSError:
            typer.echo(
                "Local dashboard startup failed. Check the port and local permissions.", err=True
            )
            raise typer.Exit(1) from None


@app.command()
def serve(port: Annotated[int, typer.Option(min=1, max=65535)] = 8000) -> None:
    """Serve the authenticated dashboard on IPv4 loopback with one worker."""
    import uvicorn

    from nervstack.api.server import create_app

    api = create_app(port)
    if api.state.local is None:
        typer.echo("Check NERVSTACK_API_TOKEN and the local directory configuration.", err=True)
        raise typer.Exit(code=1)
    uvicorn.run(
        api,
        host="127.0.0.1",
        port=port,
        workers=1,
        proxy_headers=False,
        access_log=False,
        ws="none",
        server_header=False,
    )


def main() -> None:
    """Entry point for console script execution."""
    app()


if __name__ == "__main__":
    main()
