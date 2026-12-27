"""FastAPI backend for CloudReaper by InfraNerv."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from cloudreaper import __version__
from cloudreaper.aws_runtime import AWSReadOnlyViolation, AWSScanInProgress
from cloudreaper.cli import _build_settings, _execute_scan, _terraform_dir, _write_pr_bundle
from cloudreaper.demo import SAMPLE_INFRA
from cloudreaper.iac.terraform_patcher import TerraformPatchEngine
from cloudreaper.schemas import ScanReport, TerraformPatch
from cloudreaper.storage.lakehouse import FinOpsLakehouse

_DASHBOARD_PATH = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"

app = FastAPI(
    title="CloudReaper API",
    description="FinOps telemetry lakehouse, hybrid ML workload detector, and Terraform patch API.",
    version=__version__,
)

# In-memory cache of ScanReport objects by scan_id for patch preview/apply & PR bundle export
_REPORT_CACHE: dict[str, ScanReport] = {}


@app.exception_handler(AWSReadOnlyViolation)
@app.exception_handler(AWSScanInProgress)
async def aws_scan_error(
    request: Request, exc: AWSReadOnlyViolation | AWSScanInProgress
) -> JSONResponse:
    status = 403 if isinstance(exc, AWSReadOnlyViolation) else 409
    return JSONResponse(status_code=status, content={"detail": str(exc)})


class ScanRequest(BaseModel):
    """Request body for triggering a CloudReaper scan."""

    demo: bool = True
    regions: list[str] | None = None
    lookback_days: int = Field(default=14, ge=7, le=90)
    tf_dir: Path | None = None
    data_dir: str | None = None
    output_dir: str | None = None


class PatchApplyRequest(BaseModel):
    """Request body for applying or exporting Terraform patches."""

    scan_id: str | None = None
    demo: bool = True
    tf_dir: Path | None = None
    data_dir: str | None = None
    apply: bool = False
    output_dir: str | None = None


@app.get("/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "service": "cloudreaper", "vendor": "InfraNerv"}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    """Serve the interactive CloudReaper FinOps & Terraform patch dashboard."""
    if _DASHBOARD_PATH.exists():
        return HTMLResponse(content=_DASHBOARD_PATH.read_text(encoding="utf-8"))
    return HTMLResponse(
        content="<h1>CloudReaper by InfraNerv</h1><p>Dashboard asset missing.</p>",
        status_code=200,
    )


@app.post("/api/scans")
async def create_scan(req: ScanRequest) -> dict[str, Any]:
    """Execute a scan, persist to DuckDB + Parquet lakehouse, and return scan results."""
    regions_csv = ",".join(req.regions) if req.regions else None
    data_path = Path(req.data_dir) if req.data_dir else None
    tf_path = _terraform_dir(req.tf_dir, req.demo)

    settings = _build_settings(
        demo=req.demo,
        regions=regions_csv,
        lookback_days=req.lookback_days,
        data_dir=data_path,
    )
    report, _ = await _execute_scan(settings=settings, tf_dir=tf_path)
    _REPORT_CACHE[report.scan_id] = report

    engine = TerraformPatchEngine(tf_path)
    patched_files = engine.preview_patched_files(report.patches) if report.patches else {}
    if req.output_dir:
        _write_pr_bundle(Path(req.output_dir), report, report.patches, patched_files)

    with FinOpsLakehouse(settings=settings) as lake:
        by_service = lake.get_waste_summary_by_service(scan_id=report.scan_id)
        offenders = lake.get_top_offenders(scan_id=report.scan_id, limit=50)

    return {
        "scan_id": report.scan_id,
        "account_mode": report.account_mode,
        "total_monthly_spend_usd": report.total_monthly_spend_usd,
        "total_potential_savings_usd": report.total_potential_savings_usd,
        "waste_by_service": by_service,
        "offenders": offenders,
        "verdicts": [v.model_dump(mode="json") for v in report.verdicts],
        "patches": [p.model_dump(mode="json") for p in report.patches],
    }


@app.get("/api/scans")
def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    data_dir: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return historical scan trend rows from DuckDB."""
    settings = _build_settings(data_dir=Path(data_dir) if data_dir else None)
    with FinOpsLakehouse(settings=settings) as lake:
        scans = lake.get_scan_trend(limit=limit)
    return {"scans": scans}


@app.get("/api/scans/{scan_id}")
def get_scan_detail(
    scan_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    data_dir: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return service summary, offenders, and Terraform patches for a specific scan."""
    settings = _build_settings(data_dir=Path(data_dir) if data_dir else None)
    with FinOpsLakehouse(settings=settings) as lake:
        by_service = lake.get_waste_summary_by_service(scan_id=scan_id)
        offenders = lake.get_top_offenders(scan_id=scan_id, limit=limit)
        stored_patches = lake.get_patches_for_scan(scan_id=scan_id)

    if not by_service and not offenders and scan_id not in _REPORT_CACHE:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

    cached = _REPORT_CACHE.get(scan_id)
    patches_payload: list[dict[str, Any]]
    if cached is not None:
        patches_payload = [p.model_dump(mode="json") for p in cached.patches]
    else:
        patches_payload = stored_patches

    return {
        "scan_id": scan_id,
        "waste_by_service": by_service,
        "offenders": offenders,
        "patches": patches_payload,
    }


@app.post("/api/patches/apply")
async def apply_patches(req: PatchApplyRequest) -> dict[str, Any]:
    """Generate, AST-validate, optionally apply Terraform patches, and export PR bundle."""
    tf_path = _terraform_dir(req.tf_dir, req.demo)
    if req.apply and tf_path.resolve() == SAMPLE_INFRA:
        raise HTTPException(status_code=422, detail="Specify tf_dir with a writable fixture copy")
    data_path = Path(req.data_dir) if req.data_dir else None
    settings = _build_settings(demo=req.demo, data_dir=data_path)

    if req.scan_id and req.scan_id in _REPORT_CACHE:
        report = _REPORT_CACHE[req.scan_id]
    else:
        report, _ = await _execute_scan(settings=settings, tf_dir=tf_path)
        _REPORT_CACHE[report.scan_id] = report

    engine = TerraformPatchEngine(tf_path)
    patches: list[TerraformPatch] = list(report.patches)
    patched_files = engine.preview_patched_files(patches) if patches else {}

    if req.output_dir:
        _write_pr_bundle(Path(req.output_dir), report, patches, patched_files)

    applied_files: list[str] = []
    if req.apply and patched_files:
        for rel_file, content in patched_files.items():
            target = engine.resolve_patch_file(rel_file)
            target.write_text(content, encoding="utf-8")
            applied_files.append(str(target))

    return {
        "scan_id": report.scan_id,
        "patch_count": len(patches),
        "applied": req.apply,
        "applied_files": applied_files,
        "patches": [p.model_dump(mode="json") for p in patches],
    }
