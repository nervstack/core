"""Single-operator FastAPI backend for NervStack."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from threading import Lock
from typing import Annotated, Any, Literal

import duckdb
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import ConfigDict, Field, SecretStr, field_validator
from pydantic_settings import SettingsError

from nervstack import __version__
from nervstack import aws_runtime as aws
from nervstack.api.access import LocalAccess, valid_token
from nervstack.aws_runtime import AWSReadOnlyViolation, AWSScanInProgress
from nervstack.cli import (
    DB_HELP,
    PATH_HELP,
    ExportError,
    _execute_scan,
    _export_directory,
    _write_pr_bundle,
)
from nervstack.config import Settings, application_dir
from nervstack.demo import SAMPLE_INFRA
from nervstack.iac.terraform_patcher import TerraformPatchEngine, TerraformPreviewError
from nervstack.paths import PathError, directory, separate
from nervstack.schemas import ScanReport, StrictSchema, utc_now
from nervstack.storage.lakehouse import (
    FinOpsLakehouse,
    managed_storage,
    validate_report_directory,
    validate_storage,
)

_DASHBOARD = Path(__file__).resolve().parent.parent / "dashboard"
_CACHE_LIMIT = 16
_PREVIEW_MAX_AGE = timedelta(minutes=15)
_operation_lock = Lock()


class APISettings(Settings):
    api_token: SecretStr | None = Field(default=None, repr=False, exclude=True)
    api_allow_live: bool = False
    live_report_dir: Path | None = None
    tf_dir: Path | None = None
    export_dir: Path = Field(
        default_factory=lambda: application_dir().with_name("nervstack-bundles")
    )

    def __init__(self, **values: Any) -> None:
        values["_env_file"] = None
        super().__init__(**values)

    @field_validator("live_report_dir", mode="before")
    @classmethod
    def explicit_report_dir(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            raise ValueError("Specify a report directory or unset the option.")
        return value


@dataclass
class Connection:
    profile: str | None
    identity: aws.Identity
    key: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    ticket: str | None = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)


@dataclass
class LocalAPI:
    workspace: Path
    export: Path
    workspace_id: tuple[int, int]
    storage: dict[bool, Settings]
    live_report: Settings | None
    base: Settings
    guided: bool = False
    connection: Connection | None = None
    reports: dict[tuple[bool, str], ScanReport] = field(default_factory=dict)

    @classmethod
    def configure(cls, config: APISettings) -> LocalAPI:
        workspace = directory(config.tf_dir or SAMPLE_INFRA, required=True)
        if config.api_allow_live and workspace == SAMPLE_INFRA:
            raise PathError("Live access requires an explicit workspace.")
        export = _export_directory(config.export_dir)
        # Only pass scan settings downstream. Keep credentials out of reports and workers.
        base = Settings(_env_file=None, **config.model_dump(include=set(Settings.model_fields)))
        root, db, lake = validate_storage(base)
        separate(workspace, root)
        separate(workspace, export)
        separate(root, export)
        live_report = None
        if config.live_report_dir is not None:
            db_file = validate_report_directory(config.live_report_dir)
            for other in (workspace, root, export):
                separate(db_file.parent, other)
            live_report = base.model_copy(
                update={
                    "demo_mode": False,
                    "data_dir": db_file.parent,
                    "duckdb_path": db_file,
                    "parquet_dir": db_file.parent / "lake",
                }
            )
        info = workspace.stat()
        identity = (info.st_dev, info.st_ino)
        key = hashlib.sha256(f"{workspace}:{identity}".encode()).hexdigest()[:32]
        storage = {}
        for demo in [True, False] if config.api_allow_live else [True]:
            data = root / ("demo" if demo else "live") / key
            settings = base.model_copy(
                update={
                    "demo_mode": demo,
                    "data_dir": data,
                    "duckdb_path": data / db.relative_to(root),
                    "parquet_dir": data / lake.relative_to(root),
                }
            )
            validate_storage(settings)
            storage[demo] = settings
        return cls(workspace, export, identity, storage, live_report, base.at_directory(root))

    def require_guided(self) -> None:
        if not self.guided:
            raise HTTPException(403, "Use nervstack start for guided AWS access.")

    def connected(self, request: Request) -> Connection:
        self.require_guided()
        connection = self.connection
        if not connection or request.headers.getlist("x-nervstack-connection") != [connection.key]:
            raise HTTPException(403, "Connect AWS again before accessing account data.")
        return connection

    def open_live_report(self) -> FinOpsLakehouse:
        if self.live_report is None:
            raise HTTPException(403, "Stored live reports are disabled.")
        return FinOpsLakehouse(self.live_report, read_only=True)

    def settings(self, demo: bool) -> Settings:
        if demo not in self.storage:
            raise HTTPException(403, "Live API scans are disabled.")
        info = directory(self.workspace, required=True).stat()
        if (info.st_dev, info.st_ino) != self.workspace_id:
            raise PathError("Workspace changed. Restart the local server.")
        return self.storage[demo]

    def remember(self, demo: bool, report: ScanReport) -> None:
        self.reports[demo, report.scan_id] = report
        if len(self.reports) > _CACHE_LIMIT:
            del self.reports[next(iter(self.reports))]


async def _exclusive(request: Request) -> AsyncIterator[LocalAPI]:
    """Guard the entire operation including storage, cache and export after AWS cleanup."""
    if not _operation_lock.acquire(blocking=False):
        raise HTTPException(409, "Another local operation is in progress.")
    try:
        yield request.app.state.local
    finally:
        _operation_lock.release()


Local = Annotated[LocalAPI, Depends(_exclusive)]
ScanID = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")]
Region = Annotated[str, Field(pattern=r"^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$", max_length=32)]
router = APIRouter()


class ScanRequest(StrictSchema):
    model_config = ConfigDict(strict=True)
    demo: bool = True
    regions: list[Region] | None = Field(default=None, min_length=1, max_length=32)
    lookback_days: int = Field(default=14, ge=7, le=90)
    export: bool = False

    @field_validator("regions")
    @classmethod
    def distinct_regions(cls, regions: list[str] | None) -> list[str] | None:
        if regions and len(set(regions)) != len(regions):
            raise ValueError("Duplicate region.")
        return regions


class PatchPreviewRequest(StrictSchema):
    model_config = ConfigDict(strict=True)
    scan_id: ScanID
    demo: bool = True
    export: bool = False


class ConnectRequest(StrictSchema):
    model_config = ConfigDict(strict=True)
    profile: str | None = Field(pattern=f"^{aws.PROFILE_PATTERN}$")
    confirm: bool


class AnalysisRequest(StrictSchema):
    model_config = ConfigDict(strict=True)
    ticket: str = Field(min_length=32, max_length=32)
    regions: list[Region] = Field(min_length=1, max_length=32)
    lookback_days: int = Field(ge=7, le=90)
    confirm: bool


@router.get("/api/session")
def session_info(local: Local) -> dict[str, Any]:
    info: dict[str, Any] = {"guided": local.guided, "external": local.live_report is not None}
    if local.guided:
        info["regions"] = aws.supported_regions()
        try:
            info["profiles"] = aws.profile_names()
        except aws.ProviderError as exc:
            info["profile_error"] = str(exc)
            info["profile_guidance"] = exc.guidance
    return info


async def _new_connection(local: Local) -> LocalAPI:
    # Revoke the previous selection before validating a replacement profile.
    local.require_guided()
    local.connection = None
    return local


@router.post("/api/aws/connect")
def connect_aws(
    req: ConnectRequest, local: Annotated[LocalAPI, Depends(_new_connection)]
) -> dict[str, Any]:
    if not req.confirm:
        raise HTTPException(403, "Confirm the AWS identity check.")
    with aws.live_access(req.profile, "us-east-1") as identity:
        connection = Connection(req.profile, identity)
    local.connection = connection
    return {
        "account": identity.account,
        "principal": identity.principal,
        "connection": connection.key,
        "ticket": connection.ticket,
    }


@router.post("/api/aws/analyses")
def analyze_aws(req: AnalysisRequest, request: Request, local: Local) -> dict[str, Any]:
    connection = local.connected(request)
    if not req.confirm:
        raise HTTPException(403, "Confirm the AWS scope before running analysis.")
    aws.validate_regions(req.regions)
    if connection.ticket is None or req.ticket != connection.ticket:
        raise HTTPException(409, "Analysis already submitted. Check history before retrying.")
    connection.ticket = None
    settings = local.base.model_copy(
        update={
            "demo_mode": False,
            "aws_regions": req.regions,
            "lookback_days": req.lookback_days,
        }
    )
    # Run the existing async pipeline off the ASGI event loop. No workspace or preview cache.
    try:
        report, _ = asyncio.run(
            _execute_scan(
                settings,
                None,
                profile=connection.profile,
                expected=connection.identity,
                managed=True,
            )
        )
    except aws.AuthenticationError:
        local.connection = None
        raise
    detail = _account_report(local, connection, report.scan_id)
    connection.ticket = secrets.token_urlsafe(24)
    return {
        **detail,
        "ticket": connection.ticket,
        "historical": False,
        "provider_evidence_refreshed": True,
    }


def _account_report(local: Local, connection: Connection, scan_id: str) -> dict[str, Any]:
    settings = managed_storage(local.base, connection.identity.account)
    if settings.duckdb_path.exists():
        with FinOpsLakehouse(settings, read_only=True) as lake:
            detail = lake.get_live_report(scan_id, 50)
            if detail is not None:
                return {**detail, "account": connection.identity.account}
    raise HTTPException(404, "No saved analysis for this account.")


@router.get("/api/aws/history")
def account_history(
    request: Request, local: Local, limit: int = Query(default=20, ge=1, le=20)
) -> dict[str, Any]:
    connection = local.connected(request)
    settings = managed_storage(local.base, connection.identity.account)
    scans = []
    if settings.duckdb_path.exists():
        with FinOpsLakehouse(settings, read_only=True) as lake:
            scans = lake.get_scan_trend(limit=limit, account_mode="live")
    return {"account": connection.identity.account, "scans": scans}


@router.get("/api/aws/history/{scan_id}")
def account_detail(scan_id: ScanID, request: Request, local: Local) -> dict[str, Any]:
    return _account_report(local, local.connected(request), scan_id)


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "nervstack"}


@router.get("/", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    return HTMLResponse((_DASHBOARD / "index.html").read_text(encoding="utf-8"))


@router.get("/favicon.svg")
def favicon() -> Response:
    return Response((_DASHBOARD / "favicon.svg").read_bytes(), media_type="image/svg+xml")


@router.get("/dashboard.js")
def script() -> Response:
    return Response((_DASHBOARD / "dashboard.js").read_bytes(), media_type="text/javascript")


@router.get("/dashboard.css")
def stylesheet() -> Response:
    return Response((_DASHBOARD / "dashboard.css").read_bytes(), media_type="text/css")


def _require_recent_scan(report: ScanReport) -> None:
    """Bound evidence age from scan start, independent of cache insertion or preview time."""
    now = utc_now()
    if (
        report.completed_at is None
        or not report.started_at <= report.completed_at <= now
        or now - report.started_at >= _PREVIEW_MAX_AGE
        or any(
            not report.started_at <= f.discovered_at <= report.completed_at for f in report.findings
        )
    ):
        raise HTTPException(410, "Cached evidence is stale or unverifiable. Run a new scan.")


def _preview_report(local: LocalAPI, report: ScanReport, export: bool) -> None:
    engine = TerraformPatchEngine(local.workspace)
    # Recheck local policy and HCL against the original observations. No provider refresh.
    if engine.generate_patches(report.findings, report.verdicts) != report.patches:
        raise TerraformPreviewError("Proposals changed. Run a new scan.")
    rendered = engine.preview_patched_files(report.patches)
    # A long scan or local revalidation can cross the expiry boundary.
    _require_recent_scan(report)
    if export:
        _write_pr_bundle(local.export, report, report.patches, rendered)


@router.post("/api/scans")
async def create_scan(req: ScanRequest, local: Local) -> dict[str, Any]:
    base = local.settings(req.demo)
    if req.export:
        _export_directory(local.export)
    settings = base.model_copy(
        update={
            "aws_regions": req.regions or base.aws_regions,
            "lookback_days": req.lookback_days,
        }
    )
    report, _ = await _execute_scan(settings=settings, tf_dir=local.workspace)
    _preview_report(local, report, req.export)
    with FinOpsLakehouse(settings=settings) as lake:
        by_service = lake.get_waste_summary_by_service(scan_id=report.scan_id)
        offenders = lake.get_top_offenders(scan_id=report.scan_id, limit=50)
    local.remember(req.demo, report)
    return {
        "scan_id": report.scan_id,
        "account_mode": report.account_mode,
        "total_monthly_spend_usd": report.total_monthly_spend_usd,
        "total_potential_savings_usd": report.total_potential_savings_usd,
        "waste_by_service": by_service,
        "offenders": offenders,
        "telemetry_gaps": report.telemetry_gaps,
        "collection_notes": report.collection_notes,
        "incomplete_inventory": [
            w["scope"]
            for w in report.warnings
            if w["scope"] not in {"savings_plans", "policy_guardrail"}
        ],
        "verdicts": [v.model_dump(mode="json") for v in report.verdicts],
        "patches": [p.model_dump(mode="json") for p in report.patches],
    }


@router.get("/api/scans")
async def list_scans(
    local: Local,
    limit: int = Query(default=20, ge=1, le=100),
    demo: Literal["true", "false"] = "true",
) -> dict[str, Any]:
    with FinOpsLakehouse(settings=local.settings(demo == "true")) as lake:
        mode = "demo" if demo == "true" else "live"
        return {"scans": lake.get_scan_trend(limit=limit, account_mode=mode)}


@router.get("/api/scans/{scan_id}")
async def get_scan_detail(
    scan_id: ScanID,
    local: Local,
    limit: int = Query(default=50, ge=1, le=200),
    demo: Literal["true", "false"] = "true",
) -> dict[str, Any]:
    with FinOpsLakehouse(settings=local.settings(demo == "true")) as lake:
        if not lake.has_scan(scan_id):
            raise HTTPException(404, "Scan not found.")
        return {
            "scan_id": scan_id,
            "historical": True,
            "provider_evidence_refreshed": False,
            "waste_by_service": lake.get_waste_summary_by_service(scan_id),
            "offenders": lake.get_top_offenders(scan_id, limit),
            "patches": lake.get_patches_for_scan(scan_id),
        }


@router.get("/api/live-reports")
def live_report_history(
    local: Local, limit: int = Query(default=20, ge=1, le=20)
) -> dict[str, Any]:
    with local.open_live_report() as lake:
        return {"scans": lake.get_scan_trend(limit=limit, account_mode="live")}


@router.get("/api/live-reports/latest")
@router.get("/api/live-reports/scans/{scan_id}")
def live_report_detail(
    local: Local, scan_id: ScanID | None = None, limit: int = Query(default=50, ge=1, le=50)
) -> dict[str, Any]:
    with local.open_live_report() as lake:
        report = lake.get_live_report(scan_id, limit)
        if report is None:
            raise HTTPException(404, "Stored live scan not found.")
        return report


@router.post("/api/patches/preview")
async def preview_patches(req: PatchPreviewRequest, local: Local) -> dict[str, Any]:
    settings = local.settings(req.demo)
    report = local.reports.get((req.demo, req.scan_id))
    if report is None:
        raise HTTPException(404, "Scan unavailable for preview.")
    _require_recent_scan(report)
    with FinOpsLakehouse(settings=settings) as lake:
        if not lake.has_scan(req.scan_id):
            raise HTTPException(404, "Scan unavailable for preview.")
        if not lake.matches_preview(report):
            raise HTTPException(422, "Stored scan or proposals changed. Run a new scan.")
    _preview_report(local, report, req.export)
    return {
        "scan_id": report.scan_id,
        "scan_started_at": report.started_at.isoformat(),
        "provider_evidence_refreshed": False,
        "patch_count": len(report.patches),
        "patches": [p.model_dump(mode="json") for p in report.patches],
    }


async def operation_error(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, aws.ProviderError):
        return JSONResponse({"detail": str(exc), "guidance": exc.guidance}, status_code=exc.status)
    if isinstance(exc, duckdb.Error):
        return JSONResponse({"detail": DB_HELP}, status_code=422)
    if isinstance(exc, PathError):
        return JSONResponse({"detail": str(exc) + " " + PATH_HELP}, status_code=422)
    if isinstance(exc, (AWSReadOnlyViolation, AWSScanInProgress)):
        status = 403 if isinstance(exc, AWSReadOnlyViolation) else 409
        return JSONResponse({"detail": str(exc)}, status_code=status)
    return JSONResponse(
        {"detail": "Invalid request or unsafe local configuration."}, status_code=422
    )


def create_app(
    port: int = 8000, *, guided: bool = False, session_token: str | None = None
) -> FastAPI:
    application = FastAPI(
        title="NervStack API",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
    )
    token = None
    application.state.local = None
    try:
        config = APISettings()
        if session_token is not None:
            config.api_token = SecretStr(session_token)
        if valid_token(config.api_token):
            application.state.local = LocalAPI.configure(config)
            application.state.local.guided = guided
            token = config.api_token
    except (ValueError, OSError, SettingsError):
        # The launcher refuses startup. Direct ASGI use remains closed on every API route.
        pass
    application.add_middleware(LocalAccess, port=port, token=token)
    for error in (
        RequestValidationError,
        aws.ProviderError,
        duckdb.Error,
        TerraformPreviewError,
        ExportError,
        PathError,
        AWSReadOnlyViolation,
        AWSScanInProgress,
    ):
        application.add_exception_handler(error, operation_error)
    application.include_router(router)
    return application


app = create_app()
