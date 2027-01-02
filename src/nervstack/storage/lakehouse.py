"""DuckDB analytical store, zero-copy PyArrow ingestion, and Hive-partitioned Parquet lake."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Mapping
from datetime import timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from nervstack import dependencies as dep
from nervstack.config import Settings, get_settings
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.ml.seasonality import assess_seasonality, matches_projection, recorded_seasonality
from nervstack.paths import (
    PathError,
    atomic_file,
    directory,
    make_directory,
    read_text,
    regular_file,
    separate,
    writable,
)
from nervstack.policy import NervStackPolicy, enforce_policy_guardrails
from nervstack.providers import relationships
from nervstack.schemas import EvidenceStatus, MetricSeries, ResourceType, ScanReport, utc_now
from nervstack.telemetry import (
    QUALITY_KEY,
    SEASONAL_KEY,
    WORKLOAD_KEY,
    Signals,
    metric_spec,
    recorded_quality,
    recorded_workload,
    signal_map,
    utc,
)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous stored metadata.")
    return result


def _report_metadata(payload: str | None, include: bool, kind, started, days) -> dict:
    try:
        metadata = json.loads(payload, object_pairs_hook=_unique_keys) if payload else {}
        if not isinstance(metadata, dict):
            metadata = {}
    except (ValueError, RecursionError):
        metadata = {}
    quality = recorded_quality(metadata.pop(QUALITY_KEY, None), kind, started, days)
    combined = recorded_workload(metadata.pop(WORKLOAD_KEY, None), kind, started, days, quality)
    seasonal = recorded_seasonality(metadata.pop(SEASONAL_KEY, None), quality, combined)
    for private in (
        *dep.RESERVED_KEYS,
        "seasonal_evidence",
        "instance_tags",
        "read_replicas",
        "replica_clusters",
        "replica_source",
        "is_orphaned",
        "workload_evidence",
        "telemetry_quality",
    ):
        metadata.pop(private, None)
    return {
        "telemetry_quality": quality,
        "workload_evidence": combined,
        "seasonal_evidence": seasonal,
        "metadata": metadata if include else None,
    }


_SAFE_SCAN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_DB_CONFIG: dict[str, Any] = {"enable_external_access": False, "temp_directory": "", "threads": 1}

SCANS_ARROW_SCHEMA = pa.schema(
    [
        pa.field("scan_id", pa.string(), nullable=False),
        pa.field("account_mode", pa.string(), nullable=False),
        pa.field("regions_json", pa.string(), nullable=False),
        pa.field("started_at", pa.timestamp("us", tz="UTC"), nullable=False),
        pa.field("completed_at", pa.timestamp("us", tz="UTC"), nullable=True),
        pa.field("total_monthly_spend_usd", pa.float64(), nullable=False),
        pa.field("total_potential_savings_usd", pa.float64(), nullable=False),
    ]
)

FINDINGS_ARROW_SCHEMA = pa.schema(
    [
        pa.field("scan_id", pa.string(), nullable=False),
        pa.field("resource_id", pa.string(), nullable=False),
        pa.field("cloud_provider", pa.string(), nullable=False),
        pa.field("resource_type", pa.string(), nullable=False),
        pa.field("region", pa.string(), nullable=False),
        pa.field("scan_date", pa.string(), nullable=False),
        pa.field("name", pa.string(), nullable=True),
        pa.field("instance_type_or_tier", pa.string(), nullable=True),
        pa.field("state", pa.string(), nullable=False),
        pa.field("monthly_cost_usd", pa.float64(), nullable=False),
        pa.field("estimated_monthly_savings_usd", pa.float64(), nullable=False),
        pa.field("tags_json", pa.string(), nullable=False),
        pa.field("metadata_json", pa.string(), nullable=False),
        pa.field("discovered_at", pa.timestamp("us", tz="UTC"), nullable=False),
    ]
)

METRICS_ARROW_SCHEMA = pa.schema(
    [
        pa.field("scan_id", pa.string(), nullable=False),
        pa.field("resource_id", pa.string(), nullable=False),
        pa.field("metric_name", pa.string(), nullable=False),
        pa.field("unit", pa.string(), nullable=False),
        pa.field("ts", pa.timestamp("us", tz="UTC"), nullable=False),
        pa.field("val", pa.float64(), nullable=False),
    ]
)

VERDICTS_ARROW_SCHEMA = pa.schema(
    [
        pa.field("scan_id", pa.string(), nullable=False),
        pa.field("resource_id", pa.string(), nullable=False),
        pa.field("workload_pattern", pa.string(), nullable=False),
        pa.field("recommended_action", pa.string(), nullable=False),
        pa.field("confidence_score", pa.float64(), nullable=False),
        pa.field("weekly_autocorr", pa.float64(), nullable=False),
        pa.field("burst_ratio_p99_mean", pa.float64(), nullable=False),
        pa.field("idle_streak_hours", pa.int32(), nullable=False),
        pa.field("rationale", pa.string(), nullable=False),
        pa.field("evidence_status", pa.string(), nullable=False),
    ]
)


def _validate_scan_id(scan_id: str) -> str:
    """Reject scan IDs containing quotes or SQL/path metacharacters."""
    if not _SAFE_SCAN_ID_RE.fullmatch(scan_id):
        msg = "Invalid scan_id"
        raise ValueError(msg)
    return scan_id


def _report_strings(value: str, count: int, length: int) -> list[str]:
    """Bound stored context before returning it to the dashboard."""
    try:
        items = json.loads(value)
    except (ValueError, TypeError, RecursionError):
        raise PathError("Invalid stored scan metadata.") from None
    if (
        not isinstance(items, list)
        or len(items) > count
        or any(not isinstance(item, str) or len(item) > length for item in items)
    ):
        raise PathError("Invalid stored scan metadata.")
    return items


def validate_storage(settings: Settings) -> tuple[Path, Path, Path]:
    """Preflight application paths without creating a database or touching AWS."""
    root = directory(writable(settings.data_dir), private=True)
    db = regular_file(writable(settings.duckdb_path))
    directory(db.parent, output=True)
    lake = directory(writable(settings.parquet_dir), output=True)
    if (
        not db.is_relative_to(root)
        or db.suffix.lower() != ".duckdb"
        or not lake.is_relative_to(root)
        or lake == root
    ):
        raise PathError("Choose a .duckdb file and lake inside the private data directory.")
    cache = root / "pricing_cache.json"
    separate(cache, db)
    separate(cache, lake)
    if not settings.demo_mode:
        regular_file(cache)
    for suffix in ("", ".wal", ".wal.tmp", ".tmp", ".wal.checkpoint"):
        path = db.with_name(db.name + suffix)
        separate(path, lake)
        if suffix == ".tmp":
            # DuckDB spilling is disabled. Never reuse a pre-existing spill tree.
            if directory(path).exists():
                raise PathError("Remove stale DuckDB temporary storage before use.")
        else:
            regular_file(path)
    for name in ("findings", "metrics"):
        directory(lake / name, output=True)
    return root, db, lake


def validate_report_directory(path: Path) -> Path:
    """Only a private, cleanly closed CLI database can be opened for inspection."""
    root = directory(writable(path), private=True, required=True, read_only=True)
    return _closed_database(root / "nervstack.duckdb")


def _closed_database(path: Path) -> Path:
    db = regular_file(path, required=True)
    info = db.stat()
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise PathError("Use a private, operator-owned report database.")
    for suffix in (".wal", ".wal.tmp", ".wal.checkpoint", ".tmp"):
        if regular_file(db.with_name(db.name + suffix)).exists():
            raise PathError("Close the report database cleanly before inspection.")
    return db


def managed_storage(base: Settings, account: str) -> Settings:
    """Each verified account owns a database, cache and lake. Demo uses a distinct root."""
    root = directory(writable(base.data_dir), private=True)
    if account == "demo":
        target = root / "demo"
    elif re.fullmatch(r"[0-9]{12}", account):
        target = directory(root / "accounts", private=True) / account
    else:
        raise PathError("Choose the 12-digit account from a saved scan or use --demo.")
    settings = base.at_directory(target)
    settings._storage_owner = account
    validate_storage(settings)
    return settings


def remember_report(base: Settings, account: str) -> None:
    """Only a local selector, never credentials or a path supplied by a client."""
    with atomic_file(directory(base.data_dir, private=True) / "last-report") as stream:
        stream.write(account.encode("ascii"))


def last_report(base: Settings) -> str:
    selector = regular_file(directory(writable(base.data_dir), private=True) / "last-report")
    if not selector.exists():
        raise PathError("No managed report yet. Run an analysis or use report --data-dir PATH.")
    return read_text(selector, 12)


def validate_partitions(lake: Path) -> None:
    """Check the managed Hive layout before starting AWS work."""
    pending = [
        (lake / "findings", ("scan_date=", "region=")),
        (lake / "metrics", ("metric_name=",)),
    ]
    count = 0
    while pending:
        root, prefixes = pending.pop()
        if not directory(root, output=True).exists():
            continue
        if not prefixes:
            regular_file(root / "data_0.parquet")
            continue
        with os.scandir(root) as entries:
            for entry in entries:
                count += 1
                if count > 100_000:
                    raise PathError("Too many local partitions.")
                if entry.name.startswith(prefixes[0]):
                    pending.append((root / entry.name, prefixes[1:]))


def _partition(value: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}", value):
        raise PathError("Invalid Parquet partition value.")
    return value


class FinOpsLakehouse:
    """Embedded DuckDB warehouse and Hive-partitioned Parquet lake manager."""

    def __init__(
        self, settings: Settings | None = None, *, read_only: bool = False, legacy_cli: bool = False
    ) -> None:
        if read_only and settings is None:
            raise PathError("Report inspection requires explicit storage.")
        self.settings = settings or get_settings()
        self.read_only = read_only
        self._include_metadata = not read_only or legacy_cli
        if read_only:
            self.duckdb_path = (
                _closed_database(validate_storage(self.settings)[1])
                if legacy_cli
                else validate_report_directory(self.settings.data_dir)
            )
            if self.duckdb_path != regular_file(self.settings.duckdb_path, required=True):
                raise PathError("Report inspection requires the CLI database.")
            try:
                self._conn = duckdb.connect(
                    str(self.duckdb_path), read_only=True, config=_DB_CONFIG
                )
            except duckdb.Error as exc:
                raise PathError(
                    "Cannot open report database. Close writers and check compatibility."
                ) from exc
            try:
                self._check_owner()
                self._check_report_schema(legacy_cli=legacy_cli)
                self._review_views(legacy_cli=legacy_cli)
            except BaseException:
                self.close()
                raise
            return
        _, self.duckdb_path, self.parquet_dir = validate_storage(self.settings)
        make_directory(self.duckdb_path.parent)
        wal = self.duckdb_path.with_name(self.duckdb_path.name + ".wal")
        self._new_files = [path for path in (self.duckdb_path, wal) if not path.exists()]
        # Bound parallel index construction during the atomic telemetry insert.
        self._conn = duckdb.connect(str(self.duckdb_path), config=_DB_CONFIG)
        try:
            if self.settings._storage_owner and self.duckdb_path in self._new_files:
                self._conn.execute("CREATE TABLE managed_owner (owner_id VARCHAR PRIMARY KEY)")
                self._conn.execute(
                    "INSERT INTO managed_owner VALUES (?)", [self.settings._storage_owner]
                )
            self._check_owner()
            self.initialize_schema()
            self._secure_created_files()
        except BaseException:
            self.close()
            raise

    def _secure_created_files(self) -> None:
        """Cover embedded writers where the host process controls the file creation mask."""
        if os.name == "posix" and not self.read_only:
            for path in self._new_files:
                if regular_file(path).exists() and path.stat().st_mode & 0o077:
                    path.chmod(0o600)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying DuckDB connection cleanly."""
        self._conn.close()

    def _check_owner(self) -> None:
        """Fail closed if a database was relocated into a different account directory."""
        expected = self.settings._storage_owner
        if expected is None:
            return
        if not self._conn.execute("""
            SELECT 1 FROM duckdb_tables() WHERE schema_name='main' AND table_name='managed_owner'
        """).fetchone() or self._conn.execute(
            "SELECT owner_id FROM managed_owner LIMIT 2"
        ).fetchall() != [(expected,)]:
            raise PathError("Report account mismatch. Check the selected storage directory.")
        if (
            self.read_only
            and self._conn.execute(
                "SELECT 1 FROM scans WHERE account_mode IS DISTINCT FROM ? LIMIT 1",
                ["demo" if expected == "demo" else "live"],
            ).fetchone()
        ):
            raise PathError("Cannot mix synthetic and AWS reports.")

    def _check_report_schema(self, *, legacy_cli: bool) -> None:
        # The joins and mode boundary depend on unique CLI identities in real tables.
        keys = self._conn.execute("""
            SELECT table_name, constraint_column_names FROM duckdb_constraints()
            WHERE schema_name = 'main' AND constraint_type = 'PRIMARY KEY'
        """).fetchall()
        expected = {
            "scans": ["scan_id"],
            "findings": ["scan_id", "resource_id"],
            "verdicts": ["scan_id", "resource_id"],
            "terraform_patches": ["scan_id", "finding_id", "resource_block"],
        }
        if not expected.items() <= dict(keys).items():
            raise PathError("Incompatible report database.")
        self._check_dependencies()
        if self._has_context():
            context = self._conn.table("scan_context")
            if (
                dict(keys).get("scan_context") != ["scan_id"]
                or context.columns
                != [
                    "scan_id",
                    "lookback_days",
                    "inventory_complete",
                    "telemetry_gaps",
                    "warnings_json",
                ]
                or list(map(str, context.types))
                != ["VARCHAR", "INTEGER", "BOOLEAN", "INTEGER", "VARCHAR"]
            ):
                raise PathError("Incompatible stored scan metadata.")
        for table, schema in (
            ("scans", SCANS_ARROW_SCHEMA),
            ("findings", FINDINGS_ARROW_SCHEMA),
            ("verdicts", VERDICTS_ARROW_SCHEMA),
        ):
            stored = self._conn.table(table)
            # Match the CLI's typed columns, including timezone-aware scan timestamps.
            expected_types = self._conn.from_arrow(schema.empty_table()).types
            if (
                legacy_cli
                and table == "verdicts"
                and stored.columns == schema.names[:-1]
                and stored.types == expected_types[:-1]
            ):
                continue
            if stored.columns != schema.names or stored.types != expected_types:
                raise PathError("Incompatible report database.")
        patches = self._conn.table("terraform_patches")
        types = dict(zip(patches.columns, map(str, patches.types), strict=True))
        if types.get("action_type") != "VARCHAR" or types.get("monthly_savings_usd") != "DOUBLE":
            raise PathError("Incompatible proposal data.")

    def _check_dependencies(self) -> None:
        self._has_graph = False
        if self._conn.execute("""
            SELECT 1 FROM duckdb_views() WHERE schema_name='main'
            AND lower(view_name)='scan_dependencies'
        """).fetchone():
            raise PathError("Invalid dependency table.")
        columns = self._conn.execute("""
            SELECT table_name,column_name,data_type,is_nullable FROM duckdb_columns()
            WHERE schema_name='main' AND lower(table_name)='scan_dependencies'
            ORDER BY column_index
        """).fetchall()
        if not columns:
            return
        key = self._conn.execute("""
            SELECT constraint_column_names FROM duckdb_constraints()
            WHERE schema_name='main' AND table_name='scan_dependencies'
            AND constraint_type='PRIMARY KEY'
        """).fetchall()
        if columns != [
            ("scan_dependencies", name, "VARCHAR", False) for name in ("scan_id", "snapshot_json")
        ] or key != [(["scan_id"],)]:
            raise PathError("Invalid dependency table.")
        self._has_graph = True

    def initialize_schema(self) -> None:
        """Create idempotent analytical tables if they do not exist."""
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id VARCHAR PRIMARY KEY,
                account_mode VARCHAR NOT NULL,
                regions_json VARCHAR NOT NULL,
                started_at TIMESTAMPTZ NOT NULL,
                completed_at TIMESTAMPTZ,
                total_monthly_spend_usd DOUBLE NOT NULL,
                total_potential_savings_usd DOUBLE NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                scan_id VARCHAR NOT NULL,
                resource_id VARCHAR NOT NULL,
                cloud_provider VARCHAR NOT NULL,
                resource_type VARCHAR NOT NULL,
                region VARCHAR NOT NULL,
                scan_date VARCHAR NOT NULL,
                name VARCHAR,
                instance_type_or_tier VARCHAR,
                state VARCHAR NOT NULL,
                monthly_cost_usd DOUBLE NOT NULL,
                estimated_monthly_savings_usd DOUBLE NOT NULL,
                tags_json VARCHAR NOT NULL,
                metadata_json VARCHAR NOT NULL,
                discovered_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (scan_id, resource_id)
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS metrics (
                scan_id VARCHAR NOT NULL,
                resource_id VARCHAR NOT NULL,
                metric_name VARCHAR NOT NULL,
                unit VARCHAR NOT NULL,
                ts TIMESTAMPTZ NOT NULL,
                val DOUBLE NOT NULL,
                PRIMARY KEY (scan_id, resource_id, metric_name, ts)
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS verdicts (
                scan_id VARCHAR NOT NULL,
                resource_id VARCHAR NOT NULL,
                workload_pattern VARCHAR NOT NULL,
                recommended_action VARCHAR NOT NULL,
                confidence_score DOUBLE NOT NULL,
                weekly_autocorr DOUBLE NOT NULL,
                burst_ratio_p99_mean DOUBLE NOT NULL,
                idle_streak_hours INTEGER NOT NULL,
                rationale VARCHAR NOT NULL,
                PRIMARY KEY (scan_id, resource_id)
            )
            """
        )

        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS terraform_patches (
                scan_id VARCHAR NOT NULL,
                finding_id VARCHAR NOT NULL,
                target_file VARCHAR NOT NULL,
                resource_block VARCHAR NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                action_type VARCHAR NOT NULL,
                original_hcl VARCHAR NOT NULL,
                proposed_hcl VARCHAR NOT NULL,
                unified_diff VARCHAR NOT NULL,
                monthly_savings_usd DOUBLE NOT NULL,
                risk_level VARCHAR NOT NULL,
                rollback_steps_json VARCHAR NOT NULL,
                PRIMARY KEY (scan_id, finding_id, resource_block)
            )
            """
        )

        # Old rows are retained for audit. Never promote a legacy action, amount or rationale.
        self._conn.execute(
            "ALTER TABLE verdicts ADD COLUMN IF NOT EXISTS evidence_status "
            "VARCHAR DEFAULT 'unverified'"
        )
        # A smaller replacement can drop entire partitions. Remember only keys
        # until the next successful export, including across a close or retry.
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS replaced_partitions (
                scan_id VARCHAR, day_key VARCHAR, partition_key VARCHAR,
                PRIMARY KEY (scan_id, day_key, partition_key)
            )
        """)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_context (
                scan_id VARCHAR PRIMARY KEY, lookback_days INTEGER,
                inventory_complete BOOLEAN, telemetry_gaps INTEGER, warnings_json VARCHAR
            )
        """)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_dependencies (
                scan_id VARCHAR PRIMARY KEY, snapshot_json VARCHAR NOT NULL
            )
        """)
        self._check_dependencies()
        self._review_views()

    def _review_views(self, *, legacy_cli: bool = False) -> None:
        """Connection-local policy projections shared by writers and report readers."""
        if legacy_cli and "evidence_status" not in self._conn.table("verdicts").columns:
            # Preserve older CLI reads without running an ALTER on the original file.
            self._conn.execute("""
                CREATE OR REPLACE TEMP VIEW report_verdicts AS
                SELECT *, 'unverified' AS evidence_status FROM verdicts
            """)
        else:
            self._conn.execute(
                "CREATE OR REPLACE TEMP VIEW report_verdicts AS SELECT * FROM verdicts"
            )
        self._conn.execute("""
            CREATE OR REPLACE TEMP VIEW reviewed_findings AS
            WITH joined AS (
                SELECT f.*, v.workload_pattern, v.confidence_score,
                    COALESCE(v.evidence_status, 'unverified') AS evidence_status,
                    v.rationale, v.recommended_action,
                    v.evidence_status = 'eligible' AND v.recommended_action = 'upgrade_gp3'
                        AND f.resource_type = 'ebs_volume' AND f.state = 'in-use'
                        AND v.workload_pattern = 'over_provisioned'
                        AND f.estimated_monthly_savings_usd > 0 AS eligible
                FROM findings f LEFT JOIN report_verdicts v USING (scan_id, resource_id)
            )
            SELECT * EXCLUDE (eligible) REPLACE (
                CASE WHEN eligible THEN estimated_monthly_savings_usd ELSE 0 END
                    AS estimated_monthly_savings_usd,
                CASE WHEN eligible THEN recommended_action ELSE 'no_action' END
                    AS recommended_action,
                CASE WHEN evidence_status = 'unverified'
                    THEN 'Historical or unverified evidence. Run a new scan for review.'
                    ELSE rationale END AS rationale
            ) FROM joined
        """)
        self._conn.execute("""
            CREATE OR REPLACE TEMP VIEW reviewed_patches AS
            SELECT p.* FROM terraform_patches p
            JOIN reviewed_findings f ON f.scan_id = p.scan_id AND f.resource_id = p.finding_id
            WHERE f.recommended_action = 'upgrade_gp3'
                AND p.action_type = f.recommended_action
                AND p.monthly_savings_usd = f.estimated_monthly_savings_usd
        """)

    def _insert_arrow(self, target: str, data: pa.Table | pa.RecordBatchReader) -> None:
        if target not in {"scans", "findings", "metrics", "verdicts"}:
            raise ValueError("Invalid ingestion table.")
        # A named view would need unregistering inside an aborted transaction.
        self._conn.from_arrow(data).insert_into(target)

    @staticmethod
    def _metric_batches(
        scan_id: str, metrics: Mapping[str | tuple[str, str], MetricSeries]
    ) -> Iterator[pa.RecordBatch]:
        """Stream one series at a time without materializing a dict per point."""
        for series in metrics.values():
            count = len(series.timestamps)
            if count:
                yield pa.RecordBatch.from_arrays(
                    [
                        pa.repeat(scan_id, count),
                        pa.repeat(series.resource_id, count),
                        pa.repeat(series.metric_name, count),
                        pa.repeat(series.unit, count),
                        pa.array(series.timestamps, type=pa.timestamp("us", tz="UTC")),
                        pa.array(series.values, type=pa.float64()),
                    ],
                    schema=METRICS_ARROW_SCHEMA,
                )

    def ingest_report(
        self,
        report: ScanReport,
        metrics_map: Mapping[str, Signals] | None = None,
        *,
        policy: NervStackPolicy | None = None,
        dependencies: relationships.Inputs | None = None,
    ) -> dict[str, int]:
        """Atomically ingest a ScanReport and aligned telemetry series via PyArrow."""
        scan_id = _validate_scan_id(report.scan_id)
        owner = self.settings._storage_owner
        if (
            owner is None
            and self._conn.execute("""
            SELECT 1 FROM duckdb_tables() WHERE schema_name='main' AND table_name='managed_owner'
        """).fetchone()
        ):
            raise PathError(
                "Use managed storage without an explicit data directory for this account."
            )
        if owner is not None and report.account_mode != ("demo" if owner == "demo" else "live"):
            raise PathError("Cannot mix synthetic and AWS reports.")
        scan_date = report.started_at.date().isoformat()

        findings, verdicts, _ = enforce_policy_guardrails(
            report.findings, report.verdicts, policy or NervStackPolicy()
        )
        inventory = {f.resource_id: f for f in findings}
        if len(inventory) != len(findings):
            raise PathError("Ambiguous resource IDs. Scan each region separately.")
        end = report.started_at.replace(minute=0, second=0, microsecond=0)
        start = end - timedelta(days=report.lookback_days) if report.lookback_days else None
        groups = metrics_map or {}
        metrics: dict[tuple[str, str], MetricSeries] = {}
        for key, signals in groups.items():
            finding = inventory.get(key)
            if not finding or finding.cloud_provider != "aws" or signals is None:
                raise ValueError("Missing or inconsistent metric identity.")
            for name, series in signal_map(finding.resource_type, signals).items():
                spec = metric_spec(finding.resource_type, name)
                if not isinstance(series, MetricSeries):
                    raise ValueError("Invalid metric series.")
                _partition(series.metric_name)
                if (
                    not spec
                    or (key, name) in metrics
                    or series.model_fields_set.difference(MetricSeries.model_fields)
                    or key != series.resource_id
                    or series.metric_name != name
                    or series.unit != spec.unit
                    or type(series.period_seconds) is not int
                    or series.period_seconds != spec.period_seconds
                    or (
                        series.region != finding.region
                        and (series.region is not None or not isinstance(signals, MetricSeries))
                    )
                    or (
                        start is not None
                        and (
                            utc(series.requested_start) != start
                            or utc(series.requested_end) != end
                            or series.region != finding.region
                            or not {"period_seconds", "unit"} <= series.model_fields_set
                        )
                    )
                    or not isinstance(series.values, list)
                    or not isinstance(series.timestamps, list)
                    or len(series.values) != len(series.timestamps)
                ):
                    raise ValueError("Missing or inconsistent metric identity or alignment.")
                metrics[key, name] = series
                # The metrics primary key rejects duplicate instants in the atomic insert.
                for stamp, value in zip(series.timestamps, series.values, strict=True):
                    instant = utc(stamp)
                    if (
                        instant is None
                        or (start is not None and not start <= instant < end)
                        or type(value) not in (int, float)
                        or not -(2**53) <= value <= 2**53
                    ):
                        raise ValueError("Unsafe metric point.")

        def stored_metadata(finding):
            metadata = finding.metadata.copy()
            for key in dep.RESERVED_KEYS:
                metadata.pop(key, None)
            metadata.pop("seasonal_evidence", None)
            stored_seasonal = metadata.pop(SEASONAL_KEY, None)
            if QUALITY_KEY in metadata or WORKLOAD_KEY in metadata:
                # Recompute from actual vectors. Drop stale projections independently.
                evidence, seasonal = assess_seasonality(
                    finding,
                    groups.get(finding.resource_id),
                    report.started_at,
                    report.lookback_days,
                )
                primary = evidence.primary.projection()
                combined = evidence.projection()
                if matches_projection(metadata.pop(QUALITY_KEY, None), primary):
                    metadata[QUALITY_KEY] = primary
                if (
                    matches_projection(metadata.pop(WORKLOAD_KEY, None), combined)
                    and QUALITY_KEY in metadata
                ):
                    metadata[WORKLOAD_KEY] = combined
                    projection = seasonal.projection()
                    if matches_projection(stored_seasonal, projection):
                        metadata[SEASONAL_KEY] = projection
            return json.dumps(metadata, default=str, sort_keys=True)

        amounts = {f.resource_id: f.estimated_monthly_savings_usd for f in findings}
        scans_table = pa.Table.from_pylist(
            [
                {
                    "scan_id": scan_id,
                    "account_mode": report.account_mode,
                    "regions_json": json.dumps(report.regions),
                    "started_at": report.started_at,
                    "completed_at": report.completed_at,
                    "total_monthly_spend_usd": report.total_monthly_spend_usd,
                    "total_potential_savings_usd": round(sum(amounts.values()), 2),
                }
            ],
            schema=SCANS_ARROW_SCHEMA,
        )

        findings_rows = [
            {
                "scan_id": scan_id,
                "resource_id": f.resource_id,
                "cloud_provider": f.cloud_provider,
                "resource_type": f.resource_type.value,
                "region": _partition(f.region),
                "scan_date": scan_date,
                "name": f.name,
                "instance_type_or_tier": f.instance_type_or_tier,
                "state": f.state,
                "monthly_cost_usd": f.monthly_cost_usd,
                "estimated_monthly_savings_usd": f.estimated_monthly_savings_usd,
                "tags_json": json.dumps(f.tags, sort_keys=True),
                "metadata_json": stored_metadata(f),
                "discovered_at": f.discovered_at,
            }
            for f in findings
        ]
        findings_table = pa.Table.from_pylist(findings_rows, schema=FINDINGS_ARROW_SCHEMA)

        verdict_rows = [
            {
                "scan_id": scan_id,
                "resource_id": v.resource_id,
                "workload_pattern": v.workload_pattern.value,
                "recommended_action": v.recommended_action.value,
                "confidence_score": v.confidence_score,
                "weekly_autocorr": v.weekly_autocorr,
                "burst_ratio_p99_mean": v.burst_ratio_p99_mean,
                "idle_streak_hours": v.idle_streak_hours,
                "rationale": v.rationale,
                "evidence_status": v.evidence_status.value,
            }
            for v in verdicts
        ]
        verdicts_table = pa.Table.from_pylist(verdict_rows, schema=VERDICTS_ARROW_SCHEMA)

        # A re-ingest replaces one entire snapshot. Row upserts left stale verdicts,
        # findings and metrics behind when the second collection was smaller.
        self._conn.execute("BEGIN TRANSACTION")
        try:
            previous = self._conn.execute(
                "SELECT account_mode FROM scans WHERE scan_id = ?", [scan_id]
            ).fetchone()
            if previous:
                if previous[0] != report.account_mode:
                    raise ValueError("Scan ID already belongs to another account mode.")
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO replaced_partitions
                    SELECT DISTINCT scan_id, scan_date, region FROM findings WHERE scan_id = ?
                    UNION
                    SELECT DISTINCT scan_id, '', metric_name FROM metrics WHERE scan_id = ?
                    """,
                    [scan_id, scan_id],
                )
                for table in (
                    "scans",
                    "findings",
                    "verdicts",
                    "metrics",
                    "terraform_patches",
                    "scan_context",
                ):
                    self._conn.execute(f"DELETE FROM {table} WHERE scan_id = ?", [scan_id])  # noqa: S608
            self._conn.execute("DELETE FROM scan_dependencies WHERE scan_id = ?", [scan_id])
            if dependencies is not None:
                if type(dependencies) is not relationships.Inputs:
                    raise ValueError("Expected AWS relationship observations.")
                snapshot = dependencies.build(scan_id, report.completed_at, report.lookback_days)
                if (
                    snapshot.started_at != report.started_at
                    or snapshot.inventory_complete is not report.inventory_complete
                ):
                    raise ValueError("Dependency input does not match scan.")
                relationships.validate_snapshot(
                    snapshot,
                    [
                        (f.resource_id, f.resource_type.value, f.region, f.cloud_provider)
                        for f in findings
                    ],
                    owner,
                    report.account_mode,
                    report.regions,
                )
                payload = snapshot.model_dump_json(exclude_defaults=True)
                if len(payload.encode()) > dep.MAX_BYTES:
                    raise ValueError("Dependency snapshot exceeds size limit.")
                self._conn.execute("INSERT INTO scan_dependencies VALUES (?,?)", [scan_id, payload])
            self._insert_arrow("scans", scans_table)
            if report.lookback_days is not None:
                self._conn.execute(
                    "INSERT INTO scan_context VALUES (?, ?, ?, ?, ?)",
                    [
                        scan_id,
                        report.lookback_days,
                        report.inventory_complete,
                        report.telemetry_gaps,
                        json.dumps(report.collection_notes),
                    ],
                )
            self._insert_arrow("findings", findings_table)
            self._insert_arrow("verdicts", verdicts_table)
            if metrics:
                with pa.RecordBatchReader.from_batches(
                    METRICS_ARROW_SCHEMA, self._metric_batches(scan_id, metrics)
                ) as reader:
                    self._insert_arrow("metrics", reader)
            for patch in report.patches:
                if (
                    not amounts.get(patch.finding_id)
                    or patch.monthly_savings_usd != amounts[patch.finding_id]
                    or not TerraformPatchEngine.is_gp3_preview(patch, inventory[patch.finding_id])
                ):
                    continue
                self._conn.execute(
                    """
                    INSERT INTO terraform_patches VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        scan_id,
                        patch.finding_id,
                        patch.target_file,
                        patch.resource_block,
                        patch.start_line,
                        patch.end_line,
                        patch.action_type.value,
                        patch.original_hcl,
                        patch.proposed_hcl,
                        patch.unified_diff,
                        patch.monthly_savings_usd,
                        patch.risk_level.value,
                        json.dumps(patch.rollback_steps),
                    ],
                )
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        finally:
            self._secure_created_files()

        return {
            "findings": len(findings),
            "verdicts": len(verdicts),
            "metrics": sum(len(s.values) for s in metrics.values()),
        }

    @staticmethod
    def _owns_partition(path: Path, scan_id: str) -> bool:
        """A partition may since have been exported by another scan."""
        if not path.exists():
            return False
        with path.open("rb") as stream:
            metadata = pq.ParquetFile(
                stream,
                thrift_string_size_limit=2**20,
                thrift_container_size_limit=100_000,
                arrow_extensions_enabled=False,
            ).metadata
        if (
            not metadata.num_rows
            or not metadata.num_columns
            or metadata.schema.names[0] != "scan_id"
        ):
            return False
        for index in range(metadata.num_row_groups):
            group = metadata.row_group(index)
            stats = group.column(0).statistics
            if not stats or stats.null_count != 0 or stats.min != scan_id or stats.max != scan_id:
                return False
        return True

    def export_parquet_lake(self, scan_id: str) -> dict[str, Path]:
        """Export findings and metrics to ZSTD-compressed Hive-partitioned Parquet files."""
        if self.read_only:
            raise PathError("Report inspection cannot export data.")
        scan_id = _validate_scan_id(scan_id)
        validate_storage(self.settings)
        roots = {name: self.parquet_dir / name for name in ("findings", "metrics")}
        # Keep SQL independent of filenames and bind all partition values. Preflight
        # both sets of outputs before replacing any previous partition.
        outputs: list[tuple[Path, str, list[str]]] = []
        previous = set(
            self._conn.execute(
                "SELECT day_key, partition_key FROM replaced_partitions WHERE scan_id = ?",
                [scan_id],
            ).fetchall()
        )
        current = set(
            self._conn.execute(
                "SELECT DISTINCT scan_date, region FROM findings WHERE scan_id = ? "
                "UNION SELECT DISTINCT '', metric_name FROM metrics WHERE scan_id = ?",
                [scan_id, scan_id],
            ).fetchall()
        )
        for day, key in sorted(current | previous):
            if day:
                dest = (
                    roots["findings"] / f"scan_date={_partition(day)}" / f"region={_partition(key)}"
                )
                query = (
                    "SELECT * EXCLUDE (scan_date, region) FROM reviewed_findings "
                    "WHERE scan_id = ? AND scan_date = ? AND region = ?"
                )
                params = [scan_id, day, key]
            else:
                dest = roots["metrics"] / f"metric_name={_partition(key)}"
                query = (
                    "SELECT * EXCLUDE (metric_name) FROM metrics "
                    "WHERE scan_id = ? AND metric_name = ?"
                )
                params = [scan_id, key]
            path = regular_file(writable(dest / "data_0.parquet"))
            # A dropped key gets an empty, schema-compatible file only when
            # every row group still belongs to this scan.
            if (day, key) in current or self._owns_partition(path, scan_id):
                outputs.append((path, query, params))
        for root in roots.values():
            make_directory(root)
        for path, query, params in outputs:
            with (
                self._conn.sql(query, params=params).arrow(65536) as batches,
                atomic_file(path) as file,
            ):
                with pq.ParquetWriter(file, batches.schema, compression="zstd") as writer:
                    for batch in batches:
                        writer.write_batch(batch)
        if previous:
            self._conn.execute("DELETE FROM replaced_partitions WHERE scan_id = ?", [scan_id])
            self._secure_created_files()
        return roots

    def _resolve_target_scan_id(self, scan_id: str | None) -> str | None:
        if scan_id is not None:
            return _validate_scan_id(scan_id)
        row = self._conn.execute(
            "SELECT scan_id FROM scans ORDER BY started_at DESC, scan_id DESC LIMIT 1"
        ).fetchone()
        return str(row[0]) if row else None

    def get_waste_summary_by_service(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """Aggregate monthly spend and recoverable savings grouped by cloud & resource type."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return []

        rows = self._conn.execute(
            """
            SELECT
                cloud_provider,
                resource_type,
                COUNT(*) AS resource_count,
                ROUND(SUM(monthly_cost_usd), 2) AS monthly_spend_usd,
                ROUND(SUM(estimated_monthly_savings_usd), 2) AS potential_savings_usd
            FROM reviewed_findings
            WHERE scan_id = ?
            GROUP BY cloud_provider, resource_type
            ORDER BY potential_savings_usd DESC, monthly_spend_usd DESC
            """,
            [target_id],
        ).fetchall()

        return [
            {
                "cloud_provider": str(row[0]),
                "resource_type": str(row[1]),
                "resource_count": int(row[2]),
                "monthly_spend_usd": float(row[3]),
                "potential_savings_usd": float(row[4]),
            }
            for row in rows
        ]

    def get_dependency_graph(self, scan_id: str | None = None) -> dep.Graph | None:
        """Return validated local history only. Never reconstruct it from old metadata."""
        target = self._resolve_target_scan_id(scan_id)
        if not target or not self._has_graph or not self._has_context():
            return None
        row = self._conn.execute(
            """
            SELECT snapshot_json,account_mode,started_at,completed_at,lookback_days,
                   inventory_complete,regions_json
            FROM scan_dependencies JOIN scans USING(scan_id) JOIN scan_context USING(scan_id)
            WHERE scan_id=? AND strlen(snapshot_json)<=?
        """,
            [target, dep.MAX_BYTES],
        ).fetchone()
        if not row:
            return None
        payload, mode, started, completed, days, complete, regions = row
        try:
            snapshot = dep.Snapshot.model_validate_json(payload)
            # Exact canonical encoding also rejects duplicate keys and coercions.
            if snapshot.model_dump_json(exclude_defaults=True) != payload or (
                snapshot.scan_id,
                snapshot.started_at,
                snapshot.completed_at,
                snapshot.lookback_days,
                snapshot.inventory_complete,
            ) != (target, started, completed, days, complete):
                return None
            inventory = self._conn.execute(
                """
                SELECT resource_id,resource_type,region,cloud_provider
                FROM findings WHERE scan_id=? LIMIT ?
            """,
                [target, dep.MAX_NODES + 1],
            ).fetchall()
            owner = self.settings._storage_owner
            if (
                owner is None
                and self._conn.execute("""
                SELECT 1 FROM duckdb_tables()
                WHERE schema_name='main' AND table_name='managed_owner'
            """).fetchone()
            ):
                if self._conn.execute("SELECT owner_id FROM managed_owner LIMIT 2").fetchall() != [
                    (snapshot.scope.authority,)
                ]:
                    return None
            relationships.validate_snapshot(
                snapshot,
                inventory,
                owner,
                mode,
                _report_strings(regions, 32, 32),
            )
            return dep.Graph(snapshot)
        except (KeyError, ValueError, TypeError, OverflowError, RecursionError, duckdb.Error):
            return None

    def get_investigation(self, scan_id: str | None, limit: int) -> dict:
        target = self._resolve_target_scan_id(scan_id)
        graph = self.get_dependency_graph(target)
        return {
            "dependencies": graph.summary() if graph else dep.unknown(),
            "offenders": self._ranked(target, limit, graph),
        }

    def get_top_offenders(
        self, scan_id: str | None = None, limit: int = 10
    ) -> list[dict[str, Any]]:
        return self.get_investigation(scan_id, limit)["offenders"]

    def _ranked(
        self,
        scan_id: str | None,
        limit: int,
        graph: dep.Graph | None,
    ) -> list[dict[str, Any]]:
        """Return highest-cost resources joined with ML workload verdicts."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return []

        context = (
            self._conn.execute(
                "SELECT lookback_days FROM scan_context WHERE scan_id = ?", [target_id]
            ).fetchone()
            if self._has_context()
            else None
        )
        rows = self._conn.execute(
            """
            SELECT
                f.resource_id,
                f.cloud_provider,
                f.resource_type,
                f.region,
                f.name,
                f.instance_type_or_tier,
                f.monthly_cost_usd,
                f.estimated_monthly_savings_usd,
                COALESCE(f.workload_pattern, 'unknown'),
                f.recommended_action, COALESCE(f.confidence_score, 0.0),
                f.evidence_status, f.rationale, f.state,
                IF(length(f.metadata_json) <= 1048576, f.metadata_json, NULL), s.started_at
            FROM reviewed_findings f JOIN scans s USING (scan_id)
            WHERE f.scan_id = ?
            ORDER BY f.estimated_monthly_savings_usd DESC, f.monthly_cost_usd DESC, f.resource_id
            LIMIT ?
            """,
            [target_id, limit],
        ).fetchall()

        return [
            {
                "resource_id": str(row[0]),
                "cloud_provider": str(row[1]),
                "resource_type": str(row[2]),
                "region": str(row[3]),
                "name": row[4],
                "instance_type_or_tier": row[5],
                "monthly_cost_usd": float(row[6]),
                "estimated_monthly_savings_usd": float(row[7]),
                "workload_pattern": str(row[8]),
                "recommended_action": str(row[9]),
                "confidence_score": float(row[10]),
                "evidence_status": str(row[11]),
                "rationale": str(row[12]),
                "state": str(row[13]),
                "dependencies": graph.detail(row[0]) if graph else dep.unknown(),
                **_report_metadata(
                    row[14],
                    self._include_metadata,
                    row[2],
                    row[15],
                    context[0] if context else None,
                ),
            }
            for row in rows
        ]

    def has_scan(self, scan_id: str) -> bool:
        return (
            self._conn.execute(
                "SELECT 1 FROM scans WHERE scan_id = ? AND account_mode = ?",
                [_validate_scan_id(scan_id), "demo" if self.settings.demo_mode else "live"],
            ).fetchone()
            is not None
        )

    def matches_preview(self, report: ScanReport) -> bool:
        """A cached proposal must still match the persisted scan and reviewed patches."""
        timing = self._conn.execute(
            "SELECT started_at, completed_at FROM scans WHERE scan_id = ? AND account_mode = ?",
            [_validate_scan_id(report.scan_id), report.account_mode],
        ).fetchone()
        if timing != (report.started_at, report.completed_at):
            return False
        saved = self.get_patches_for_scan(report.scan_id)
        expected = {p.finding_id: p.model_dump(mode="json") for p in report.patches}
        return len(saved) == len(expected) == len(report.patches) and all(
            row == expected.get(row["finding_id"]) for row in saved
        )

    def _has_context(self) -> bool:
        return bool(
            self._conn.execute("""
            SELECT 1 FROM duckdb_tables() WHERE schema_name='main' AND table_name='scan_context'
        """).fetchone()
        )

    def get_scan_trend(
        self, limit: int = 30, *, account_mode: str | None = None, scan_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Return chronological historical scan totals for trend visualization."""
        rows = self._conn.execute(
            """
            SELECT
                scan_id,
                account_mode,
                started_at,
                total_monthly_spend_usd,
                COALESCE(ROUND(SUM(f.estimated_monthly_savings_usd), 2), 0),
                COUNT(*) FILTER (WHERE f.evidence_status = 'unverified'),
                COUNT(*) FILTER (WHERE f.evidence_status = 'protected'),
                COUNT(*) FILTER (WHERE f.evidence_status = 'insufficient'),
                regions_json, completed_at,
                BOOL_OR(CASE
                    WHEN metadata_json IS NULL THEN FALSE
                    WHEN length(metadata_json) > 1048576 OR NOT json_valid(metadata_json) THEN TRUE
                    ELSE json_extract(metadata_json, '$.inventory_complete') = 'false'::JSON
                      OR json_extract(metadata_json, '$.enumeration_complete') = 'false'::JSON
                END)
            FROM (
                SELECT * FROM scans WHERE (? IS NULL OR account_mode = ?)
                    AND (? IS NULL OR scan_id = ?)
                ORDER BY started_at DESC, scan_id DESC LIMIT ?
            ) recent
            LEFT JOIN reviewed_findings f USING (scan_id)
            GROUP BY ALL
            ORDER BY started_at ASC, scan_id ASC
            """,
            [account_mode, account_mode, scan_id, scan_id, limit],
        ).fetchall()

        metadata = {}
        if rows and self._has_context():
            for key, days, complete, gaps, notes in self._conn.execute(
                "SELECT scan_id, lookback_days, inventory_complete, telemetry_gaps, "
                "warnings_json FROM scan_context WHERE scan_id IN (SELECT unnest(?))",
                [[row[0] for row in rows]],
            ).fetchall():
                if days is not None and not 7 <= days <= 90 or gaps is not None and gaps < 0:
                    raise PathError("Invalid stored observation window or telemetry count.")
                metadata[key] = {
                    "lookback_days": days,
                    "inventory_complete": complete,
                    "telemetry_gaps": gaps,
                    "collection_notes": _report_strings(notes, 512, 256) if notes else None,
                }
        return [
            {
                "scan_id": str(row[0]),
                "account_mode": str(row[1]),
                "started_at": row[2].isoformat() if hasattr(row[2], "isoformat") else str(row[2]),
                "total_monthly_spend_usd": float(row[3]),
                "total_potential_savings_usd": float(row[4]),
                "unverified_count": int(row[5]),
                "protected_count": int(row[6]),
                "insufficient_count": int(row[7]),
                "regions": _report_strings(row[8], 32, 32),
                "completed_at": row[9].isoformat() if row[9] else None,
                **metadata.get(
                    row[0],
                    {
                        "lookback_days": None,
                        "inventory_complete": None,
                        "telemetry_gaps": None,
                        "collection_notes": None,
                    },
                ),
                **({"inventory_complete": False} if row[10] else {}),
            }
            for row in rows
        ]

    def get_live_report(self, scan_id: str | None, limit: int) -> dict[str, Any] | None:
        """Resolve the live identity first, then aggregate before ranking any findings."""
        scans = self.get_scan_trend(limit=1, account_mode="live", scan_id=scan_id)
        if not scans:
            return None
        scan = scans[0]
        target = _validate_scan_id(scan["scan_id"])
        rows = self._conn.execute(
            """
            SELECT evidence_status, COUNT(*),
                BOOL_AND(cloud_provider = 'aws' AND resource_type IN (SELECT unnest(?)))
            FROM reviewed_findings WHERE scan_id = ? GROUP BY evidence_status
        """,
            [list(ResourceType), target],
        ).fetchall()
        counts = {status.value: 0 for status in EvidenceStatus}
        for status, count, supported in rows:
            if status not in counts or not supported:
                raise PathError("Incompatible report data.")
            counts[status] = count
        patches = self._conn.execute(
            "SELECT count(*) FROM reviewed_patches WHERE scan_id = ?", [target]
        ).fetchone()
        if patches is None:
            raise PathError("Cannot read proposal count.")
        return {
            **scan,
            "historical": True,
            "provider_evidence_refreshed": False,
            "finding_count": sum(counts.values()),
            "evidence_counts": counts,
            "patch_count": patches[0],
            "waste_by_service": self.get_waste_summary_by_service(target),
            **self.get_investigation(target, limit),
        }

    def get_patches_for_scan(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """Return persisted Terraform patches for a given scan_id."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return []

        cursor = self._conn.execute(
            """
            SELECT * EXCLUDE (scan_id) FROM reviewed_patches WHERE scan_id = ?
            ORDER BY monthly_savings_usd DESC, resource_block ASC
            """,
            [target_id],
        )
        select_cols = [column[0] for column in cursor.description]
        rows = cursor.fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(zip(select_cols, row, strict=True))
            if "rollback_steps_json" in item:
                raw_steps = item.pop("rollback_steps_json")
                item["rollback_steps"] = json.loads(raw_steps) if raw_steps else []
            if "monthly_savings_usd" in item and item["monthly_savings_usd"] is not None:
                item["monthly_savings_usd"] = float(item["monthly_savings_usd"])
            results.append(item)
        return results

    def get_cached_metrics(
        self, cache_key: str, ttl_minutes: int
    ) -> dict[str, MetricSeries] | None:
        """Return cached CloudWatch MetricSeries if entry is within TTL."""
        if ttl_minutes <= 0:
            return None
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS metric_cache ("
            "cache_key VARCHAR PRIMARY KEY, "
            "cached_at TIMESTAMPTZ NOT NULL, "
            "payload_json VARCHAR NOT NULL)"
        )
        self._secure_created_files()
        row = self._conn.execute(
            "SELECT payload_json FROM metric_cache WHERE cache_key = ? "
            "AND cached_at <= CURRENT_TIMESTAMP "
            "AND cached_at >= CURRENT_TIMESTAMP - (? * INTERVAL '1 minute')",
            [cache_key, ttl_minutes],
        ).fetchone()
        if not row:
            return None
        try:
            payload = json.loads(row[0])
            anchor = utc_now().replace(minute=0, second=0, microsecond=0)
            if not isinstance(payload, dict) or not payload:
                return None
            result = {k: MetricSeries.model_validate(v) for k, v in payload.items()}
            if any(
                not v.region
                or v.resource_id != k
                or not v.collection_complete
                or v.collection_issue
                or not v.requested_start
                or v.requested_end != anchor
                for k, v in result.items()
            ):
                return None
            return result
        except (ValueError, TypeError, RecursionError):
            return None

    def put_cached_metrics(self, cache_key: str, series_map: Mapping[str, MetricSeries]) -> None:
        """Persist serialized CloudWatch MetricSeries into DuckDB TTL cache."""
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS metric_cache ("
            "cache_key VARCHAR PRIMARY KEY, "
            "cached_at TIMESTAMPTZ NOT NULL, "
            "payload_json VARCHAR NOT NULL)"
        )
        encoded = json.dumps(
            {k: v.model_dump(mode="json", exclude_unset=True) for k, v in series_map.items()}
        )
        self._conn.execute(
            "INSERT OR REPLACE INTO metric_cache VALUES (?, CURRENT_TIMESTAMP, ?)",
            [cache_key, encoded],
        )
        self._secure_created_files()

    def generate_athena_ddl(
        self,
        s3_bucket: str | None = None,
        database_name: str = "nervstack_finops",
    ) -> str:
        """Generate AWS Athena DDL for querying the Hive-partitioned Parquet lake on S3."""
        return self.athena_ddl(s3_bucket or self.settings.s3_lake_bucket, database_name)

    @staticmethod
    def athena_ddl(s3_bucket: str | None, database_name: str) -> str:
        """Render text without opening a database."""
        bucket = s3_bucket or "your-nervstack-finops-lake"
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) or not re.fullmatch(
            r"[a-zA-Z_][a-zA-Z0-9_]{0,127}", database_name
        ):
            raise ValueError("Invalid S3 bucket or database name.")
        return f"""CREATE DATABASE IF NOT EXISTS {database_name};

CREATE EXTERNAL TABLE IF NOT EXISTS {database_name}.findings (
    scan_id STRING,
    resource_id STRING,
    cloud_provider STRING,
    resource_type STRING,
    name STRING,
    instance_type_or_tier STRING,
    state STRING,
    monthly_cost_usd DOUBLE,
    estimated_monthly_savings_usd DOUBLE,
    tags_json STRING,
    metadata_json STRING,
    discovered_at TIMESTAMP,
    workload_pattern STRING,
    confidence_score DOUBLE,
    evidence_status STRING,
    rationale STRING,
    recommended_action STRING
)
PARTITIONED BY (scan_date STRING, region STRING)
STORED AS PARQUET
LOCATION 's3://{bucket}/findings/'
TBLPROPERTIES ('parquet.compression'='ZSTD');

MSCK REPAIR TABLE {database_name}.findings;
"""

    def get_metric_series_for_resource(
        self,
        resource_id: str,
        scan_id: str | None = None,
        metric_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Read one registered signal, defaulting to the legacy primary."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return None

        kind = self._conn.execute(
            "SELECT resource_type FROM findings WHERE scan_id = ? AND resource_id = ?",
            [target_id, resource_id],
        ).fetchone()
        if not kind or not (spec := metric_spec(kind[0], metric_name)):
            return None
        rows = self._conn.execute(
            """
            SELECT metric_name, unit, ts, val
            FROM metrics
            WHERE scan_id = ? AND resource_id = ? AND metric_name = ?
            ORDER BY ts ASC LIMIT 2161
            """,
            [target_id, resource_id, spec.metric_name],
        ).fetchall()
        if len(rows) > 2160 or any(r[1] != spec.unit for r in rows):
            raise PathError("Invalid stored metric series.")
        if not rows:
            return None

        return {
            "resource_id": resource_id,
            "metric_name": str(rows[0][0]),
            "unit": str(rows[0][1]),
            "timestamps": [
                r[2].isoformat() if hasattr(r[2], "isoformat") else str(r[2]) for r in rows
            ],
            "values": [float(r[3]) for r in rows],
        }
