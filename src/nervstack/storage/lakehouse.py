"""DuckDB analytical store, zero-copy PyArrow ingestion, and Hive-partitioned Parquet lake."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from nervstack.config import Settings, get_settings
from nervstack.iac.terraform_patcher import TerraformPatchEngine
from nervstack.paths import (
    PathError,
    atomic_file,
    directory,
    make_directory,
    regular_file,
    separate,
    writable,
)
from nervstack.policy import NervStackPolicy, enforce_policy_guardrails
from nervstack.schemas import MetricSeries, ScanReport, utc_now

_SAFE_SCAN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")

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

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        _, self.duckdb_path, self.parquet_dir = validate_storage(self.settings)
        make_directory(self.duckdb_path.parent)
        wal = self.duckdb_path.with_name(self.duckdb_path.name + ".wal")
        new_files = [path for path in (self.duckdb_path, wal) if not path.exists()]
        # Bound parallel index construction during the atomic telemetry insert.
        self._conn = duckdb.connect(
            str(self.duckdb_path),
            config={"enable_external_access": False, "temp_directory": "", "threads": 1},
        )
        try:
            self.initialize_schema()
            if os.name == "posix":
                for path in new_files:
                    if regular_file(path).exists():
                        path.chmod(0o600)
        except BaseException:
            self.close()
            raise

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
            CREATE OR REPLACE TEMP VIEW reviewed_findings AS
            WITH joined AS (
                SELECT f.*, v.workload_pattern, v.confidence_score,
                    COALESCE(v.evidence_status, 'unverified') AS evidence_status,
                    v.rationale, v.recommended_action,
                    v.evidence_status = 'eligible' AND v.recommended_action = 'upgrade_gp3'
                        AND f.resource_type = 'ebs_volume' AND f.state = 'in-use'
                        AND v.workload_pattern = 'over_provisioned'
                        AND f.estimated_monthly_savings_usd > 0 AS eligible
                FROM findings f LEFT JOIN verdicts v USING (scan_id, resource_id)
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

    def _insert_arrow(self, target: str, data: pa.Table | pa.RecordBatchReader) -> None:
        if target not in {"scans", "findings", "metrics", "verdicts"}:
            raise ValueError("Invalid ingestion table.")
        # A named view would need unregistering inside an aborted transaction.
        self._conn.from_arrow(data).insert_into(target)

    @staticmethod
    def _metric_batches(
        scan_id: str, metrics: Mapping[str, MetricSeries]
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
        metrics_map: Mapping[str, MetricSeries] | None = None,
        *,
        policy: NervStackPolicy | None = None,
    ) -> dict[str, int]:
        """Atomically ingest a ScanReport and aligned telemetry series via PyArrow."""
        scan_id = _validate_scan_id(report.scan_id)
        scan_date = report.started_at.date().isoformat()

        findings, verdicts, _ = enforce_policy_guardrails(
            report.findings, report.verdicts, policy or NervStackPolicy()
        )
        inventory = {f.resource_id: f for f in findings}
        if len(inventory) != len(findings):
            raise PathError("Ambiguous resource IDs. Scan each region separately.")
        metrics = metrics_map or {}
        for key, series in metrics.items():
            _partition(series.metric_name)
            finding = inventory.get(key)
            if (
                not finding
                or key != series.resource_id
                or (series.region is not None and finding.region != series.region)
                or len(series.values) != len(series.timestamps)
            ):
                raise ValueError("Missing or inconsistent metric identity or alignment.")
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
                "metadata_json": json.dumps(f.metadata, default=str, sort_keys=True),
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
                for table in ("scans", "findings", "verdicts", "metrics", "terraform_patches"):
                    self._conn.execute(f"DELETE FROM {table} WHERE scan_id = ?", [scan_id])  # noqa: S608
            self._insert_arrow("scans", scans_table)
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
        return roots

    def _resolve_target_scan_id(self, scan_id: str | None) -> str | None:
        if scan_id is not None:
            return _validate_scan_id(scan_id)
        row = self._conn.execute(
            "SELECT scan_id FROM scans ORDER BY started_at DESC LIMIT 1"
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

    def get_top_offenders(
        self,
        scan_id: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Return highest-cost resources joined with ML workload verdicts."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return []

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
                f.evidence_status, f.rationale, f.state, f.metadata_json
            FROM reviewed_findings f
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
                "metadata": {
                    key: value
                    for key, value in json.loads(row[14]).items()
                    if key not in {"instance_tags", "is_orphaned"}
                },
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

    def get_scan_trend(
        self, limit: int = 30, *, account_mode: str | None = None
    ) -> list[dict[str, Any]]:
        """Return chronological historical scan totals for trend visualization."""
        rows = self._conn.execute(
            """
            SELECT
                scan_id,
                account_mode,
                started_at,
                total_monthly_spend_usd,
                COALESCE(totals.savings, 0), COALESCE(totals.unverified, 0),
                COALESCE(totals.protected, 0), COALESCE(totals.insufficient, 0)
            FROM (
                SELECT * FROM scans WHERE (? IS NULL OR account_mode = ?)
                ORDER BY started_at DESC LIMIT ?
            ) recent
            LEFT JOIN (
                SELECT scan_id, ROUND(SUM(estimated_monthly_savings_usd), 2) AS savings,
                    COUNT(*) FILTER (WHERE evidence_status = 'unverified') AS unverified,
                    COUNT(*) FILTER (WHERE evidence_status = 'protected') AS protected,
                    COUNT(*) FILTER (WHERE evidence_status = 'insufficient') AS insufficient
                FROM reviewed_findings GROUP BY scan_id
            ) totals USING (scan_id)
            ORDER BY started_at ASC
            """,
            [account_mode, account_mode, limit],
        ).fetchall()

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
            }
            for row in rows
        ]

    def get_patches_for_scan(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """Return persisted Terraform patches for a given scan_id."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return []

        cursor = self._conn.execute(
            """
            SELECT p.* EXCLUDE (scan_id) FROM terraform_patches p
            JOIN reviewed_findings f ON f.scan_id = p.scan_id AND f.resource_id = p.finding_id
            WHERE p.scan_id = ? AND f.recommended_action = 'upgrade_gp3'
                AND p.action_type = f.recommended_action
                AND p.monthly_savings_usd = f.estimated_monthly_savings_usd
            ORDER BY p.monthly_savings_usd DESC, p.resource_block ASC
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
    ) -> dict[str, Any] | None:
        """Load stored hourly telemetry points for a single resource from DuckDB."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return None

        rows = self._conn.execute(
            """
            SELECT metric_name, unit, ts, val
            FROM metrics
            WHERE scan_id = ? AND resource_id = ?
            ORDER BY ts ASC
            """,
            [target_id, resource_id],
        ).fetchall()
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
