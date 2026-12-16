"""DuckDB analytical store, zero-copy PyArrow ingestion, and Hive-partitioned Parquet lake."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import duckdb
import pyarrow as pa

from cloudreaper.config import Settings, get_settings
from cloudreaper.schemas import MetricSeries, ScanReport

_SAFE_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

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
    ]
)


def _validate_scan_id(scan_id: str) -> str:
    """Reject scan IDs containing quotes or SQL/path metacharacters."""
    if not _SAFE_SCAN_ID_RE.fullmatch(scan_id):
        msg = f"Invalid scan_id '{scan_id}': only [A-Za-z0-9._-] characters are allowed"
        raise ValueError(msg)
    return scan_id


class FinOpsLakehouse:
    """Embedded DuckDB warehouse and Hive-partitioned Parquet lake manager."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.duckdb_path: Path = self.settings.duckdb_path
        self.parquet_dir: Path = self.settings.parquet_dir
        self.duckdb_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = duckdb.connect(str(self.duckdb_path))
        self.initialize_schema()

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

    def _upsert_arrow_table(self, target_table: str, arrow_table: pa.Table) -> int:
        """Register a PyArrow Table zero-copy in DuckDB and upsert into target_table."""
        if arrow_table.num_rows == 0:
            return 0
        staging_view = f"_staging_{target_table}"
        self._conn.register(staging_view, arrow_table)
        try:
            self._conn.execute(
                f"INSERT OR REPLACE INTO {target_table} SELECT * FROM {staging_view}"  # noqa: S608
            )
        finally:
            self._conn.unregister(staging_view)
        return int(arrow_table.num_rows)

    def ingest_report(
        self,
        report: ScanReport,
        metrics_map: Mapping[str, MetricSeries] | None = None,
    ) -> dict[str, int]:
        """Atomically ingest a ScanReport and aligned telemetry series via PyArrow."""
        scan_id = _validate_scan_id(report.scan_id)
        scan_date = report.started_at.date().isoformat()

        scans_table = pa.Table.from_pylist(
            [
                {
                    "scan_id": scan_id,
                    "account_mode": report.account_mode,
                    "regions_json": json.dumps(report.regions),
                    "started_at": report.started_at,
                    "completed_at": report.completed_at,
                    "total_monthly_spend_usd": report.total_monthly_spend_usd,
                    "total_potential_savings_usd": report.total_potential_savings_usd,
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
                "region": f.region,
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
            for f in report.findings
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
            }
            for v in report.verdicts
        ]
        verdicts_table = pa.Table.from_pylist(verdict_rows, schema=VERDICTS_ARROW_SCHEMA)

        metric_rows: list[dict[str, Any]] = []
        if metrics_map:
            for series in metrics_map.values():
                for ts, val in zip(series.timestamps, series.values, strict=True):
                    metric_rows.append(
                        {
                            "scan_id": scan_id,
                            "resource_id": series.resource_id,
                            "metric_name": series.metric_name,
                            "unit": series.unit,
                            "ts": ts,
                            "val": float(val),
                        }
                    )
        metrics_table = pa.Table.from_pylist(metric_rows, schema=METRICS_ARROW_SCHEMA)

        self._conn.execute("BEGIN TRANSACTION")
        try:
            self._upsert_arrow_table("scans", scans_table)
            n_findings = self._upsert_arrow_table("findings", findings_table)
            n_verdicts = self._upsert_arrow_table("verdicts", verdicts_table)
            n_metrics = self._upsert_arrow_table("metrics", metrics_table)
            self._conn.execute("DELETE FROM terraform_patches WHERE scan_id = ?", [scan_id])
            for patch in report.patches:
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
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

        return {
            "findings": n_findings,
            "verdicts": n_verdicts,
            "metrics": n_metrics,
        }

    def export_parquet_lake(self, scan_id: str) -> dict[str, Path]:
        """Export findings and metrics to ZSTD-compressed Hive-partitioned Parquet files."""
        validated_id = _validate_scan_id(scan_id)
        findings_out = self.parquet_dir / "findings"
        metrics_out = self.parquet_dir / "metrics"
        findings_out.mkdir(parents=True, exist_ok=True)
        metrics_out.mkdir(parents=True, exist_ok=True)

        findings_count = self._conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", [validated_id]
        ).fetchone()
        if findings_count and findings_count[0] > 0:
            safe_findings_dir = str(findings_out.resolve()).replace("'", "''")
            self._conn.execute(
                f"""
                COPY (
                    SELECT * FROM findings WHERE scan_id = '{validated_id}'
                ) TO '{safe_findings_dir}'
                (FORMAT PARQUET, COMPRESSION ZSTD, PARTITION_BY (scan_date, region),
                 OVERWRITE_OR_IGNORE 1)
                """  # noqa: S608
            )

        metrics_count = self._conn.execute(
            "SELECT COUNT(*) FROM metrics WHERE scan_id = ?", [validated_id]
        ).fetchone()
        if metrics_count and metrics_count[0] > 0:
            safe_metrics_dir = str(metrics_out.resolve()).replace("'", "''")
            self._conn.execute(
                f"""
                COPY (
                    SELECT * FROM metrics WHERE scan_id = '{validated_id}'
                ) TO '{safe_metrics_dir}'
                (FORMAT PARQUET, COMPRESSION ZSTD, PARTITION_BY (metric_name),
                 OVERWRITE_OR_IGNORE 1)
                """  # noqa: S608
            )

        return {"findings": findings_out, "metrics": metrics_out}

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
            FROM findings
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
                COALESCE(v.workload_pattern, 'unclassified') AS workload_pattern,
                COALESCE(v.recommended_action, 'pending') AS recommended_action,
                COALESCE(v.confidence_score, 0.0) AS confidence_score
            FROM findings f
            LEFT JOIN verdicts v
                ON f.scan_id = v.scan_id AND f.resource_id = v.resource_id
            WHERE f.scan_id = ?
            ORDER BY f.estimated_monthly_savings_usd DESC, f.monthly_cost_usd DESC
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
            }
            for row in rows
        ]

    def get_scan_trend(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return chronological historical scan totals for trend visualization."""
        rows = self._conn.execute(
            """
            SELECT
                scan_id,
                account_mode,
                started_at,
                total_monthly_spend_usd,
                total_potential_savings_usd
            FROM (
                SELECT * FROM scans ORDER BY started_at DESC LIMIT ?
            ) recent
            ORDER BY started_at ASC
            """,
            [limit],
        ).fetchall()

        return [
            {
                "scan_id": str(row[0]),
                "account_mode": str(row[1]),
                "started_at": row[2].isoformat() if hasattr(row[2], "isoformat") else str(row[2]),
                "total_monthly_spend_usd": float(row[3]),
                "total_potential_savings_usd": float(row[4]),
            }
            for row in rows
        ]

    def get_patches_for_scan(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """Return persisted Terraform patches for a given scan_id."""
        target_id = self._resolve_target_scan_id(scan_id)
        if not target_id:
            return []

        cols = [
            str(r[1])
            for r in self._conn.execute("PRAGMA table_info('terraform_patches')").fetchall()
        ]
        if not cols:
            return []

        select_cols = [c for c in cols if c != "scan_id"]
        query = (
            f"SELECT {', '.join(select_cols)} FROM terraform_patches "  # noqa: S608
            "WHERE scan_id = ? ORDER BY monthly_savings_usd DESC, resource_block ASC"
        )
        rows = self._conn.execute(query, [target_id]).fetchall()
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
            "AND cached_at >= CURRENT_TIMESTAMP - (? * INTERVAL '1 minute')",
            [cache_key, ttl_minutes],
        ).fetchone()
        return (
            {k: MetricSeries.model_validate(v) for k, v in json.loads(str(row[0])).items()}
            if row
            else None
        )

    def put_cached_metrics(self, cache_key: str, series_map: Mapping[str, MetricSeries]) -> None:
        """Persist serialized CloudWatch MetricSeries into DuckDB TTL cache."""
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS metric_cache ("
            "cache_key VARCHAR PRIMARY KEY, "
            "cached_at TIMESTAMPTZ NOT NULL, "
            "payload_json VARCHAR NOT NULL)"
        )
        encoded = json.dumps({k: v.model_dump(mode="json") for k, v in series_map.items()})
        self._conn.execute(
            "INSERT OR REPLACE INTO metric_cache VALUES (?, CURRENT_TIMESTAMP, ?)",
            [cache_key, encoded],
        )

    def generate_athena_ddl(
        self,
        s3_bucket: str | None = None,
        database_name: str = "cloudreaper_finops",
    ) -> str:
        """Generate AWS Athena DDL for querying the Hive-partitioned Parquet lake on S3."""
        bucket = s3_bucket or self.settings.s3_lake_bucket or "your-cloudreaper-finops-lake"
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
    discovered_at TIMESTAMP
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
