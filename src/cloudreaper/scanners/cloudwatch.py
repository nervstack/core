"""Batched async CloudWatch telemetry fetcher using GetMetricData."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from cloudreaper.config import Settings, get_settings
from cloudreaper.scanners.base import AsyncScanRunner, create_boto_client
from cloudreaper.schemas import MetricSeries, ResourceFinding, ResourceType

logger = logging.getLogger(__name__)

T = TypeVar("T")

GET_METRIC_DATA_MAX_QUERIES = 500
HOURLY_PERIOD_SECONDS = 3600


@dataclass(frozen=True)
class MetricSpec:
    """CloudWatch namespace, dimension, metric, and aggregation statistic."""

    namespace: str
    dimension_name: str
    metric_name: str
    stat: str
    unit: str


_METRIC_SPECS: dict[ResourceType, MetricSpec] = {
    ResourceType.EC2_INSTANCE: MetricSpec(
        namespace="AWS/EC2",
        dimension_name="InstanceId",
        metric_name="CPUUtilization",
        stat="Average",
        unit="Percent",
    ),
    ResourceType.RDS_INSTANCE: MetricSpec(
        namespace="AWS/RDS",
        dimension_name="DBInstanceIdentifier",
        metric_name="DatabaseConnections",
        stat="Maximum",
        unit="Count",
    ),
    ResourceType.NAT_GATEWAY: MetricSpec(
        namespace="AWS/NATGateway",
        dimension_name="NatGatewayId",
        metric_name="BytesOutToDestination",
        stat="Sum",
        unit="Bytes",
    ),
}


def _chunked(items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    """Yield fixed-size slices of a sequence."""
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _to_utc(ts: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC for safe chronological sorting."""
    if ts.tzinfo is None or ts.tzinfo.utcoffset(ts) is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


class CloudWatchMetricsFetcher:
    """Fetches hourly CloudWatch time series in 500-query batches per region."""

    def __init__(
        self,
        runner: AsyncScanRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.runner = runner or AsyncScanRunner(max_concurrency=self.settings.max_concurrency)

    async def fetch_for_findings(
        self,
        findings: Sequence[ResourceFinding],
        lookback_days: int | None = None,
        end_time: datetime | None = None,
        lakehouse: Any = None,
    ) -> dict[str, MetricSeries]:
        """Fetch aligned hourly MetricSeries keyed by resource_id across all regions."""
        days = lookback_days or self.settings.lookback_days
        anchor = _to_utc(end_time or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0)
        start_time = anchor - timedelta(days=days)

        by_region: dict[str, list[ResourceFinding]] = defaultdict(list)
        for finding in findings:
            if finding.resource_type in _METRIC_SPECS:
                by_region[finding.region].append(finding)

        if not by_region:
            return {}

        cache_key: str | None = None
        if lakehouse is not None and not self.settings.demo_mode:
            sig = ",".join(
                sorted(
                    f"{f.region}:{f.resource_id}"
                    for f in findings
                    if f.resource_type in _METRIC_SPECS
                )
            )
            cache_key = f"cw:{days}:{hashlib.sha256(f'{days}:{sig}'.encode()).hexdigest()[:24]}"
            if (
                cached := lakehouse.get_cached_metrics(
                    cache_key, self.settings.metric_cache_ttl_minutes
                )
            ) is not None:
                return cached

        tasks = [
            self.runner.run_blocking(
                self._fetch_region_metrics,
                region,
                regional_findings,
                start_time,
                anchor,
            )
            for region, regional_findings in by_region.items()
        ]
        regional_maps = await asyncio.gather(*tasks)

        merged: dict[str, MetricSeries] = {}
        for region_map in regional_maps:
            merged.update(region_map)
        if lakehouse is not None and cache_key is not None and merged:
            lakehouse.put_cached_metrics(cache_key, merged)
        return merged

    def _fetch_region_metrics(
        self,
        region: str,
        findings: Sequence[ResourceFinding],
        start_time: datetime,
        end_time: datetime,
    ) -> dict[str, MetricSeries]:
        client = create_boto_client("cloudwatch", region)
        results: dict[str, MetricSeries] = {}

        for batch in _chunked(findings, GET_METRIC_DATA_MAX_QUERIES):
            batch_series = self._execute_batch(client, region, batch, start_time, end_time)
            results.update(batch_series)

        return results

    def _execute_batch(
        self,
        client: BaseClient,
        region: str,
        batch: Sequence[ResourceFinding],
        start_time: datetime,
        end_time: datetime,
    ) -> dict[str, MetricSeries]:
        queries: list[dict[str, Any]] = []
        id_to_finding: dict[str, tuple[ResourceFinding, MetricSpec]] = {}

        for idx, finding in enumerate(batch):
            spec = _METRIC_SPECS[finding.resource_type]
            # Query Id must strictly match ^[a-z][a-z0-9_]*$ (no hyphens from AWS IDs)
            query_id = f"q{idx}"
            id_to_finding[query_id] = (finding, spec)
            queries.append(
                {
                    "Id": query_id,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": spec.namespace,
                            "MetricName": spec.metric_name,
                            "Dimensions": [
                                {"Name": spec.dimension_name, "Value": finding.resource_id}
                            ],
                        },
                        "Period": HOURLY_PERIOD_SECONDS,
                        "Stat": spec.stat,
                    },
                    "ReturnData": True,
                }
            )

        raw_points: dict[str, list[tuple[datetime, float]]] = defaultdict(list)
        next_token: str | None = None

        try:
            while True:
                request_kwargs: dict[str, Any] = {
                    "MetricDataQueries": queries,
                    "StartTime": start_time,
                    "EndTime": end_time,
                    "ScanBy": "TimestampAscending",
                }
                if next_token:
                    request_kwargs["NextToken"] = next_token

                response = client.get_metric_data(**request_kwargs)  # type: ignore[attr-defined]
                for series_result in response.get("MetricDataResults", []):
                    qid: str = series_result["Id"]
                    ts_list: list[datetime] = series_result.get("Timestamps", [])
                    val_list: list[float] = series_result.get("Values", [])
                    for ts, val in zip(ts_list, val_list, strict=True):
                        raw_points[qid].append((_to_utc(ts), float(val)))

                next_token = response.get("NextToken")
                if not next_token:
                    break
        except (BotoCoreError, ClientError) as exc:
            logger.warning("CloudWatch GetMetricData failed in %s: %s", region, exc)

        aligned: dict[str, MetricSeries] = {}
        for qid, (finding, spec) in id_to_finding.items():
            points = raw_points.get(qid, [])
            points.sort(key=lambda item: item[0])
            aligned[finding.resource_id] = MetricSeries(
                resource_id=finding.resource_id,
                metric_name=spec.metric_name,
                unit=spec.unit,
                period_seconds=HOURLY_PERIOD_SECONDS,
                timestamps=[p[0] for p in points],
                values=[p[1] for p in points],
            )
        return aligned
