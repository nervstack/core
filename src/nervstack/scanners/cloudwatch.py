"""Batched async CloudWatch telemetry fetcher using GetMetricData."""

from __future__ import annotations

import logging
import math
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from nervstack.aws_runtime import MAX_PAGES
from nervstack.config import Settings, get_settings
from nervstack.scanners.base import AsyncScanRunner, create_boto_client, gather_scoped
from nervstack.schemas import MetricSeries, ResourceFinding, ResourceType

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


def metric_spec(kind: ResourceType) -> MetricSpec | None:
    """Return the single supported CloudWatch signal for an inventory kind."""
    return _METRIC_SPECS.get(kind)


def _chunked(items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    """Yield fixed-size slices of a sequence."""
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _to_utc(ts: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC for safe chronological sorting."""
    if ts.tzinfo is None or ts.tzinfo.utcoffset(ts) is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


def telemetry_issue(
    finding: ResourceFinding,
    series: MetricSeries | None,
    observation_time: datetime,
    lookback_days: int | None = None,
) -> str | None:
    """Require every closed UTC hour in [start, anchor), without filling gaps."""
    spec = _METRIC_SPECS.get(finding.resource_type)
    if series is None or spec is None:
        return "Missing CloudWatch telemetry."
    if (
        finding.cloud_provider != "aws"
        or series.resource_id != finding.resource_id
        or series.region != finding.region
        or series.metric_name != spec.metric_name
        or series.unit != spec.unit
        or series.period_seconds != HOURLY_PERIOD_SECONDS
    ):
        return "Unexpected resource, region, metric, unit or sampling period."
    if not {"unit", "period_seconds"} <= series.model_fields_set:
        return "Metric unit or sampling period was not supplied."
    if series.collection_complete is not True or series.collection_issue:
        return series.collection_issue or "CloudWatch collection completeness is unverified."
    anchor = _to_utc(observation_time).replace(minute=0, second=0, microsecond=0)
    start = series.requested_start
    if (
        not isinstance(start, datetime)
        or start.utcoffset() is None
        or series.requested_end != anchor
    ):
        return "Missing, stale or future observation window."
    duration = anchor - start
    if duration < timedelta(days=7) or duration.seconds or duration.microseconds:
        return "At least seven complete days of hourly observations are required."
    if lookback_days is not None and duration != timedelta(days=lookback_days):
        return "Telemetry does not cover the requested lookback."
    if len(series.values) != duration.days * 24 or len(series.timestamps) != len(series.values):
        return "Incomplete hourly coverage of the requested window."
    for index, (timestamp, value) in enumerate(zip(series.timestamps, series.values, strict=True)):
        if timestamp != start + timedelta(hours=index):
            return "Missing, duplicate, displaced or out-of-order UTC hour."
        if type(value) not in (int, float) or not 0 <= value <= 2**53:
            return "Invalid or non-finite metric value."
        if spec.unit == "Percent" and value > 100:
            return "CPU utilization exceeds 100%."
        if spec.unit in {"Count", "Bytes"} and value % 1:
            return "Expected a nonnegative, exactly representable integer count."
    return None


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
        days = self.settings.lookback_days if lookback_days is None else lookback_days
        anchor = _to_utc(end_time or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0)
        start_time = anchor - timedelta(days=days)

        # Inventory and persistence currently identify resources by ID alone.
        # Do not cross regions or reuse a disk cache without a verified account.
        counts = Counter(f.resource_id for f in findings)
        by_region: dict[str, list[ResourceFinding]] = defaultdict(list)
        for finding in findings:
            if finding.resource_type in _METRIC_SPECS and counts[finding.resource_id] == 1:
                by_region[finding.region].append(finding)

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
        regional_maps = await gather_scoped(*tasks)

        merged: dict[str, MetricSeries] = {}
        for region_map in regional_maps:
            merged.update(region_map)
        return merged

    def _fetch_region_metrics(
        self,
        region: str,
        findings: Sequence[ResourceFinding],
        start_time: datetime,
        end_time: datetime,
    ) -> dict[str, MetricSeries]:
        try:
            client = create_boto_client("cloudwatch", region)
        except (BotoCoreError, ClientError, OSError):
            logger.warning("CloudWatch unavailable in %s", region)
            return {}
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
                        "Unit": spec.unit,
                    },
                    "ReturnData": True,
                }
            )

        points: dict[str, dict[datetime, float]] = defaultdict(dict)
        issues: dict[str, str] = {}
        seen_ids: set[str] = set()
        tokens: set[str] = set()
        next_token: str | None = None
        batch_issue = None
        try:
            while True:
                if len(tokens) >= MAX_PAGES:
                    batch_issue = "CloudWatch page limit reached. Choose a shorter window."
                    break
                request: dict[str, Any] = {
                    "MetricDataQueries": queries,
                    "StartTime": start_time,
                    "EndTime": end_time,
                    "ScanBy": "TimestampAscending",
                }
                if next_token:
                    request["NextToken"] = next_token
                response = client.get_metric_data(**request)  # type: ignore[attr-defined]
                results = response["MetricDataResults"]
                if not isinstance(results, list) or not results or response.get("Messages"):
                    batch_issue = "Empty, malformed or incomplete CloudWatch page."
                    break
                page_ids: set[str] = set()
                progress = False
                for result in results:
                    qid = result.get("Id")
                    if qid not in id_to_finding or qid in page_ids:
                        batch_issue = "Missing, unexpected or repeated CloudWatch query ID."
                        continue
                    seen_ids.add(qid)
                    page_ids.add(qid)
                    status = result.get("StatusCode")
                    if status != "Complete" or result.get("Messages"):
                        issues[qid] = "CloudWatch result was partial or unsuccessful."
                    timestamps, values = result.get("Timestamps"), result.get("Values")
                    if (
                        not isinstance(timestamps, list)
                        or not isinstance(values, list)
                        or len(timestamps) != len(values)
                    ):
                        issues[qid] = "Missing or misaligned CloudWatch timestamps and values."
                        continue
                    samples = points[qid]
                    for ts, value in zip(timestamps, values, strict=True):
                        if (
                            not isinstance(ts, datetime)
                            or ts.utcoffset() is None
                            or type(value) not in (int, float)
                            or abs(value) > 2**53
                            or not math.isfinite(value)
                        ):
                            issues[qid] = "Invalid CloudWatch timestamp or measurement."
                            continue
                        ts = _to_utc(ts)
                        if samples and ts <= next(reversed(samples)):
                            issues[qid] = "Duplicate or out-of-order CloudWatch observations."
                        if (
                            not start_time <= ts < end_time
                            or ts.minute
                            or ts.second
                            or ts.microsecond
                        ):
                            issues[qid] = "Unexpected CloudWatch observation time."
                            continue
                        if ts not in samples:
                            samples[ts] = float(value)
                            progress = True
                next_token = response.get("NextToken")
                if next_token is None:
                    break
                if (
                    not progress
                    or not isinstance(next_token, str)
                    or not next_token.strip()
                    or next_token in tokens
                ):
                    batch_issue = "Invalid CloudWatch pagination token."
                    break
                tokens.add(next_token)
        except (BotoCoreError, ClientError, OSError) as exc:
            logger.warning("CloudWatch GetMetricData failed in %s: %s", region, type(exc).__name__)
            batch_issue = "CloudWatch request failed or pagination was interrupted."
        except (KeyError, TypeError, AttributeError, OverflowError, ValueError):
            batch_issue = "Malformed CloudWatch response."

        aligned = {}
        for qid, (finding, spec) in id_to_finding.items():
            samples = points[qid]
            issue = batch_issue or issues.get(qid)
            if not issue and qid not in seen_ids:
                issue = "Missing CloudWatch result ID."
            if not issue and (
                not samples
                or len(samples) * timedelta(hours=1) != end_time - start_time
                or any(ts != start_time + timedelta(hours=i) for i, ts in enumerate(samples))
            ):
                issue = "CloudWatch returned incomplete hourly coverage."
            aligned[finding.resource_id] = MetricSeries(
                resource_id=finding.resource_id,
                region=region,
                metric_name=spec.metric_name,
                unit=spec.unit,
                period_seconds=HOURLY_PERIOD_SECONDS,
                requested_start=start_time,
                requested_end=end_time,
                collection_complete=issue is None,
                collection_issue=issue,
                timestamps=list(samples),
                values=list(samples.values()),
            )
        return aligned
