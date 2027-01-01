"""Batched async CloudWatch telemetry fetcher using GetMetricData."""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from nervstack.aws_runtime import MAX_PAGES, AuthenticationError, ProviderError, provider_error
from nervstack.config import Settings, get_settings
from nervstack.scanners.base import AsyncScanRunner, create_boto_client, gather_scoped
from nervstack.schemas import MetricSeries, ResourceFinding
from nervstack.telemetry import (
    COMPLETED_LIMITATIONS,
    MetricMap,
    Reason,
    encode_issue,
    metric_specs,
    utc,
    valid_value,
)
from nervstack.telemetry import HOURLY_PERIOD_SECONDS as HOURLY_PERIOD_SECONDS
from nervstack.telemetry import MetricSpec as MetricSpec
from nervstack.telemetry import metric_spec as metric_spec
from nervstack.telemetry import telemetry_issue as telemetry_issue

logger = logging.getLogger(__name__)

T = TypeVar("T")

GET_METRIC_DATA_MAX_QUERIES = 500
PAGE_POINTS = 100_800
MAX_PLANNED_POINTS = 2_000_000
Query = tuple[ResourceFinding, MetricSpec]


def _merge(target: MetricMap, additions: MetricMap) -> None:
    for key, group in additions.items():
        existing = target.setdefault(key, {})
        if existing.keys() & group.keys():
            raise ProviderError("Conflicting CloudWatch metric associations.")
        existing.update(group)


def _chunked(items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    """Yield fixed-size slices of a sequence."""
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _to_utc(ts: datetime) -> datetime:
    result = utc(ts)
    if result is None:
        raise ValueError("Expected an aware observation time.")
    return result


def _failure(exc: Exception, paged: bool = False) -> Reason:
    error = provider_error(exc)
    if isinstance(error, AuthenticationError):
        raise error from None
    if isinstance(exc, ClientError) and exc.response.get("Error", {}).get("Code") in (
        "AccessDenied",
        "AccessDeniedException",
        "Forbidden",
        "UnauthorizedOperation",
    ):
        return Reason.DENIED
    return Reason.PAGE if paged else Reason.REQUEST


class CloudWatchMetricsFetcher:
    """Fetch hourly CloudWatch series within the query and datapoint limits per region."""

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
    ) -> MetricMap:
        """Plan every regional query before scheduling work. Never use the disk cache."""
        days = self.settings.lookback_days if lookback_days is None else lookback_days
        if type(days) is not int or not 1 <= days <= 90:
            raise ProviderError("Unsupported CloudWatch observation window.")
        anchor = _to_utc(end_time or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0)
        start_time = anchor - timedelta(days=days)
        count = sum(len(metric_specs(f.resource_type)) for f in findings)
        if count * days * 24 > MAX_PLANNED_POINTS:
            raise ProviderError(
                "CloudWatch plan exceeds 2,000,000 hourly points. Select fewer regions "
                "or a shorter supported observation window."
            )
        by_region: dict[str, list[Query]] = defaultdict(list)
        seen = set()
        for finding in findings:
            if finding.resource_id in seen or finding.cloud_provider != "aws":
                raise ProviderError("Ambiguous CloudWatch resource identity.")
            seen.add(finding.resource_id)
            for spec in metric_specs(finding.resource_type):
                by_region[finding.region].append((finding, spec))

        tasks = []
        offset = 0
        for region, queries in by_region.items():
            tasks.append(
                self.runner.run_blocking(
                    self._fetch_region_metrics, region, queries, start_time, anchor, offset
                )
            )
            offset += len(queries)
        merged: MetricMap = {}
        for regional in await gather_scoped(*tasks):
            _merge(merged, regional)
        return merged

    def _fetch_region_metrics(
        self,
        region: str,
        queries: Sequence[Query],
        start_time: datetime,
        end_time: datetime,
        offset: int,
    ) -> MetricMap:
        results: MetricMap = {}
        try:
            client = create_boto_client("cloudwatch", region)
        except (BotoCoreError, ClientError, OSError) as exc:
            reason = _failure(exc)
            logger.warning("CloudWatch unavailable in %s", region)
            for finding, spec in queries:
                series = MetricSeries(
                    resource_id=finding.resource_id,
                    region=region,
                    metric_name=spec.metric_name,
                    unit=spec.unit,
                    period_seconds=spec.period_seconds,
                    requested_start=start_time,
                    requested_end=end_time,
                    collection_complete=False,
                    collection_issue=encode_issue(reason, 0),
                )
                _merge(results, {finding.resource_id: {spec.metric_name: series}})
            return results

        hours = (end_time - start_time) // timedelta(hours=1)
        size = min(GET_METRIC_DATA_MAX_QUERIES, PAGE_POINTS // hours)
        for batch in _chunked(queries, size):
            _merge(
                results, self._execute_batch(client, region, batch, start_time, end_time, offset)
            )
            offset += len(batch)
        return results

    def _execute_batch(
        self,
        client: BaseClient,
        region: str,
        batch: Sequence[Query],
        start_time: datetime,
        end_time: datetime,
        offset: int = 0,
    ) -> MetricMap:
        queries: list[dict[str, Any]] = []
        id_to_finding: dict[str, tuple[ResourceFinding, MetricSpec]] = {}

        hours = (end_time - start_time) // timedelta(hours=1)
        if len(batch) > GET_METRIC_DATA_MAX_QUERIES or len(batch) * hours > PAGE_POINTS:
            raise ProviderError("CloudWatch query batch exceeds its planned limits.")
        for idx, (finding, spec) in enumerate(batch, offset):
            if (
                finding.cloud_provider != "aws"
                or finding.region != region
                or spec not in metric_specs(finding.resource_type)
            ):
                raise ProviderError("Unexpected CloudWatch query scope or specification.")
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
                        "Period": spec.period_seconds,
                        "Stat": spec.stat,
                        "Unit": spec.unit,
                    },
                    "ReturnData": True,
                }
            )

        points: dict[str, dict[datetime, float]] = defaultdict(dict)
        issues: dict[str, Reason] = {}
        received: Counter[str] = Counter()
        seen_ids: set[str] = set()
        incomplete: set[str] = set()
        failures: dict[str, Reason] = {}
        tokens: set[str] = set()
        next_token: str | None = None
        batch_issue = None
        try:
            while True:
                if len(tokens) >= MAX_PAGES:
                    batch_issue = Reason.PAGE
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
                if not isinstance(results, list) or not results:
                    batch_issue = Reason.RESPONSE
                    break
                if response.get("Messages"):
                    batch_issue = Reason.RESPONSE
                page_ids: set[str] = set()
                progress = False
                for result in results:
                    if not isinstance(result, dict):
                        batch_issue = Reason.RESPONSE
                        continue
                    qid = result.get("Id")
                    if not isinstance(qid, str) or qid not in id_to_finding:
                        batch_issue = Reason.QUERY
                        continue
                    if qid in page_ids:
                        issues[qid] = Reason.QUERY
                    seen_ids.add(qid)
                    page_ids.add(qid)
                    status = result.get("StatusCode")
                    if status != "Complete" or result.get("Messages"):
                        incomplete.add(qid)
                    if status == "Forbidden":
                        failures[qid] = Reason.DENIED
                    elif status == "InternalError":
                        failures[qid] = Reason.REQUEST
                    elif status not in ("Complete", "PartialData"):
                        issues[qid] = Reason.RESPONSE
                    elif status == "PartialData" or result.get("Messages"):
                        issues.setdefault(qid, Reason.PARTIAL)
                    timestamps, values = result.get("Timestamps"), result.get("Values")
                    if isinstance(values, list):
                        received[qid] += len(values)
                    if (
                        not isinstance(timestamps, list)
                        or not isinstance(values, list)
                        or len(timestamps) != len(values)
                    ):
                        issues[qid] = Reason.RESPONSE
                        continue
                    spec = id_to_finding[qid][1]
                    samples = points[qid]
                    for ts, value in zip(timestamps, values, strict=True):
                        ts = utc(ts)
                        if ts is None:
                            issues[qid] = Reason.TIME
                            continue
                        if not valid_value(value, spec.unit):
                            issues[qid] = Reason.SAMPLE
                            # Keep exactly representable finite observations for investigation.
                            if type(value) not in (int, float) or not -(2**53) <= value <= 2**53:
                                continue
                        if ts in samples or (samples and ts <= next(reversed(samples))):
                            issues[qid] = Reason.TIME
                        if (
                            not start_time <= ts < end_time
                            or ts.minute
                            or ts.second
                            or ts.microsecond
                        ):
                            issues[qid] = Reason.TIME
                            continue
                        if ts not in samples:
                            samples[ts] = float(value)
                            progress = True
                        elif not valid_value(samples[ts], spec.unit) and valid_value(
                            value, spec.unit
                        ):
                            # One storage key per instant. Keep the valid point but block ML.
                            samples[ts] = float(value)
                next_token = response.get("NextToken")
                if next_token is None:
                    break
                if (
                    not progress
                    or not isinstance(next_token, str)
                    or len(next_token) > 8192
                    or not next_token.strip()
                    or next_token in tokens
                ):
                    batch_issue = Reason.PAGE
                    break
                tokens.add(next_token)
        except (BotoCoreError, ClientError, OSError) as exc:
            logger.warning("CloudWatch GetMetricData failed in %s: %s", region, type(exc).__name__)
            batch_issue = _failure(exc, bool(tokens))
        except (KeyError, TypeError, AttributeError, OverflowError, ValueError):
            batch_issue = Reason.RESPONSE

        aligned: MetricMap = {}
        for qid, (finding, spec) in id_to_finding.items():
            samples = points[qid]
            issue = failures.get(qid) or batch_issue or issues.get(qid)
            if not issue and qid not in seen_ids:
                issue = Reason.QUERY
            if not issue and len(samples) * timedelta(hours=1) != end_time - start_time:
                issue = Reason.GAPS if samples else Reason.EMPTY
            series = MetricSeries(
                resource_id=finding.resource_id,
                region=region,
                metric_name=spec.metric_name,
                unit=spec.unit,
                period_seconds=spec.period_seconds,
                requested_start=start_time,
                requested_end=end_time,
                collection_complete=issue is None,
                collection_issue=encode_issue(
                    issue,
                    received[qid],
                    qid not in incomplete and issue in COMPLETED_LIMITATIONS,
                )
                if issue
                else None,
                timestamps=list(samples),
                values=list(samples.values()),
            )
            _merge(aligned, {finding.resource_id: {spec.metric_name: series}})
        return aligned
