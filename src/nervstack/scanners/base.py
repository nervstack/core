"""Async concurrency runner, 3-tier cached pricing catalog, and scanner base class."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Coroutine, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from typing import Any, ParamSpec, TypeVar

from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from nervstack import aws_runtime
from nervstack.aws_runtime import AWSReadOnlyViolation, ScanWarning
from nervstack.config import Settings, get_settings
from nervstack.paths import PathError, atomic_file, directory, read_text, regular_file, writable
from nervstack.schemas import ResourceFinding, ResourceType

logger = logging.getLogger(__name__)

P = ParamSpec("P")
T = TypeVar("T")

DEFAULT_CONNECT_TIMEOUT_SECONDS = 5
DEFAULT_READ_TIMEOUT_SECONDS = 30
DEFAULT_MAX_RETRY_ATTEMPTS = 5
HOURS_PER_MONTH = 730
PRICING_CACHE_TTL_SECONDS = 7 * 24 * 3600
PRICING_API_REGION = "us-east-1"

# Tier 3 fallback hourly rates (USD) used when offline, in demo mode, or on cache miss
_HOURLY_INSTANCE_RATES_USD: dict[str, float] = {
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "m5.large": 0.096,
    "m5.xlarge": 0.192,
    "m5.2xlarge": 0.384,
    "m5.4xlarge": 0.768,
    "c5.large": 0.085,
    "c5.xlarge": 0.17,
    "c5.2xlarge": 0.34,
    "r5.large": 0.126,
    "r5.xlarge": 0.252,
    "db.t3.micro": 0.017,
    "db.t3.medium": 0.068,
    "db.m5.large": 0.171,
    "db.r5.large": 0.24,
    "db.r5.xlarge": 0.48,
}

# Size-suffix multipliers so unseen instance families never fail or report $0
_SIZE_FALLBACK_HOURLY_USD: dict[str, float] = {
    "nano": 0.005,
    "micro": 0.012,
    "small": 0.024,
    "medium": 0.048,
    "large": 0.096,
    "xlarge": 0.192,
    "2xlarge": 0.384,
    "4xlarge": 0.768,
    "8xlarge": 1.536,
    "12xlarge": 2.304,
    "16xlarge": 3.072,
}

_EBS_GB_MONTHLY_USD: dict[str, float] = {
    "gp3": 0.08,
    "gp2": 0.10,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}


def create_boto_client(service_name: str, region: str) -> BaseClient:
    """Preserve scanner timeouts and retry settings on the guarded client."""
    boto_config = Config(
        region_name=region,
        connect_timeout=DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout=DEFAULT_READ_TIMEOUT_SECONDS,
        retries={
            "max_attempts": DEFAULT_MAX_RETRY_ATTEMPTS,
            "mode": "adaptive",
        },
    )
    return aws_runtime.create_boto_client(service_name, region_name=region, config=boto_config)


def paginate_sync(
    client: BaseClient,
    operation_name: str,
    result_key: str,
    *,
    require_complete: bool = False,
    **kwargs: Any,
) -> Iterator[dict[str, Any]]:
    """Yield every item across all pages of a boto3 list/describe API call."""
    if client.can_paginate(operation_name):
        pages = client.get_paginator(operation_name).paginate(**kwargs)
    else:
        pages = [getattr(client, operation_name)(**kwargs)]
    incomplete = True
    for page in pages:
        items = page.get(result_key)
        if require_complete:
            if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
                raise ValueError("Missing or malformed inventory list.")
            incomplete = any(
                page.get(k) for k in ("NextMarker", "NextToken", "ContinuationToken", "IsTruncated")
            )
        yield from items or []
    if require_complete and incomplete:
        raise ValueError("Inventory pagination ended prematurely.")


def _fallback_hourly_rate(resource_type: ResourceType, tier: str) -> float:
    """Compute a deterministic baseline hourly rate when live pricing is unavailable."""
    normalized = tier.strip().lower()
    if normalized in _HOURLY_INSTANCE_RATES_USD:
        return _HOURLY_INSTANCE_RATES_USD[normalized]

    size_suffix = normalized.rsplit(".", maxsplit=1)[-1] if "." in normalized else ""
    base_hourly = _SIZE_FALLBACK_HOURLY_USD.get(size_suffix, 0.10)
    multiplier = 1.6 if resource_type == ResourceType.RDS_INSTANCE else 1.0
    return round(base_hourly * multiplier, 4)


def _extract_ondemand_usd(price_list: list[str]) -> float | None:
    """Parse the lowest positive On-Demand USD hourly rate from AWS GetProducts JSON."""
    candidates: list[float] = []
    for raw_item in price_list:
        product = json.loads(raw_item)
        ondemand_terms = product.get("terms", {}).get("OnDemand", {})
        for term in ondemand_terms.values():
            for dimension in term.get("priceDimensions", {}).values():
                usd_str = dimension.get("pricePerUnit", {}).get("USD")
                unit = dimension.get("unit", "")
                if usd_str and unit in ("Hrs", "Hour"):
                    rate = float(usd_str)
                    if rate > 0.0:
                        candidates.append(rate)
    return min(candidates) if candidates else None


class PricingCatalog:
    """Three-tier AWS rate resolver: disk TTL cache -> live Pricing API -> fallback."""

    def __init__(
        self,
        cache_path: Path | None = None,
        ttl_seconds: int = PRICING_CACHE_TTL_SECONDS,
        enable_live_api: bool = True,
        use_disk_cache: bool = True,
    ) -> None:
        self._cache_path = cache_path or (get_settings().data_dir / "pricing_cache.json")
        self._cache_lock = Lock()
        self._ttl_seconds = ttl_seconds
        self._enable_live_api = enable_live_api
        self._use_disk_cache = use_disk_cache
        self._memory_cache: dict[str, dict[str, float]] = (
            self._load_disk_cache() if use_disk_cache else {}
        )

    def _load_disk_cache(self) -> dict[str, dict[str, float]]:
        directory(self._cache_path.parent, private=True)
        self._cache_path = regular_file(writable(self._cache_path))
        if not self._cache_path.exists():
            return {}
        try:
            raw = json.loads(read_text(self._cache_path, 8 * 1024 * 1024))
            if not isinstance(raw, dict) or any(
                not isinstance(item, dict)
                or any(
                    type(item.get(k)) not in (int, float)
                    or not math.isfinite(item[k])
                    or item[k] < 0
                    for k in ("hourly_usd", "fetched_at")
                )
                for item in raw.values()
            ):
                raise PathError("Invalid pricing cache.")
            return raw
        except (ValueError, RecursionError, OverflowError) as exc:
            raise PathError("Cannot read the pricing cache.") from exc

    def _persist_disk_cache(self) -> None:
        try:
            directory(self._cache_path.parent, private=True)
            with atomic_file(self._cache_path) as stream:
                stream.write(json.dumps(self._memory_cache, allow_nan=False).encode())
        except (OSError, ValueError) as exc:
            raise PathError("Cannot save the pricing cache.") from exc

    def _fetch_live_hourly_rate(
        self,
        resource_type: ResourceType,
        region: str,
        tier: str,
    ) -> float | None:
        if resource_type == ResourceType.EC2_INSTANCE:
            service_code = "AmazonEC2"
            filters = [
                {"Type": "TERM_MATCH", "Field": "regionCode", "Value": region},
                {"Type": "TERM_MATCH", "Field": "instanceType", "Value": tier},
                {"Type": "TERM_MATCH", "Field": "operatingSystem", "Value": "Linux"},
                {"Type": "TERM_MATCH", "Field": "tenancy", "Value": "Shared"},
                {"Type": "TERM_MATCH", "Field": "preInstalledSw", "Value": "NA"},
                {"Type": "TERM_MATCH", "Field": "capacitystatus", "Value": "Used"},
            ]
        elif resource_type == ResourceType.RDS_INSTANCE:
            service_code = "AmazonRDS"
            filters = [
                {"Type": "TERM_MATCH", "Field": "regionCode", "Value": region},
                {"Type": "TERM_MATCH", "Field": "instanceType", "Value": tier},
                {"Type": "TERM_MATCH", "Field": "databaseEngine", "Value": "PostgreSQL"},
                {"Type": "TERM_MATCH", "Field": "deploymentOption", "Value": "Single-AZ"},
            ]
        else:
            return None

        try:
            client = create_boto_client("pricing", PRICING_API_REGION)
            response = client.get_products(  # type: ignore[attr-defined]
                ServiceCode=service_code,
                Filters=filters,
                FormatVersion="aws_v1",
                MaxResults=10,
            )
            return _extract_ondemand_usd(response.get("PriceList", []))
        except (BotoCoreError, ClientError, OSError, ValueError) as exc:
            logger.debug("Live pricing lookup skipped for %s/%s: %s", region, tier, exc)
            return None

    def get_hourly_rate(
        self,
        resource_type: ResourceType,
        region: str,
        tier: str,
    ) -> float:
        """Resolve hourly USD rate using memory/disk TTL cache, live API, or fallback."""
        normalized_tier = tier.strip().lower()
        cache_key = f"{resource_type.value}:{region}:{normalized_tier}"
        now = time.time()

        cached = self._memory_cache.get(cache_key)
        if cached and (now - cached.get("fetched_at", 0.0)) < self._ttl_seconds:
            return float(cached["hourly_usd"])

        live_rate: float | None = None
        if self._enable_live_api and normalized_tier:
            live_rate = self._fetch_live_hourly_rate(resource_type, region, normalized_tier)

        resolved = (
            live_rate
            if live_rate is not None
            else _fallback_hourly_rate(resource_type, normalized_tier)
        )
        with self._cache_lock:
            self._memory_cache[cache_key] = {"hourly_usd": resolved, "fetched_at": now}
            if self._use_disk_cache:
                self._persist_disk_cache()
        return resolved

    def estimate_monthly_cost(
        self,
        resource_type: ResourceType,
        region: str = "us-east-1",
        instance_type_or_tier: str | None = None,
        size_gb: int | float = 0,
        volume_type: str = "gp3",
    ) -> float:
        """Calculate estimated monthly USD spend for any supported AWS resource."""
        if resource_type in (ResourceType.EC2_INSTANCE, ResourceType.RDS_INSTANCE):
            tier = instance_type_or_tier or ""
            hourly = self.get_hourly_rate(resource_type, region, tier)
            return round(hourly * HOURS_PER_MONTH, 2)

        if resource_type == ResourceType.EBS_VOLUME:
            gb_rate = _EBS_GB_MONTHLY_USD.get(volume_type.lower(), 0.08)
            return round(float(size_gb) * gb_rate, 2)

        if resource_type == ResourceType.EBS_SNAPSHOT:
            return round(float(size_gb) * 0.05, 2)

        if resource_type == ResourceType.NAT_GATEWAY:
            return round(0.045 * HOURS_PER_MONTH, 2)

        if resource_type == ResourceType.ELASTIC_IP:
            return round(0.005 * HOURS_PER_MONTH, 2)

        if resource_type == ResourceType.LOAD_BALANCER:
            return round(0.0225 * HOURS_PER_MONTH, 2)

        if resource_type == ResourceType.S3_BUCKET:
            return round(float(size_gb) * 0.023, 2)

        return 0.0


def extract_tags(raw_tags: list[dict[str, str]] | None) -> dict[str, str]:
    """Convert AWS [{'Key': k, 'Value': v}] tag lists into a clean dictionary."""
    if not raw_tags:
        return {}
    return {item["Key"]: item.get("Value", "") for item in raw_tags if "Key" in item}


async def gather_scoped(*coros: Coroutine[Any, Any, T]) -> list[T]:
    """Run scan siblings concurrently and join them before propagating failure."""
    tasks = [asyncio.create_task(coro) for coro in coros]
    try:
        return await asyncio.gather(*tasks)
    except BaseException as error:
        # Cancelling the parent gather already cancels its children. A second
        # cancel could interrupt a sibling's asynchronous cleanup.
        for task in tasks:
            if not task.done() and not task.cancelling():
                task.cancel()
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        # A concurrent regional failure must not turn a policy denial into a warning.
        if isinstance(error, Exception) and not isinstance(error, AWSReadOnlyViolation):
            for fatal in (AWSReadOnlyViolation, PathError):
                for outcome in outcomes:
                    if isinstance(outcome, fatal):
                        raise outcome from None
        raise


class AsyncScanRunner:
    """Bounded ThreadPoolExecutor + semaphore runner with partial-failure isolation."""

    def __init__(self, max_concurrency: int = 16, max_workers: int = 16) -> None:
        if max_concurrency < 1:
            msg = f"max_concurrency must be >= 1, got {max_concurrency}"
            raise ValueError(msg)
        self._max_concurrency = max_concurrency
        self._semaphore: asyncio.Semaphore | None = None
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, max_workers),
            thread_name_prefix="nervstack-aws",
        )
        self.warnings: list[ScanWarning] = []

    def _get_semaphore(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self._max_concurrency)
        return self._semaphore

    async def run_blocking(
        self,
        fn: Callable[P, T],
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> T:
        """Execute a synchronous boto3 function in a dedicated worker thread."""
        async with self._get_semaphore():
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(self._executor, lambda: fn(*args, **kwargs))

    async def gather_tolerant(
        self,
        labeled_coros: Sequence[tuple[str, Coroutine[Any, Any, list[T]]]],
    ) -> list[T]:
        """Run regional coroutines concurrently and record errors as non-fatal warnings."""
        if not labeled_coros:
            return []
        outcomes = await asyncio.gather(
            *(coro for _, coro in labeled_coros),
            return_exceptions=True,
        )
        merged: list[T] = []
        for (scope, _), outcome in zip(labeled_coros, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                if not isinstance(outcome, Exception) or isinstance(
                    outcome, (AWSReadOnlyViolation, PathError)
                ):
                    raise outcome
                code = (
                    str(outcome.response.get("Error", {}).get("Code", "ClientError"))
                    if isinstance(outcome, ClientError)
                    else type(outcome).__name__
                )
                self.warnings.append(ScanWarning(scope=scope, code=code, message=str(outcome)))
                continue
            merged.extend(outcome)
        return merged

    def shutdown(self) -> None:
        """Drain running calls before the demo restores the process AWS environment."""
        self._executor.shutdown(wait=True, cancel_futures=True)


class BaseScanner(ABC):
    """Abstract contract implemented by every regional AWS service scanner."""

    def __init__(
        self,
        runner: AsyncScanRunner | None = None,
        settings: Settings | None = None,
        pricing: PricingCatalog | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.runner = runner or AsyncScanRunner(max_concurrency=self.settings.max_concurrency)
        self.pricing = pricing or PricingCatalog(
            cache_path=self.settings.data_dir / "pricing_cache.json",
            enable_live_api=not self.settings.demo_mode,
            use_disk_cache=not self.settings.demo_mode,
        )

    @abstractmethod
    async def scan_region(self, region: str) -> list[ResourceFinding]:
        """Scan a single AWS region and return normalized ResourceFinding objects."""

    async def scan_all_regions(self, regions: list[str] | None = None) -> list[ResourceFinding]:
        """Concurrently scan all target regions and flatten the resulting findings."""
        target_regions = regions or self.settings.aws_regions
        labeled = [
            (f"{self.__class__.__name__}:{region}", self.scan_region(region))
            for region in target_regions
        ]
        return await self.runner.gather_tolerant(labeled)
