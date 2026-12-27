"""Guarded AWS service clients, adaptive retries and bounded execution."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine, Iterator, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock
from types import MappingProxyType
from typing import Any, TypeVar

import boto3
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.model import OperationModel

from nervstack.paths import PathError

T = TypeVar("T")

# Boto3 service names and exact SDK operation names. IAM names can differ.
READ_ONLY_OPERATIONS = MappingProxyType(
    {
        "ec2": frozenset(
            {
                "DescribeInstances",
                "DescribeVolumes",
                "DescribeSnapshots",
                "DescribeAddresses",
                "DescribeNatGateways",
                "DescribeVpcEndpoints",
            }
        ),
        "rds": frozenset({"DescribeDBInstances"}),
        "elbv2": frozenset(
            {
                "DescribeLoadBalancers",
                "DescribeTargetGroups",
                "DescribeTargetHealth",
                "DescribeTags",
            }
        ),
        "s3": frozenset(
            {
                "ListBuckets",
                "GetBucketLocation",
                "GetBucketLifecycleConfiguration",
                "ListMultipartUploads",
                "ListParts",
            }
        ),
        "cloudwatch": frozenset({"GetMetricData"}),
        "pricing": frozenset({"GetProducts"}),
        "ce": frozenset({"GetSavingsPlansCoverage"}),
        "cost-optimization-hub": frozenset({"ListRecommendations"}),
        "sts": frozenset({"GetCallerIdentity"}),
    }
)


class AWSReadOnlyViolation(Exception):
    """A local policy failure, distinct from retryable SDK and remote IAM errors."""

    def __init__(self, service: str, operation: str) -> None:
        self.service = service
        self.operation = operation
        super().__init__(f"NervStack read-only policy blocked {service}:{operation}")


class AWSScanInProgress(Exception):
    """Overlapping scans could share process-wide Moto credentials and transport."""


_scan_lock = Lock()


@contextmanager
def exclusive_aws_access() -> Iterator[None]:
    """Keep CLI/API scans and identity checks out of each other's AWS environment."""
    if not _scan_lock.acquire(blocking=False):
        raise AWSScanInProgress("Another NervStack AWS scan or identity check is in progress")
    try:
        yield
    finally:
        _scan_lock.release()


@dataclass(frozen=True)
class ScanWarning:
    """Non-fatal warning emitted when a single AWS region or service call fails."""

    scope: str
    code: str
    message: str


def build_boto_config(
    max_attempts: int = 8,
    max_pool_connections: int = 32,
    connect_timeout: float = 5.0,
    read_timeout: float = 20.0,
) -> Config:
    """Create a botocore Config with adaptive retry mode for throttling resilience."""
    return Config(
        retries={"max_attempts": max_attempts, "mode": "adaptive"},
        max_pool_connections=max_pool_connections,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
    )


def create_boto_client(
    service_name: str,
    region_name: str | None = None,
    session: boto3.Session | None = None,
    config: Config | None = None,
) -> BaseClient:
    """Reject unknown services before credential lookup and guard every modeled call."""
    if service_name not in READ_ONLY_OPERATIONS:
        raise AWSReadOnlyViolation(service_name, "CreateClient")
    sess = session or boto3.DEFAULT_SESSION or boto3.Session()
    cfg = config or build_boto_config()
    client = sess.client(service_name, region_name=region_name, config=cfg)

    def enforce_read_only(model: OperationModel, **kwargs: Any) -> None:
        service = model.service_model.service_name
        if service != service_name or model.name not in READ_ONLY_OPERATIONS[service_name]:
            raise AWSReadOnlyViolation(service, model.name)

    # This client-local event precedes validation, Stubber, signing and the retry loop.
    # Paginators and waiters dispatch through the same modeled client operations.
    client.meta.events.register_first("provide-client-params", enforce_read_only)
    return client


class AWSExecutionPool:
    """Bounded ThreadPoolExecutor + asyncio.Semaphore for non-blocking boto3 calls."""

    def __init__(self, max_workers: int = 16, max_concurrency: int = 24) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be positive")
        self._cancelled: list[Future[Any]] = []
        self._executor = ThreadPoolExecutor(
            max_workers=min(max_workers, max_concurrency),
            thread_name_prefix="nervstack-aws",
        )
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self.warnings: list[ScanWarning] = []

    async def run(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """Execute a synchronous boto3 callable off the event loop under bounded concurrency."""
        async with self._semaphore:
            worker = self._executor.submit(fn, *args, **kwargs)
            try:
                return await asyncio.wrap_future(worker)
            except asyncio.CancelledError:
                # Cancelling an await cannot stop an already running SDK call.
                # Keep its result until shutdown so a late denial stays fatal.
                self._cancelled.append(worker)
                raise

    async def gather_tolerant(
        self,
        labeled_coros: Sequence[tuple[str, Coroutine[Any, Any, list[T]]]],
    ) -> list[T]:
        """Run regional coroutines concurrently, isolating partial AWS errors as warnings."""
        if not labeled_coros:
            return []

        results = await asyncio.gather(
            *(coro for _, coro in labeled_coros),
            return_exceptions=True,
        )
        merged: list[T] = []
        for (scope, _), outcome in zip(labeled_coros, results, strict=True):
            if isinstance(outcome, BaseException):
                if not isinstance(outcome, Exception) or isinstance(
                    outcome, (AWSReadOnlyViolation, PathError)
                ):
                    raise outcome
                if isinstance(outcome, ClientError):
                    code = str(outcome.response.get("Error", {}).get("Code", "ClientError"))
                else:
                    code = type(outcome).__name__
                self.warnings.append(
                    ScanWarning(scope=scope, code=code, message="Regional collection failed.")
                )
                continue
            merged.extend(outcome)
        return merged

    def shutdown(self) -> None:
        """Release worker threads cleanly."""
        self._executor.shutdown(wait=True, cancel_futures=True)
        cancelled, self._cancelled = self._cancelled, []
        for worker in cancelled:
            if not worker.cancelled() and isinstance(
                error := worker.exception(), (AWSReadOnlyViolation, PathError)
            ):
                raise error


def is_access_denied(exc: Exception) -> bool:
    """Return True if an exception represents an AWS IAM permission or opt-in denial."""
    if not isinstance(exc, ClientError):
        return False
    code = str(exc.response.get("Error", {}).get("Code", ""))
    return code in {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "OptInRequired",
    }
