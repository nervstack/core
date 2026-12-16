"""Non-blocking AWS execution pool, adaptive retry config, and partial-failure isolation."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, TypeVar

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

T = TypeVar("T")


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
) -> Any:
    """Instantiate a boto3 client configured with adaptive retries and connection pooling."""
    sess = session or boto3.Session()
    cfg = config or build_boto_config()
    return sess.client(service_name, region_name=region_name, config=cfg)


class AWSExecutionPool:
    """Bounded ThreadPoolExecutor + asyncio.Semaphore for non-blocking boto3 calls."""

    def __init__(self, max_workers: int = 16, max_concurrency: int = 24) -> None:
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="cloudreaper-aws",
        )
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self.warnings: list[ScanWarning] = []

    async def run(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """Execute a synchronous boto3 callable off the event loop under bounded concurrency."""
        async with self._semaphore:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(self._executor, lambda: fn(*args, **kwargs))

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
                if isinstance(outcome, (KeyboardInterrupt, SystemExit)):
                    raise outcome
                if isinstance(outcome, ClientError):
                    code = str(outcome.response.get("Error", {}).get("Code", "ClientError"))
                elif isinstance(outcome, BotoCoreError):
                    code = type(outcome).__name__
                else:
                    code = type(outcome).__name__
                self.warnings.append(ScanWarning(scope=scope, code=code, message=str(outcome)))
                continue
            merged.extend(outcome)
        return merged

    def shutdown(self) -> None:
        """Release worker threads cleanly."""
        self._executor.shutdown(wait=False)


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
