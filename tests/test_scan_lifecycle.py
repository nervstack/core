"""Check task and worker lifetimes inside the process-wide demo boundary."""

from __future__ import annotations

import asyncio
from pathlib import Path
from threading import Event
from unittest.mock import Mock

import pytest
from botocore.httpsession import URLLib3Session

from nervstack import cli
from nervstack.aws_runtime import (
    AWSExecutionPool,
    AWSReadOnlyViolation,
    AWSScanInProgress,
    exclusive_aws_access,
)
from nervstack.config import Settings
from nervstack.demo import SAMPLE_INFRA, seed_moto
from nervstack.providers import aws as aws_provider
from nervstack.scanners import ec2_ebs, network_s3
from nervstack.scanners.base import AsyncScanRunner
from nervstack.schemas import ResourceFinding, ResourceType


@pytest.mark.parametrize("stop", ["outer", "network", "regional", "cancel"])
async def test_demo_joins_siblings_before_restoring_aws(
    stop: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep a nested coroutine in async cleanup and a real worker in flight."""
    settings = Settings(demo_mode=True, data_dir=tmp_path, aws_regions=["us-east-1"])
    transport = Mock(side_effect=AssertionError("Unexpected SDK transport"))
    monkeypatch.setattr(URLLib3Session, "send", transport)
    monkeypatch.setattr(seed_moto, "_seed_aws_resources", Mock())
    monkeypatch.setattr(network_s3, "create_boto_client", Mock())
    loop = asyncio.get_running_loop()
    worker_started = asyncio.Event()
    release_worker = Event()
    worker_finished = Event()
    pending = asyncio.Event()
    cleaning = asyncio.Event()
    finish_cleanup = asyncio.Event()
    cleaned = asyncio.Event()
    siblings = []
    violation = AWSReadOnlyViolation("ec2", "StopInstances")

    def worker():
        loop.call_soon_threadsafe(worker_started.set)
        if release_worker.wait(timeout=5) and URLLib3Session.send is seed_moto._block_demo_send:
            worker_finished.set()
        return []

    async def run_worker(self):
        siblings.append(asyncio.current_task())
        return await self.runner.run_blocking(worker)

    async def fail_or_wait(location):
        await worker_started.wait()
        await pending.wait()
        if stop == location:
            raise violation
        return []

    async def inventory(self):
        return await fail_or_wait("outer")

    original_run = AsyncScanRunner.run_blocking

    async def run(self, fn, *args):
        if fn is worker:
            return await original_run(self, fn)
        if fn.__func__ is aws_provider.NetworkS3Scanner._fetch_s3_multipart_waste:
            return await fail_or_wait("network")
        if fn.__func__ is aws_provider.NetworkS3Scanner._fetch_nat_gateways:
            return await fail_or_wait("regional")
        siblings.append(asyncio.current_task())
        pending.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaning.set()
            await finish_cleanup.wait()
            cleaned.set()

    original_shutdown = AsyncScanRunner.shutdown

    def shutdown(self):
        release_worker.set()
        original_shutdown(self)

    monkeypatch.setattr(AsyncScanRunner, "shutdown", shutdown)
    monkeypatch.setattr(aws_provider.EC2EBSScanner, "scan_all_regions", inventory)
    monkeypatch.setattr(aws_provider.RDSScanner, "scan_all_regions", run_worker)
    monkeypatch.setattr(AsyncScanRunner, "run_blocking", run)
    scan = asyncio.create_task(cli._execute_scan(settings, SAMPLE_INFRA))
    cleanup = asyncio.create_task(cleaning.wait())
    try:
        async with asyncio.timeout(5):
            await worker_started.wait()
            await pending.wait()
            if stop == "cancel":
                scan.cancel()
            # An early return must fail immediately, even if cleanup never started.
            await asyncio.wait([cleanup, scan], return_when=asyncio.FIRST_COMPLETED)
            assert not scan.done()
            assert URLLib3Session.send is seed_moto._block_demo_send
            with pytest.raises(AWSScanInProgress), exclusive_aws_access():
                pytest.fail("AWS lock released during cleanup")
            finish_cleanup.set()
            if stop == "cancel":
                with pytest.raises(asyncio.CancelledError):
                    await scan
            else:
                with pytest.raises(AWSReadOnlyViolation) as error:
                    await scan
                assert error.value is violation
            assert all(task.done() for task in siblings)
            assert cleaned.is_set() and worker_finished.is_set()
            assert URLLib3Session.send is transport
            transport.assert_not_called()
            with exclusive_aws_access():
                pass
    finally:
        release_worker.set()
        finish_cleanup.set()
        for task in [scan, cleanup, *siblings]:
            task.cancel()
        await asyncio.gather(scan, cleanup, *siblings, return_exceptions=True)


@pytest.mark.parametrize("pool_type", [AsyncScanRunner, AWSExecutionPool])
async def test_cancelled_region_is_not_a_partial_result(pool_type) -> None:
    async def cancelled():
        raise asyncio.CancelledError

    runner = pool_type()
    try:
        with pytest.raises(asyncio.CancelledError):
            await runner.gather_tolerant([("region", cancelled())])
        assert not runner.warnings
    finally:
        runner.shutdown()


async def test_concurrent_ec2_failure_cannot_hide_policy_denial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The first ordinary regional error would otherwise become a warning."""
    monkeypatch.setattr(ec2_ebs, "create_boto_client", Mock())
    scanner = aws_provider.EC2EBSScanner(settings=Settings(demo_mode=True))

    async def fetch(fn, *args):
        if fn == scanner._fetch_running_instances:
            raise RuntimeError("regional error")
        if fn == scanner._fetch_gp2_volumes:
            raise AWSReadOnlyViolation("ec2", "DeleteVolume")
        return []

    monkeypatch.setattr(scanner.runner, "run_blocking", fetch)
    try:
        with pytest.raises(AWSReadOnlyViolation, match="ec2:DeleteVolume"):
            await scanner.scan_all_regions(["us-east-1"])
        assert not scanner.runner.warnings
    finally:
        scanner.runner.shutdown()


@pytest.mark.parametrize("failure", [RuntimeError, asyncio.CancelledError])
async def test_cloudwatch_joins_other_regions_on_failure(
    failure, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetcher = aws_provider.CloudWatchMetricsFetcher(settings=Settings(demo_mode=True))
    findings = [
        ResourceFinding(
            resource_id=f"i-{region}",
            resource_type=ResourceType.EC2_INSTANCE,
            region=region,
            monthly_cost_usd=0,
            estimated_monthly_savings_usd=0,
        )
        for region in ("us-east-1", "us-west-2")
    ]
    started = asyncio.Event()
    stopped = asyncio.Event()
    release = asyncio.Event()

    async def query(fn, region, *args):
        if region == "us-east-1":
            await started.wait()
            raise failure()
        started.set()
        try:
            await release.wait()
        finally:
            stopped.set()

    monkeypatch.setattr(fetcher.runner, "run_blocking", query)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(failure):
                await fetcher.fetch_for_findings(findings)
            assert stopped.is_set()
    finally:
        release.set()
        fetcher.runner.shutdown()


@pytest.mark.parametrize("pool_type", [AsyncScanRunner, AWSExecutionPool])
async def test_cancelled_worker_late_denial_is_fatal(pool_type):
    runner = pool_type(max_workers=1)
    started = asyncio.Event()
    loop = asyncio.get_running_loop()
    release = Event()

    def worker():
        loop.call_soon_threadsafe(started.set)
        release.wait(timeout=5)
        raise AWSReadOnlyViolation("ec2", "Unlisted")

    task = asyncio.create_task(runner.run(worker))
    try:
        await asyncio.wait_for(started.wait(), 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        release.set()
        with pytest.raises(AWSReadOnlyViolation, match="Unlisted"):
            runner.shutdown()


async def test_regional_failure_redacts_provider_details():
    async def unavailable():
        raise RuntimeError("private detail")

    runner = AsyncScanRunner()
    try:
        assert await runner.gather_tolerant([("region", unavailable())]) == []
        assert runner.warnings[0].code == "RuntimeError"
        assert "private detail" not in repr(runner.warnings)
    finally:
        runner.shutdown()
