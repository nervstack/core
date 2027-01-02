"""AWS collection and the checked handoff to the AWS workload detector."""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from pydantic import ValidationError

from nervstack import aws_runtime as runtime
from nervstack.config import Settings
from nervstack.dependencies import RESERVED_KEYS
from nervstack.providers import relationships
from nervstack.providers.base import Capability, CollectionError, collect
from nervstack.providers.contracts import (
    VERSION,
    Inventory,
    Issue,
    Observation,
    Resource,
    ResourceIdentity,
    Scope,
    Status,
    Telemetry,
)
from nervstack.scanners.base import AsyncScanRunner, PricingCatalog, gather_scoped
from nervstack.scanners.cloudwatch import (
    CloudWatchMetricsFetcher,
    metric_spec,
)
from nervstack.scanners.commitments import CommitmentAdvisor
from nervstack.scanners.ec2_ebs import EC2EBSScanner
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.scanners.rds import RDSScanner
from nervstack.schemas import MetricSeries, MLVerdict, ResourceFinding, ResourceType
from nervstack.telemetry import (
    QUALITY_KEY,
    SEASONAL_KEY,
    WORKLOAD_KEY,
    MetricMap,
    assess_workload,
    metric_specs,
    utc,
)

_active: ContextVar[Scope | None] = ContextVar("aws_collection_scope", default=None)
DEMO = Scope(provider="aws", namespace="aws", authority="demo", synthetic=True)


@contextmanager
def access(
    settings: Settings, started_at: datetime, profile: str | None, expected: runtime.Identity | None
) -> Iterator[Scope]:
    """Use the same operation for discovery, telemetry and commitment reads."""
    runtime.validate_regions(settings.aws_regions)
    with ExitStack() as stack:
        if settings.demo_mode:
            from nervstack.demo.seed_moto import synthetic_aws

            stack.enter_context(synthetic_aws(end_time=started_at))
            scope = DEMO
        else:
            identity = stack.enter_context(
                runtime.live_access(profile, settings.aws_regions[0], expected)
            )
            if not isinstance(identity, runtime.Identity) or not re.fullmatch(
                r"[0-9]{12}", identity.account
            ):
                raise runtime.AuthenticationError(
                    "AWS identity unavailable. Reconnect before scanning."
                )
            scope = Scope(
                provider="aws", namespace="aws", authority=identity.account, synthetic=False
            )
        token = _active.set(scope)
        try:
            yield scope
        finally:
            _active.reset(token)


def _require_access(scope: Scope, settings: Settings) -> None:
    if _active.get() is not scope or scope.synthetic != settings.demo_mode:
        raise runtime.ProviderError("AWS collection requires the active scan context.")


def _resource(finding: ResourceFinding, scope: Scope, regions: list[str]) -> Resource:
    bucket = finding.resource_type == ResourceType.S3_BUCKET
    region = finding.region
    if finding.cloud_provider != "aws" or (
        region not in regions and not (bucket and region == "unknown")
    ):
        raise CollectionError("Unexpected inventory source.")
    if finding.metadata.get("identity_conflict"):
        raise CollectionError("Ambiguous inventory identity.")
    if finding.estimated_monthly_savings_usd != 0:
        raise CollectionError("Inventory cannot authorize savings.")
    identity = ResourceIdentity(
        scope=scope,
        kind=finding.resource_type.value,
        location=None if bucket else region,
        native_id=finding.resource_id,
    )
    metadata = finding.metadata
    # ELB uses its ARN as the native ID. RDS exposes an additional ARN.
    arn = (
        finding.resource_id
        if finding.resource_type == ResourceType.LOAD_BALANCER
        else metadata.get("arn")
    )
    if arn is not None and not scope.synthetic:
        parts = arn.split(":", 5) if isinstance(arn, str) else []
        if (
            len(parts) != 6
            or parts[:2] != ["arn", scope.namespace]
            or parts[3:5] != [region, scope.authority]
            or not parts[5]
            or finding.resource_type == ResourceType.RDS_INSTANCE
            and (parts[2] != "rds" or parts[5] != "db:" + finding.resource_id)
        ):
            raise CollectionError("Inconsistent AWS resource ARN.")
    return Resource(
        identity=identity,
        source="aws.inventory",
        complete=region != "unknown"
        and metadata.get("inventory_complete") is not False
        and metadata.get("enumeration_complete") is not False,
        discovered_at=finding.discovered_at,
        name=finding.name,
        state=None if finding.state == "unknown" else finding.state,
        tier=finding.instance_type_or_tier,
        observed_location=region if bucket and region != "unknown" else None,
        tags=None if not finding.tags and metadata.get("tags_known") is False else finding.tags,
        attributes=metadata,
        monthly_cost_usd=finding.monthly_cost_usd,
    )


def _finding(item: Resource, regions: list[str]) -> ResourceFinding:
    identity = item.identity
    kind = ResourceType(identity.kind)
    bucket = kind == ResourceType.S3_BUCKET
    region = item.observed_location if bucket else identity.location
    if (
        item.source != "aws.inventory"
        or bucket != (identity.location is None)
        or (not bucket and item.observed_location is not None)
        or (region not in regions and not (bucket and region is None and not item.complete))
        or item.monthly_cost_usd is None
    ):
        raise CollectionError("Incompatible AWS inventory.")
    metadata = item.attributes.copy()
    for key in RESERVED_KEYS:
        metadata.pop(key, None)
    metadata.pop(QUALITY_KEY, None)
    metadata.pop(WORKLOAD_KEY, None)
    metadata.pop(SEASONAL_KEY, None)
    metadata.pop("seasonal_evidence", None)
    metadata.pop("telemetry", None)
    metadata.pop("telemetry_quality", None)
    metadata.pop("workload_evidence", None)
    flags = ("inventory_complete", "enumeration_complete")
    if any(key in metadata and metadata[key] is not item.complete for key in flags):
        raise CollectionError("Conflicting inventory completeness.")
    if not item.complete and not any(key in metadata for key in flags):
        key = "enumeration_complete" if bucket else "inventory_complete"
        metadata = {**metadata, key: False}
    return ResourceFinding(
        resource_id=identity.native_id,
        resource_type=kind,
        region=region or "unknown",
        name=item.name,
        state=item.state or "unknown",
        instance_type_or_tier=item.tier,
        tags=item.tags or {},
        metadata=metadata,
        monthly_cost_usd=item.monthly_cost_usd,
        estimated_monthly_savings_usd=0,
        discovered_at=item.discovered_at,
    )


def _warning(w: runtime.ScanWarning) -> Issue:
    # Regional error codes can originate in an SDK response. Never pass through free text.
    code = w.code if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", w.code) else "INCOMPLETE"
    return Issue(scope=w.scope, code=code, message=w.message)


def _window(started_at: datetime, settings: Settings) -> tuple[datetime, datetime]:
    instant = utc(started_at)
    if instant is None:
        raise CollectionError("Invalid scan time.")
    end = instant.replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=settings.lookback_days)
    return start, end


@dataclass
class AWSAdapter:
    scope: Scope
    settings: Settings
    started_at: datetime
    runner: AsyncScanRunner
    capture: relationships.Capture = field(init=False)
    capabilities = frozenset({Capability.INVENTORY, Capability.TELEMETRY})

    async def discover(self) -> Inventory:
        _require_access(self.scope, self.settings)
        pricing = PricingCatalog(
            cache_path=self.settings.data_dir / "pricing_cache.json",
            enable_live_api=not self.settings.demo_mode,
            use_disk_cache=not self.settings.demo_mode,
        )
        self.capture = relationships.Capture(self.scope)
        scanners = [
            scanner(
                runner=self.runner, settings=self.settings, pricing=pricing, capture=self.capture
            )
            for scanner in (EC2EBSScanner, RDSScanner, NetworkS3Scanner)
        ]
        groups = await gather_scoped(*(scanner.scan_all_regions() for scanner in scanners))
        items = tuple(
            _resource(finding, self.scope, self.settings.aws_regions)
            for group in groups
            for finding in group
        )
        issues = tuple(_warning(w) for w in self.runner.warnings)
        status = Status.COMPLETE if items else Status.EMPTY
        if issues or any(not item.complete for item in items):
            status = Status.PARTIAL
        if not items and issues:
            failed = {issue.scope for issue in issues}
            regional = {
                f"{service}:{region}"
                for service in ("EC2EBSScanner", "RDSScanner", "network")
                for region in self.settings.aws_regions
            }
            if "s3" in failed and regional <= failed:
                status = Status.FAILED
        return Inventory(
            version=VERSION, scope=self.scope, items=items, status=status, issues=issues
        )

    async def observe(self, inventory: Inventory) -> Telemetry:
        _require_access(self.scope, self.settings)
        # Reject ambiguity before assigning regional query IDs.
        inventory = Inventory.model_validate(inventory)
        if inventory.scope != self.scope:
            raise CollectionError("Unexpected inventory scope.")
        by_id = _index(inventory, self.scope)
        start, end = _window(self.started_at, self.settings)
        targets = [
            _finding(item, self.settings.aws_regions)
            for item in inventory.items
            if metric_spec(ResourceType(item.identity.kind))
        ]
        metrics = await CloudWatchMetricsFetcher(
            runner=self.runner, settings=self.settings
        ).fetch_for_findings(
            targets, lookback_days=self.settings.lookback_days, end_time=self.started_at
        )
        observations = []
        # Release regional vectors as the scoped observations are built.
        for key in tuple(metrics):
            group = metrics.pop(key)
            item = by_id.get(key)
            if item is None or not isinstance(group, dict) or not group:
                raise CollectionError("Unexpected CloudWatch resource.")
            for name, series in group.items():
                spec = metric_spec(ResourceType(item.identity.kind), name)
                if (
                    not spec
                    or not isinstance(series, MetricSeries)
                    or name != series.metric_name
                    or series.unit != spec.unit
                    or series.period_seconds != spec.period_seconds
                    or series.model_fields_set.difference(MetricSeries.model_fields)
                    or not isinstance(series.timestamps, list)
                    or not isinstance(series.values, list)
                    or len(series.values) > 24 * self.settings.lookback_days
                    or len(series.timestamps) != len(series.values)
                    or utc(series.requested_start) != start
                    or utc(series.requested_end) != end
                    or series.resource_id != key
                    or series.region != item.identity.location
                    or not {"unit", "period_seconds"} <= series.model_fields_set
                ):
                    raise CollectionError("Unexpected CloudWatch identity or sampling information.")
                observations.append(
                    Observation(
                        identity=item.identity,
                        source="cloudwatch",
                        metric=series.metric_name,
                        unit=series.unit,
                        period_seconds=series.period_seconds,
                        requested_start=series.requested_start,
                        requested_end=series.requested_end,
                        timestamps=tuple(series.timestamps),
                        values=tuple(series.values),
                        complete=series.collection_complete,
                        issue=series.collection_issue,
                    )
                )
        issues = ()
        status = Status.COMPLETE if observations else Status.EMPTY
        if len(observations) < sum(len(metric_specs(f.resource_type)) for f in targets):
            status = Status.PARTIAL if observations else Status.FAILED
            issues = (Issue(scope="cloudwatch", code="UNAVAILABLE", message="Missing telemetry."),)
        elif any(not obs.complete for obs in observations):
            status = Status.PARTIAL
        return Telemetry(
            version=VERSION,
            scope=self.scope,
            items=tuple(observations),
            status=status,
            issues=issues,
        )


def _index(inventory: Inventory, scope: Scope) -> dict[str, Resource]:
    by_id = {}
    for item in inventory.items:
        if item.identity.scope != scope:
            raise CollectionError("Unexpected inventory scope.")
        key = item.identity.native_id
        if key in by_id:
            raise runtime.ProviderError(
                "Conflicting resource identifiers. Analyze one region at a time to avoid "
                "combining unrelated evidence."
            )
        by_id[key] = item
    return by_id


@dataclass
class AnalysisInputs:
    findings: list[ResourceFinding]
    metrics: MetricMap
    inventory_complete: bool
    warnings: list[dict[str, str]]
    gaps: int
    dependencies: relationships.Inputs


def for_analysis(
    inventory: Inventory,
    telemetry: Telemetry,
    scope: Scope,
    settings: Settings,
    started_at: datetime,
    capture: relationships.Capture | None = None,
) -> AnalysisInputs:
    """Validate the full scoped identity before grouping by native ID and metric."""
    _require_access(scope, settings)
    try:
        inventory = Inventory.model_validate(inventory)
        telemetry = Telemetry.model_validate(telemetry)
    except ValidationError:
        raise CollectionError("Invalid collection envelope.") from None
    if (
        inventory.scope != scope
        or telemetry.scope != scope
        or inventory.status in (Status.FAILED, Status.UNSUPPORTED)
        or telemetry.status == Status.UNSUPPORTED
    ):
        raise CollectionError("Incompatible AWS collection.")
    by_id = _index(inventory, scope)
    findings = [_finding(item, settings.aws_regions) for item in inventory.items]
    metrics: MetricMap = {}
    start, end = _window(started_at, settings)
    for obs in telemetry.items:
        key = obs.identity.native_id
        spec = metric_spec(obs.identity.kind, obs.metric)
        if (
            key not in by_id
            or by_id[key].identity != obs.identity
            or obs.metric in metrics.get(key, {})
            or len(obs.values) > 24 * settings.lookback_days
            or obs.source != "cloudwatch"
            or not spec
            or obs.metric != spec.metric_name
            or obs.unit != spec.unit
            or obs.period_seconds != spec.period_seconds
            or obs.requested_start != start
            or obs.requested_end != end
        ):
            raise CollectionError("Inconsistent CloudWatch evidence.")
        metrics.setdefault(key, {})[obs.metric] = MetricSeries.model_validate(
            dict(
                resource_id=key,
                region=obs.identity.location,
                metric_name=obs.metric,
                unit=obs.unit,
                period_seconds=obs.period_seconds,
                requested_start=obs.requested_start,
                requested_end=obs.requested_end,
                collection_complete=obs.complete,
                collection_issue=obs.issue,
                timestamps=obs.timestamps,
                values=obs.values,
            )
        )
    gaps = sum(
        not assess_workload(
            f, metrics.get(f.resource_id), started_at, settings.lookback_days
        ).sufficient
        for f in findings
        if metric_spec(f.resource_type)
    )
    return AnalysisInputs(
        findings,
        metrics,
        inventory.status != Status.PARTIAL,
        [issue.model_dump() for issue in inventory.issues],
        gaps,
        relationships.Inputs(inventory, capture or relationships.Capture(scope), started_at),
    )


async def collect_for_analysis(
    scope: Scope, settings: Settings, started_at: datetime
) -> AnalysisInputs:
    runner = AsyncScanRunner(settings.max_concurrency, settings.max_worker_threads)
    try:
        provider = AWSAdapter(scope, settings, started_at, runner)
        inventory, telemetry = await collect(provider, scope)
        return for_analysis(inventory, telemetry, scope, settings, started_at, provider.capture)
    except (CollectionError, ValidationError):
        raise runtime.ProviderError("Invalid AWS collection. Review the scope and retry.") from None
    finally:
        runner.shutdown()


def advisory(
    scope: Scope, settings: Settings, findings: list[ResourceFinding], verdicts: list[MLVerdict]
) -> str:
    _require_access(scope, settings)
    result = CommitmentAdvisor().analyze(
        findings, verdicts, demo_mode=settings.demo_mode, primary_region=settings.aws_regions[0]
    )
    return str(result["advisory"])
