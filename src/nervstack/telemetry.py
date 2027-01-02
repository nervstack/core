"""Hourly evidence validation shared by collection, classification and reporting."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from nervstack.schemas import MetricSeries, ResourceFinding, ResourceType

QUALITY_KEY = "_telemetry_quality"
WORKLOAD_KEY = "_workload_evidence"
SEASONAL_KEY = "_seasonal_evidence"
HOURLY_PERIOD_SECONDS = 3600
EC2_IDLE_PERCENT = 2.5
MetricMap = dict[str, dict[str, MetricSeries]]
Signals = Mapping[str, MetricSeries] | MetricSeries | None


@dataclass(frozen=True)
class MetricSpec:
    """The allowlisted unit selects the measurement rules in valid_value."""

    kind: ResourceType
    namespace: str
    dimension_name: str
    metric_name: str
    stat: str
    unit: Literal["Percent", "Bytes", "Count", "Count/Second"]
    role: Literal["primary", "secondary"]
    period_seconds: int = HOURLY_PERIOD_SECONDS

    @property
    def quiet_threshold(self) -> float:
        if self.kind == ResourceType.EC2_INSTANCE and self.role == "primary":
            return EC2_IDLE_PERCENT
        return 0


def _signals(kind, namespace, dimension, *definitions) -> tuple[MetricSpec, ...]:
    return tuple(
        MetricSpec(
            kind, namespace, dimension, name, stat, unit, "secondary" if index else "primary"
        )
        for index, (name, stat, unit) in enumerate(definitions)
    )


_METRIC_SPECS = {
    ResourceType.EC2_INSTANCE: _signals(
        ResourceType.EC2_INSTANCE,
        "AWS/EC2",
        "InstanceId",
        ("CPUUtilization", "Average", "Percent"),
        ("NetworkIn", "Sum", "Bytes"),
        ("NetworkOut", "Sum", "Bytes"),
    ),
    ResourceType.RDS_INSTANCE: _signals(
        ResourceType.RDS_INSTANCE,
        "AWS/RDS",
        "DBInstanceIdentifier",
        ("DatabaseConnections", "Maximum", "Count"),
        ("CPUUtilization", "Average", "Percent"),
        ("ReadIOPS", "Average", "Count/Second"),
        ("WriteIOPS", "Average", "Count/Second"),
    ),
    ResourceType.NAT_GATEWAY: _signals(
        ResourceType.NAT_GATEWAY,
        "AWS/NATGateway",
        "NatGatewayId",
        ("BytesOutToDestination", "Sum", "Bytes"),
        ("BytesInFromSource", "Sum", "Bytes"),
        ("BytesInFromDestination", "Sum", "Bytes"),
        ("BytesOutToSource", "Sum", "Bytes"),
    ),
}


def metric_specs(kind: ResourceType) -> tuple[MetricSpec, ...]:
    return _METRIC_SPECS.get(kind, ())


def metric_spec(kind: ResourceType, name: str | None = None) -> MetricSpec | None:
    """Default to the legacy primary signal."""
    return next((s for s in metric_specs(kind) if name is None or s.metric_name == name), None)


def signal_map(kind: ResourceType, signals: Signals) -> Mapping[str, MetricSeries]:
    """Legacy single vectors occupy the primary slot and still require validation."""
    if signals is None:
        return {}
    if isinstance(signals, MetricSeries):
        primary = metric_spec(kind)
        if primary:
            return {primary.metric_name: signals}
    elif isinstance(signals, Mapping) and signals.keys() <= {
        spec.metric_name for spec in metric_specs(kind)
    }:
        return signals
    raise ValueError("Unexpected metric association.")


class State(StrEnum):
    SUFFICIENT = "sufficient"
    PARTIAL = "partial"
    MISSING = "missing"
    INVALID = "invalid"
    UNAVAILABLE = "unavailable"
    UNVERIFIED = "unverified"
    NOT_APPLICABLE = "not_applicable"


class Reason(StrEnum):
    COMPLETE = "complete"
    NO_SIGNAL = "no_required_signal"
    NO_SERIES = "missing_series"
    EMPTY = "empty_result"
    GAPS = "missing_hours"
    SHORT = "less_than_seven_days"
    PARTIAL = "provider_partial"
    REQUEST = "request_failed"
    DENIED = "permission_denied"
    PAGE = "pagination_interrupted"
    UNKNOWN = "collection_unavailable"
    RESPONSE = "malformed_response"
    QUERY = "unexpected_query_id"
    IDENTITY = "signal_mismatch"
    WINDOW = "window_mismatch"
    SAMPLE = "invalid_measurement"
    TIME = "invalid_hour_or_order"
    FLAGS = "contradictory_collection"
    METADATA = "unverified_metadata"
    HISTORY = "unverified_history"


def state_for(reason: Reason) -> State:
    match reason:
        case Reason.COMPLETE:
            return State.SUFFICIENT
        case Reason.NO_SIGNAL:
            return State.NOT_APPLICABLE
        case Reason.EMPTY | Reason.NO_SERIES:
            return State.MISSING
        case Reason.GAPS | Reason.SHORT | Reason.PARTIAL:
            return State.PARTIAL
        case Reason.REQUEST | Reason.DENIED | Reason.PAGE | Reason.UNKNOWN:
            return State.UNAVAILABLE
        case Reason.METADATA | Reason.HISTORY:
            return State.UNVERIFIED
        case _:
            return State.INVALID


class Quality(BaseModel):
    """Report-only summary. No caller-provided summary participates in classification."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", allow_inf_nan=False)
    version: Literal[1] = 1
    reason: Reason
    metric_name: str | None = None
    unit: str | None = None
    period_seconds: int | None = None
    requested_start: datetime | None = None
    requested_end: datetime | None = None
    expected: int | None = Field(default=None, gt=0)
    received: int | None = Field(default=None, ge=0, le=999_999_999_999)
    valid: int | None = Field(default=None, ge=0)
    collection_complete: bool | None = None

    @property
    def state(self) -> State:
        return state_for(self.reason)

    @property
    def suitable(self) -> bool:
        return self.state == State.SUFFICIENT

    def projection(self) -> dict:
        known = self.expected is not None and self.valid is not None
        return self.model_dump(mode="json") | {
            "state": self.state.value,
            "suitable": self.suitable,
            "missing": self.expected - self.valid if known else None,
            "coverage": self.valid / self.expected if known else None,
        }

    def issue(self) -> str | None:
        if self.suitable:
            return None
        state = self.state.value.replace("_", " ")
        return f"Telemetry {state} ({self.reason.value.replace('_', ' ')})."


# V1 Observation.issue already carries a bounded limitation. Only recognize our
# exact machine format. Unknown legacy text cannot supply facts or reach reports.
def encode_issue(reason: Reason, received: int, finished: bool = False) -> str:
    return f"cw1:{reason.value}:{received}:{int(finished)}"


COMPLETED_LIMITATIONS = frozenset({Reason.EMPTY, Reason.GAPS, Reason.SAMPLE, Reason.TIME})
_COLLECTION_REASONS = COMPLETED_LIMITATIONS | {
    Reason.REQUEST,
    Reason.PAGE,
    Reason.DENIED,
    Reason.PARTIAL,
    Reason.RESPONSE,
    Reason.QUERY,
}


def _limitation(issue: str, retained: int) -> tuple[Reason, int, bool]:
    match = re.fullmatch(r"cw1:([a-z_]{1,40}):([0-9]{1,12}):([01])", issue)
    if not match:
        return Reason.UNKNOWN, retained, False
    code, count, flag = match.groups()
    if code not in _COLLECTION_REASONS or int(count) < retained:
        return Reason.UNKNOWN, retained, False
    if flag == "1" and code not in COMPLETED_LIMITATIONS:
        return Reason.FLAGS, retained, False
    return Reason(code), int(count), flag == "1"


def valid_value(value: object, unit: str) -> bool:
    if type(value) not in (int, float) or not 0 <= value <= 2**53:
        return False
    if unit == "Percent":
        return value <= 100
    if unit in ("Count", "Bytes"):
        return value % 1 == 0
    return unit == "Count/Second"


def utc(value: object) -> datetime | None:
    if isinstance(value, datetime) and value.tzinfo is not None:
        try:
            if value.utcoffset() is not None:
                return value.astimezone(UTC)
        except (OverflowError, ValueError, TypeError):
            return None
    return None


def assess(
    finding: ResourceFinding,
    series: MetricSeries | None,
    observation_time: datetime,
    lookback_days: int | None = None,
    *,
    metric_name: str | None = None,
) -> Quality:
    """Count valid grid positions independently of order and collection success."""
    spec = metric_spec(finding.resource_type, metric_name)
    if not spec and metric_specs(finding.resource_type):
        return Quality(reason=Reason.IDENTITY)
    if not spec:
        return Quality(reason=Reason.NO_SIGNAL)
    facts = dict(metric_name=spec.metric_name, unit=spec.unit, period_seconds=HOURLY_PERIOD_SECONDS)
    anchor = utc(observation_time)
    if anchor is None or (
        lookback_days is not None
        and (type(lookback_days) is not int or not 1 <= lookback_days <= 90)
    ):
        return Quality(reason=Reason.METADATA, **facts)
    end = anchor.replace(minute=0, second=0, microsecond=0)
    start = None
    if lookback_days is not None:
        try:
            start = end - timedelta(days=lookback_days)
        except OverflowError:
            return Quality(reason=Reason.WINDOW, **facts)
        facts.update(requested_start=start, requested_end=end, expected=24 * lookback_days)
    if series is None:
        return Quality(reason=Reason.NO_SERIES, **facts)
    if (
        not isinstance(series, MetricSeries)
        or not isinstance(series.timestamps, list)
        or not isinstance(series.values, list)
    ):
        return Quality(reason=Reason.RESPONSE, **facts)
    if series.model_fields_set.difference(MetricSeries.model_fields):
        return Quality(reason=Reason.METADATA, **facts)
    count = len(series.values)
    complete = series.collection_complete
    issue = series.collection_issue
    if (
        type(complete) is not bool
        or (issue is not None and (type(issue) is not str or not issue))
        or (complete and issue)
    ):
        return Quality(reason=Reason.FLAGS, **facts)
    # V1 marks sparse or invalid observations incomplete even when the query finished.
    limitation, received, finished = None, count, complete
    if issue:
        limitation, received, finished = _limitation(issue, count)
    facts.update(received=received, collection_complete=finished if complete or issue else None)
    if (
        finding.cloud_provider != "aws"
        or not isinstance(finding.region, str)
        or not finding.region.strip()
        or not isinstance(finding.resource_id, str)
        or not finding.resource_id.strip()
        or series.resource_id != finding.resource_id
        or series.region != finding.region
        or series.metric_name != spec.metric_name
        or series.unit != spec.unit
        or type(series.period_seconds) is not int
        or series.period_seconds != HOURLY_PERIOD_SECONDS
    ):
        return Quality(reason=Reason.IDENTITY, **facts)
    supplied = utc(series.requested_start)
    stop = utc(series.requested_end)
    if (
        not {"unit", "period_seconds"} <= series.model_fields_set
        or supplied is None
        or stop is None
    ):
        return Quality(reason=Reason.METADATA, **facts)
    duration = end - supplied
    if (
        stop != end
        or (start is not None and supplied != start)
        or not 1 <= duration.days <= 90
        or duration.seconds
        or duration.microseconds
    ):
        return Quality(reason=Reason.WINDOW, **facts)
    expected = duration.days * 24
    facts.update(requested_start=supplied, requested_end=end, expected=expected)
    if len(series.timestamps) != count:
        return Quality(reason=Reason.RESPONSE, **facts)
    seen = set()
    previous = None
    invalid = None
    for raw, value in zip(series.timestamps, series.values, strict=True):
        ts = utc(raw)
        if ts is None or not supplied <= ts < end or ts.minute or ts.second or ts.microsecond:
            invalid = Reason.TIME
            continue
        if previous is not None and ts <= previous:
            invalid = Reason.TIME
        previous = ts
        if valid_value(value, spec.unit):
            seen.add(ts)
        else:
            invalid = Reason.SAMPLE
    facts.update(valid=len(seen))
    if not received and limitation and limitation not in (Reason.EMPTY, Reason.PARTIAL):
        facts.update(valid=None, received=None)
    if limitation in (Reason.EMPTY, Reason.GAPS) and (
        not finished
        or received != count
        or (limitation == Reason.EMPTY and count)
        or (limitation == Reason.GAPS and not 0 < count < expected)
    ):
        invalid = Reason.FLAGS
    if limitation and state_for(limitation) == State.UNAVAILABLE:
        reason = limitation
    elif invalid or limitation:
        reason = invalid or limitation
    elif not complete:
        reason = Reason.METADATA
    elif not count:
        reason = Reason.EMPTY
    elif count < expected:
        reason = Reason.GAPS
    elif duration.days < 7:
        reason = Reason.SHORT
    else:
        reason = Reason.COMPLETE
    return Quality(reason=reason, **facts)


def telemetry_issue(
    finding: ResourceFinding,
    series: MetricSeries | None,
    observation_time: datetime,
    lookback_days: int | None = None,
) -> str | None:
    return assess(finding, series, observation_time, lookback_days).issue()


def _recorded(
    raw: object, kind: str, started_at: datetime, days: int | None, name: str | None = None
) -> Quality:
    """Reconstruct only allowlisted report facts, never an input to analysis."""
    unknown = Quality(reason=Reason.HISTORY)
    if not isinstance(raw, dict) or raw.keys() != unknown.projection().keys():
        return unknown
    try:
        spec = metric_spec(ResourceType(kind), name)
        reason = Reason(raw["reason"])
        if spec is None:
            quality = Quality(reason=Reason.NO_SIGNAL)
        else:
            if not days or not 7 <= days <= 90 or reason in (Reason.NO_SIGNAL, Reason.HISTORY):
                return unknown
            end = started_at.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
            expected = days * 24
            complete, received, valid = raw["collection_complete"], raw["received"], raw["valid"]
            quality = Quality(
                reason=reason,
                metric_name=spec.metric_name,
                unit=spec.unit,
                period_seconds=HOURLY_PERIOD_SECONDS,
                requested_start=end - timedelta(days=days),
                requested_end=end,
                expected=expected,
                received=received,
                valid=valid,
                collection_complete=complete,
            )
            if valid is not None and (received is None or valid > min(received, expected)):
                return unknown
            if reason == Reason.NO_SERIES:
                if any(x is not None for x in (received, valid, complete)):
                    return unknown
            elif reason in (Reason.COMPLETE, Reason.EMPTY, Reason.GAPS):
                if complete is not True or valid is None or valid != received:
                    return unknown
                if reason != (
                    Reason.COMPLETE if valid == expected else Reason.GAPS if valid else Reason.EMPTY
                ):
                    return unknown
            elif reason in (Reason.QUERY, Reason.RESPONSE) and complete is True:
                return unknown
            elif reason == Reason.SHORT or (
                (quality.state == State.UNAVAILABLE or reason == Reason.PARTIAL)
                and complete is not False
            ):
                return unknown
        safe = quality.projection()
        if all(type(raw[k]) is type(v) and raw[k] == v for k, v in safe.items()):
            return quality
    except (ValueError, TypeError, OverflowError):
        pass
    return unknown


def recorded_quality(raw: object, kind: str, started_at: datetime, days: int | None) -> dict:
    return _recorded(raw, kind, started_at, days).projection()


@dataclass(frozen=True)
class WorkloadEvidence:
    qualities: tuple[Quality, ...]
    activity: tuple[str, ...] = ()
    quiet_hours: int | None = None
    longest_quiet: int | None = None

    @property
    def primary(self) -> Quality:
        return self.qualities[0] if self.qualities else Quality(reason=Reason.NO_SIGNAL)

    @property
    def sufficient(self) -> bool:
        return bool(self.qualities) and all(q.suitable for q in self.qualities)

    def explanation(self) -> str:
        if not self.qualities:
            return "No behavioral signals required."
        if not self.sufficient:
            gaps = ", ".join(
                f"{q.metric_name} ({q.reason.value.replace('_', ' ')})"
                for q in self.qualities
                if not q.suitable
            )
            return f"Insufficient telemetry for workload analysis. Check {gaps}."
        if self.activity:
            return f"Activity observed on {', '.join(self.activity)}."
        return "All required signals stayed within quiet thresholds."

    def projection(self) -> dict:
        names = [q.metric_name for q in self.qualities]
        gaps = [q.metric_name for q in self.qualities if not q.suitable]
        return {
            "version": 1,
            "state": "not_applicable"
            if not names
            else "sufficient"
            if self.sufficient
            else "insufficient",
            "required_metrics": names,
            "required_count": len(names),
            "sufficient_count": len(names) - len(gaps),
            "insufficient_metrics": gaps,
            "sufficient": self.sufficient,
            "metrics": [q.projection() for q in self.qualities],
            "activity_signals": list(self.activity),
            "joint_quiet_hours": self.quiet_hours,
            "longest_joint_quiet_hours": self.longest_quiet,
            "explanation": self.explanation(),
        }


def assess_workload(
    finding: ResourceFinding,
    signals: Signals,
    observation_time: datetime,
    lookback_days: int | None = None,
) -> WorkloadEvidence:
    kind = finding.resource_type
    group = signal_map(kind, signals)
    qualities = []
    activity = []
    thresholds = []
    for spec in metric_specs(kind):
        name = spec.metric_name
        series = group.get(name)
        quality = assess(finding, series, observation_time, lookback_days, metric_name=name)
        qualities.append(quality)
        # Legacy callers can omit days. Anchor subsequent checks to the same grid.
        if lookback_days is None and quality.expected:
            lookback_days = quality.expected // 24
        thresholds.append(spec.quiet_threshold)
        if quality.suitable and series is not None and max(series.values) > spec.quiet_threshold:
            activity.append(name)
    quiet = longest = None
    if qualities and all(q.suitable for q in qualities):
        # Each vector covers every ordered hour of the same explicit UTC interval.
        vectors = [group[q.metric_name].values for q in qualities]
        quiet = longest = streak = 0
        for hour in zip(*vectors, strict=True):
            if all(v <= limit for v, limit in zip(hour, thresholds, strict=True)):
                quiet += 1
                streak += 1
                longest = max(longest, streak)
            else:
                streak = 0
    return WorkloadEvidence(tuple(qualities), tuple(activity), quiet, longest)


def recorded_workload(
    raw: object, kind: str, started: datetime, days: int | None, primary: dict
) -> dict:
    """Rebuild only consistent bounded history. Never infer evidence from stored points."""
    unknown = {
        "version": 1,
        "state": "unverified",
        "sufficient": False,
        "required_metrics": None,
        "required_count": None,
        "sufficient_count": None,
        "insufficient_metrics": None,
        "metrics": [],
        "activity_signals": None,
        "joint_quiet_hours": None,
        "longest_joint_quiet_hours": None,
        "explanation": "Multi-metric history unverified. Only primary quality may be available.",
    }
    if not isinstance(raw, dict):
        return unknown
    try:
        specs = metric_specs(ResourceType(kind))
        rows, active, quiet = raw["metrics"], raw["activity_signals"], raw["joint_quiet_hours"]
        if not isinstance(rows, list) or len(rows) != len(specs):
            return unknown
        qualities = tuple(
            _recorded(row, kind, started, days, spec.metric_name)
            for row, spec in zip(rows, specs, strict=True)
        )
        if any(q.reason == Reason.HISTORY for q in qualities):
            return unknown
        if not isinstance(active, list) or len(active) > len(specs):
            return unknown
        if active != [q.metric_name for q in qualities if q.suitable and q.metric_name in active]:
            return unknown
        longest = raw["longest_joint_quiet_hours"]
        evidence = WorkloadEvidence(qualities, tuple(active), quiet, longest)
        if evidence.primary.projection() != primary:
            return unknown
        if evidence.sufficient:
            expected = evidence.primary.expected
            if type(quiet) is not int or not 0 <= quiet <= expected:
                return unknown
            if bool(active) != (quiet < expected):
                return unknown
            # Each active hour can separate at most two runs of quiet hours.
            if type(longest) is not int or not 0 <= longest <= quiet:
                return unknown
            if longest * (expected - quiet + 1) < quiet:
                return unknown
        elif quiet is not None or longest is not None:
            return unknown
        safe = evidence.projection()
        if raw.keys() == safe.keys() and all(
            type(raw[key]) is type(value) and raw[key] == value for key, value in safe.items()
        ):
            return safe
    except (KeyError, TypeError, ValueError, OverflowError):
        pass
    return unknown


def describe_workload(data: dict) -> str:
    count = data["required_count"]
    if not count:
        return data["explanation"]
    return (
        f"Combined telemetry {data['state']} "
        f"({data['sufficient_count']}/{count} sufficient). {data['explanation']}"
    )


def describe(data: dict) -> str:
    state = data["state"].replace("_", " ")
    if state == "not applicable":
        return "Telemetry not applicable."
    coverage = (
        "coverage unknown"
        if data["valid"] is None
        else f"{data['valid']}/{data['expected']} valid hours"
    )
    return f"Telemetry {state}, {coverage} ({data['reason'].replace('_', ' ')})."
