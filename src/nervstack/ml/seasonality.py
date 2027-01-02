"""Fixed-period, scan-local activity evidence. Never a forecast or an action gate."""

from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum

from nervstack.schemas import ResourceFinding
from nervstack.telemetry import Signals, WorkloadEvidence, assess_workload, metric_specs, signal_map

# Phase zero is the first requested UTC hour for every signal. Exact, ordered
# coverage is mandatory, so index modulo period is elapsed UTC hours modulo period.
PERIODS = (("daily", 24, 7), ("weekly", 168, 3))


class SeasonalState(StrEnum):
    OBSERVED = "observed_recurrence"
    POSSIBLE = "possible_recurrence"
    NONE = "no_recurrence_observed"
    SHORT = "insufficient_history"
    INSUFFICIENT = "insufficient_evidence"
    STRUCTURAL = "not_applicable"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class _Counts:
    active_hours: int
    active_runs: int
    candidate_phases: int | None = None
    preceding_matches: int | None = None
    holdout_active: int | None = None
    holdout_overlap: int | None = None


def _matches(width: int, candidate: int, active: int, overlap: int) -> bool:
    # Both overlap / active and overlap / candidate must reach four fifths.
    return (
        0 < active < width and 0 < candidate < width and 5 * overlap >= 4 * max(active, candidate)
    )


def _measure(mask: bytes, width: int) -> _Counts:
    complete = len(mask) // width
    end = complete * width
    hours = mask.count(1, 0, end)
    runs = mask.count(b"\x00\x01", 0, end) + mask[0]
    if complete < 2:
        return _Counts(hours, runs)

    last = end - width
    phases = [
        phase for phase in range(width) if 5 * sum(mask[phase:last:width]) >= 4 * (complete - 1)
    ]
    size = len(phases)
    active = mask.count(1, last, end)
    overlap = sum(mask[last + phase] for phase in phases)
    matches = None
    if 0 < size < width:
        matches = sum(
            _matches(
                width,
                size,
                mask.count(1, start, start + width),
                sum(mask[start + phase] for phase in phases),
            )
            for start in range(0, last, width)
        )
    return _Counts(hours, runs, size, matches, active, overlap)


def _signal(name: str, counts: _Counts, width: int, cycles: int, minimum: int, daily: set) -> dict:
    state = SeasonalState.SHORT if cycles < minimum else SeasonalState.NONE
    reason = "too_few_cycles" if cycles < minimum else "no_mixed_template"
    size, prior = counts.candidate_phases, counts.preceding_matches
    active, overlap = counts.holdout_active, counts.holdout_overlap
    precision = recall = matching = None
    if prior is not None:
        passed = _matches(width, size, active, overlap)
        matching = prior + int(passed)
        precision = overlap / active if active else None
        recall = overlap / size
        if counts.active_runs < 2:
            reason = "fewer_than_two_runs"
        elif not passed:
            reason = "holdout_mismatch"
        elif 5 * prior < 4 * (cycles - 1):
            reason = "preceding_mismatch"
        elif name in daily:
            reason = "daily_harmonic_suppressed"
        elif cycles < minimum:
            state, reason = SeasonalState.POSSIBLE, "two_matching_weeks"
        else:
            state, reason = SeasonalState.OBSERVED, "repeated_and_held_out"
    return {
        "metric_name": name,
        "state": state.value,
        "reason": reason,
        **asdict(counts),
        "matching_cycles": matching,
        "holdout_precision": precision,
        "holdout_recall": recall,
    }


def _aggregate(rows: list[dict]) -> SeasonalState:
    states = {row["state"] for row in rows}
    for state in (SeasonalState.OBSERVED, SeasonalState.POSSIBLE, SeasonalState.SHORT):
        if state in states:
            return state
    return SeasonalState.NONE


@dataclass(frozen=True)
class SeasonalEvidence:
    state: SeasonalState
    requested_start: str | None = None
    requested_end: str | None = None
    periods: tuple[dict, ...] = ()

    def projection(self) -> dict:
        return {
            "version": 1,
            "state": self.state.value,
            "requested_start": self.requested_start,
            "requested_end": self.requested_end,
            "periods": list(self.periods),
        }


def _summary(quality: dict, names: list[str], sufficient: bool, counts: dict) -> SeasonalEvidence:
    if not names:
        return SeasonalEvidence(SeasonalState.STRUCTURAL)
    start, end = quality["requested_start"], quality["requested_end"]
    if not sufficient:
        return SeasonalEvidence(SeasonalState.INSUFFICIENT, start, end)

    periods = []
    daily = set()
    for period, width, minimum in PERIODS:
        cycles = quality["expected"] // width
        signals = [
            _signal(name, counts[width, name], width, cycles, minimum, daily) for name in names
        ]
        recurring = [
            s["metric_name"]
            for s in signals
            if s["state"] in (SeasonalState.OBSERVED, SeasonalState.POSSIBLE)
        ]
        periods.append(
            {
                "period": period,
                "period_hours": width,
                "complete_cycles": cycles,
                "minimum_cycles": minimum,
                "state": _aggregate(signals).value,
                "recurring_metrics": recurring,
                "signals": signals,
            }
        )
        if period == "daily":
            daily.update(recurring)
    return SeasonalEvidence(_aggregate(periods), start, end, tuple(periods))


def assess_seasonality(
    finding: ResourceFinding,
    signals: Signals,
    observation_time: datetime,
    lookback_days: int | None = None,
) -> tuple[WorkloadEvidence, SeasonalEvidence]:
    """One validation path for classification and publication. No supplied quality objects."""
    group = signal_map(finding.resource_type, signals)
    workload = assess_workload(finding, group, observation_time, lookback_days)
    counts = {}
    specs = metric_specs(finding.resource_type)
    if workload.sufficient:
        for spec in specs:
            name, threshold = spec.metric_name, spec.quiet_threshold
            mask = bytes(value > threshold for value in group[name].values)
            for _, width, _ in PERIODS:
                counts[width, name] = _measure(mask, width)
    return workload, _summary(
        workload.primary.projection(), [s.metric_name for s in specs], workload.sufficient, counts
    )


def matches_projection(raw: object, expected: object) -> bool:
    """Require exact JSON shape and types, including bool vs int vs float."""
    if type(raw) is not type(expected):
        return False
    if isinstance(expected, dict):
        return raw.keys() == expected.keys() and all(
            matches_projection(raw[k], v) for k, v in expected.items()
        )
    if isinstance(expected, list):
        return len(raw) == len(expected) and all(
            matches_projection(x, y) for x, y in zip(raw, expected, strict=True)
        )
    return raw == expected


def _integer(value: object, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError("Invalid seasonal count.")
    return value


def _recorded_counts(row: dict, width: int, cycles: int) -> _Counts:
    length = width * cycles
    hours = _integer(row["active_hours"], 0, length)
    runs = _integer(row["active_runs"], int(hours > 0), min(hours, length - hours + 1))
    if cycles < 2:
        return _Counts(hours, runs)
    prior = cycles - 1
    active = _integer(row["holdout_active"], 0, width)
    size = _integer(row["candidate_phases"], 0, width)
    overlap = _integer(row["holdout_overlap"], max(0, active + size - width), min(size, active))
    # Candidate phases reach ceil(4n/5) support, every other phase falls short.
    support = (4 * prior + 4) // 5
    training = _integer(
        hours - active, size * support, size * prior + (width - size) * (support - 1)
    )
    matches = None
    if 0 < size < width:
        matches = _integer(row["preceding_matches"], 0, prior)
        # Every mismatch needs at least one differing phase. Bound those
        # differences by the combined active counts minus twice the minimum overlap.
        if prior - matches > training + size * prior - 2 * size * support:
            raise ValueError("Inconsistent training matches.")
        _integer(
            training,
            matches * ((4 * size + 4) // 5),
            matches * min(width - 1, 5 * size // 4) + (prior - matches) * width,
        )
    return _Counts(hours, runs, size, matches, active, overlap)


def recorded_seasonality(raw: object, quality: dict, workload: dict) -> dict:
    """Rebuild from bounded counts and already revalidated registry and quality projections."""
    unknown = SeasonalEvidence(SeasonalState.UNVERIFIED).projection()
    if not isinstance(raw, dict) or workload["state"] == "unverified":
        return unknown
    names = workload["required_metrics"]
    counts = {}
    try:
        if workload["sufficient"]:
            hours = quality["expected"]
            joint_active = hours - workload["joint_quiet_hours"]
            for index, (_, width, _) in enumerate(PERIODS):
                rows = raw["periods"][index]["signals"]
                for name, row in zip(names, rows, strict=True):
                    counts[width, name] = _recorded_counts(row, width, hours // width)
            for name in names:
                day, week = counts[24, name], counts[168, name]
                if (day.active_hours > 0) != (name in workload["activity_signals"]):
                    return unknown
                _integer(day.active_hours, week.active_hours, joint_active)
                tail = hours % 168
                extra = _integer(day.active_hours - week.active_hours, 0, tail)
                _integer(day.active_runs - week.active_runs, 0, extra)
                # The final day lies wholly within the partial week or the
                # weekly holdout. Its active and quiet hours must both fit.
                if tail or week.holdout_active is not None:
                    available = extra if tail else week.holdout_active
                    _integer(day.holdout_active, available - (tail or 168) + 24, available)
            if sum(counts[24, name].active_hours for name in names) < joint_active:
                return unknown
        safe = _summary(quality, names, workload["sufficient"], counts).projection()
        if matches_projection(raw, safe):
            return safe
    except (IndexError, KeyError, TypeError, ValueError):
        pass
    return unknown


def describe_seasonality(data: dict) -> str:
    if not data["periods"]:
        return "Seasonality " + data["state"].replace("_", " ") + "."
    parts = []
    for period in data["periods"]:
        detail = (
            f"{period['period'].capitalize()} {period['state'].replace('_', ' ')} "
            f"({period['complete_cycles']} complete cycles, {period['minimum_cycles']} required)"
        )
        for signal in period["signals"]:
            if signal["metric_name"] in period["recurring_metrics"]:
                detail += f" {signal['metric_name']} matched {signal['matching_cycles']} cycles"
            elif signal["reason"] == "daily_harmonic_suppressed":
                detail += f" {signal['metric_name']} counted as daily only"
        parts.append(detail + ".")
    return " ".join(parts)
