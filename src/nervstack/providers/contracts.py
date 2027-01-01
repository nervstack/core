"""Versioned, provider-independent inventory and telemetry for one operation."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC
from enum import StrEnum
from itertools import pairwise
from typing import Annotated, Generic, Literal, Self, TypeVar

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    JsonValue,
    model_validator,
)

VERSION = "1"


def _component(value: str) -> str:
    if not value or value != value.strip() or not value.isprintable():
        raise ValueError("Invalid identity component.")
    return value


Component = Annotated[str, AfterValidator(_component)]
Instant = Annotated[AwareDatetime, AfterValidator(lambda t: t.astimezone(UTC))]
Message = Annotated[Component, Field(max_length=256)]


class _Contract(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        strict=True,
        extra="forbid",
        allow_inf_nan=False,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )


class Scope(_Contract):
    provider: Component
    authority: Component
    namespace: Component | None = None
    synthetic: bool


class ResourceIdentity(_Contract):
    """A scoped locator. An explicit null location denotes global identity."""

    scope: Scope
    kind: Component
    location: Component | None
    native_id: Component

    def canonical(self) -> str:
        return json.dumps(
            self.model_dump(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )

    def __hash__(self) -> int:
        # Python's default string hash varies across interpreter invocations.
        key = hashlib.blake2b(self.canonical().encode("ascii"), digest_size=8)
        return int.from_bytes(key.digest(), signed=True)


class Resource(_Contract):
    identity: ResourceIdentity
    source: Component
    complete: bool
    discovered_at: Instant
    name: str | None = None
    state: str | None = None
    tier: str | None = None
    observed_location: Component | None = None
    tags: dict[str, str] | None = None
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    monthly_cost_usd: float | None = Field(default=None, ge=0)


def _number(value: object) -> object:
    if type(value) not in (int, float) or (type(value) is int and abs(value) > 2**53):
        raise ValueError("Invalid observation number.")
    return value


class Observation(_Contract):
    identity: ResourceIdentity
    source: Component
    metric: Component
    unit: Component
    period_seconds: int = Field(gt=0)
    requested_start: Instant | None = None
    requested_end: Instant | None = None
    timestamps: tuple[Instant, ...]
    values: tuple[Annotated[float, BeforeValidator(_number)], ...]
    complete: bool
    issue: Message | None = None

    @model_validator(mode="after")
    def aligned(self) -> Self:
        if len(self.timestamps) != len(self.values):
            raise ValueError("Misaligned observation timestamps and values.")
        start, end = self.requested_start, self.requested_end
        if (start is None) != (end is None) or (start is not None and end <= start):
            raise ValueError("Invalid requested window.")
        if start is not None and any(not start <= t < end for t in self.timestamps):
            raise ValueError("Observation outside requested window.")
        if self.complete and any(a >= b for a, b in pairwise(self.timestamps)):
            raise ValueError("Complete observations must be ordered and unique.")
        if self.complete and (self.issue or not self.values):
            raise ValueError("Complete observations require samples and no failure.")
        if not self.complete and not self.issue:
            raise ValueError("Missing collection limitation.")
        return self


class Status(StrEnum):
    COMPLETE = "complete"
    EMPTY = "empty"
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"


class Issue(_Contract):
    scope: Component = Field(max_length=128)
    code: Component = Field(max_length=64)
    message: Message


T = TypeVar("T", Resource, Observation)


class Result(_Contract, Generic[T]):
    """The version is required on both collection envelopes, including empty results."""

    version: Literal["1"]
    scope: Scope
    status: Status
    items: tuple[T, ...] = ()
    issues: tuple[Issue, ...] = Field(default=(), max_length=256)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        keys = set()
        incomplete = False
        for item in self.items:
            if item.identity.scope != self.scope:
                raise ValueError("Evidence outside collection scope.")
            key = (item.identity, item.metric if isinstance(item, Observation) else None)
            if key in keys:
                raise ValueError("Duplicate evidence identity.")
            keys.add(key)
            incomplete |= not item.complete
        if self.status in (Status.COMPLETE, Status.EMPTY):
            if self.issues or incomplete or bool(self.items) != (self.status == Status.COMPLETE):
                raise ValueError("Inconsistent successful collection.")
        elif self.status == Status.PARTIAL:
            if not self.issues and not incomplete:
                raise ValueError("Partial collection requires a limitation.")
        elif self.items or not self.issues:
            raise ValueError("Unavailable collection requires a reason and no evidence.")
        return self


Inventory = Result[Resource]
Telemetry = Result[Observation]
