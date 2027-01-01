"""Offline contract and collection tests without AWS types or fixtures."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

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

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SCOPE = Scope(provider="fixture", authority="lab/a", synthetic=True)
ID = ResourceIdentity(scope=SCOPE, kind="node", location=None, native_id="A:a")
ROW = Resource(identity=ID, source="fixture", discovered_at=NOW, complete=True)
WARNING = Issue(scope="lab", code="TIMEOUT", message="Collection interrupted.")


def sample(**changes):
    fields = dict(
        identity=ID,
        source="probe",
        metric="reads",
        unit="count",
        period_seconds=60,
        requested_start=NOW,
        requested_end=NOW + timedelta(minutes=1),
        timestamps=(NOW,),
        values=(0.0,),
        complete=True,
    )
    return Observation(**(fields | changes))


class FixtureProvider:
    scope = SCOPE
    capabilities = frozenset({Capability.INVENTORY, Capability.TELEMETRY})
    observed = False

    def __init__(self):
        self.inventory = Inventory(
            version=VERSION, scope=SCOPE, status=Status.COMPLETE, items=(ROW,)
        )
        self.telemetry = Telemetry(
            version=VERSION,
            scope=SCOPE,
            status=Status.COMPLETE,
            items=(sample(), sample(metric="writes")),
        )

    async def discover(self):
        return self.inventory

    async def observe(self, inventory):
        self.observed = True
        assert inventory == self.inventory
        return self.telemetry


async def test_provider_without_sdk():
    inventory, telemetry = await collect(FixtureProvider(), SCOPE)
    assert inventory.items == (ROW,)
    assert ROW.monthly_cost_usd is ROW.tags is ROW.state is None
    assert [item.metric for item in telemetry.items] == ["reads", "writes"]
    for result in (inventory, telemetry):
        payload = result.model_dump_json()
        assert type(result).model_validate_json(payload).model_dump_json() == payload
        for version in ("2", 1, None):
            with pytest.raises(ValidationError):
                type(result).model_validate_json(
                    json.dumps(json.loads(payload) | {"version": version})
                )
        with pytest.raises(ValidationError):
            type(result).model_validate_json(payload.replace('"version":"1",', ""))


def test_neutral_imports_and_stable_hash():
    program = """
import sys
from nervstack.providers.base import collect
from nervstack.providers.contracts import ResourceIdentity
assert not any(k.startswith(("boto3", "botocore", "nervstack.aws_runtime",
    "nervstack.providers.aws", "nervstack.scanners")) for k in sys.modules)
print(hash(ResourceIdentity.model_validate_json(sys.argv[1])))
"""
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", program, ID.model_dump_json()],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert int(result.stdout) == hash(ID)


def test_identity_components_do_not_alias():
    scope = Scope(provider="aws", authority="111111111111", namespace="aws", synthetic=False)
    base = dict(scope=scope, kind="db", location="east", native_id="A/b:c")
    identities = [
        ResourceIdentity(**(base | change))
        for change in (
            {},
            {"kind": "volume"},
            {"location": "west"},
            {"location": None},
            {"location": "global"},
            {"native_id": "a/b:c"},
            {"location": "east:A/b", "native_id": "c"},
            *(
                {"scope": Scope(**(scope.model_dump() | delta))}
                for delta in (
                    {"provider": "other"},
                    {"authority": "222222222222"},
                    {"namespace": "other"},
                    {"synthetic": True},
                )
            ),
        )
    ]
    assert len(set(identities)) == len({i.canonical() for i in identities}) == len(identities)
    for key in identities:
        assert ResourceIdentity.model_validate_json(key.canonical()) == key


@pytest.mark.parametrize(
    "field", ["provider", "authority", "namespace", "kind", "location", "native_id"]
)
@pytest.mark.parametrize("bad", ["", " ", " a", "a\x00b", 1])
def test_invalid_identity(field, bad):
    with pytest.raises(ValidationError):
        if field in Scope.model_fields:
            Scope(**(SCOPE.model_dump() | {field: bad}))
        else:
            ResourceIdentity(**(ID.model_dump() | {field: bad}))


def test_location_is_explicit_and_unknown_fields_rejected():
    with pytest.raises(ValidationError):
        ResourceIdentity(scope=SCOPE, kind="node", native_id="n")
    with pytest.raises(ValidationError):
        Scope(**SCOPE.model_dump(), profile="test")
    with pytest.raises(ValidationError):
        Scope(provider="fixture", synthetic=True)


@pytest.mark.parametrize("cost", [-1, float("nan"), float("inf"), "1", True])
def test_cost(cost):
    with pytest.raises(ValidationError):
        Resource(**(ROW.model_dump() | {"monthly_cost_usd": cost}))


@pytest.mark.parametrize(
    "bad",
    [
        {"values": ()},
        {"timestamps": ()},
        {"values": (True,)},
        {"values": ("0",)},
        {"values": (float("nan"),)},
        {"values": (float("inf"),)},
        {"timestamps": (NOW.replace(tzinfo=None),)},
        {"timestamps": (NOW + timedelta(minutes=1),)},
        {"timestamps": (NOW, NOW), "values": (0, 1)},
        {"requested_start": None},
        {"requested_end": NOW},
        {"period_seconds": 0},
        {"issue": "unavailable"},
        {"complete": False},
        {"issue": "x" * 257, "complete": False},
        {"values": (), "timestamps": ()},
        {"unit": ""},
    ],
)
def test_invalid_observation(bad):
    with pytest.raises(ValidationError):
        sample(**bad)


def test_utc_zero_and_absence_are_distinct():
    offset = timezone(timedelta(hours=3))
    zero = sample(timestamps=(NOW.astimezone(offset),))
    missing = sample(timestamps=(), values=(), complete=False, issue="Missing")
    assert zero.timestamps[0].tzinfo is UTC and zero.timestamps == (NOW,)
    assert zero.values == (0.0,) and missing.values == ()


@pytest.mark.parametrize(
    ("status", "items", "issues"),
    [
        (Status.COMPLETE, (), ()),
        (Status.EMPTY, (ROW,), ()),
        (Status.EMPTY, (), (WARNING,)),
        (Status.COMPLETE, (ROW,), (WARNING,)),
        (Status.PARTIAL, (ROW,), ()),
        (Status.FAILED, (ROW,), (WARNING,)),
        (Status.UNSUPPORTED, (), ()),
        (Status.COMPLETE, (ROW, ROW), ()),
        (Status.COMPLETE, (ROW.model_copy(update={"complete": False}),), ()),
        (Status.PARTIAL, (), (WARNING,) * 257),
    ],
)
def test_contradictory_inventory(status, items, issues):
    with pytest.raises(ValidationError):
        Inventory(version=VERSION, scope=SCOPE, status=status, items=items, issues=issues)


async def test_capabilities_scope_and_failures():
    provider = FixtureProvider()
    other = Scope(provider="another", authority="lab/a", synthetic=True)
    with pytest.raises(CollectionError):
        await collect(provider, other)
    provider.capabilities = frozenset({Capability.INVENTORY})
    with pytest.raises(CollectionError, match="Unsupported"):
        await collect(provider, SCOPE)
    assert not provider.observed
    for status in (Status.FAILED, Status.UNSUPPORTED):
        provider = FixtureProvider()
        provider.inventory = Inventory(
            version=VERSION, scope=SCOPE, status=status, issues=(WARNING,)
        )
        with pytest.raises(CollectionError):
            await collect(provider, SCOPE)
        assert not provider.observed
    provider = FixtureProvider()
    provider.telemetry = Telemetry(
        version=VERSION, scope=SCOPE, status=Status.UNSUPPORTED, issues=(WARNING,)
    )
    with pytest.raises(CollectionError):
        await collect(provider, SCOPE)
    for status in (Status.FAILED, Status.PARTIAL, Status.EMPTY):
        provider.telemetry = Telemetry(
            version=VERSION,
            scope=SCOPE,
            status=status,
            issues=() if status == Status.EMPTY else (WARNING,),
        )
        assert (await collect(provider, SCOPE))[1].status == status


async def test_telemetry_must_be_unique_and_match_whole_identity():
    provider = FixtureProvider()
    for change in ({"authority": "other"}, {"provider": "other"}):
        scope = Scope(**(SCOPE.model_dump() | change))
        with pytest.raises(ValidationError):
            Inventory(version=VERSION, scope=scope, status=Status.COMPLETE, items=(ROW,))
        provider.telemetry = Telemetry(version=VERSION, scope=scope, status=Status.EMPTY)
        with pytest.raises(CollectionError):
            await collect(provider, SCOPE)
    with pytest.raises(ValidationError):
        Telemetry(version=VERSION, scope=SCOPE, status=Status.COMPLETE, items=(sample(), sample()))
    for field in ("location", "kind", "native_id"):
        foreign = ResourceIdentity(**(ID.model_dump() | {field: "other"}))
        provider.telemetry = Telemetry(
            version=VERSION, scope=SCOPE, status=Status.COMPLETE, items=(sample(identity=foreign),)
        )
        with pytest.raises(CollectionError, match="matching"):
            await collect(provider, SCOPE)


@pytest.mark.parametrize(
    ("field", "item"),
    [
        ("telemetry", sample().model_copy(update={"values": (float("nan"),)})),
        ("telemetry", sample().model_copy(update={"period_seconds": 0})),
        ("telemetry", sample().model_copy(update={"unit": ""})),
        ("inventory", ROW.model_copy(update={"identity": ID.model_copy(update={"native_id": ""})})),
        ("inventory", ROW.model_copy(update={"monthly_cost_usd": float("inf")})),
        ("inventory", ROW.model_copy(update={"tags": {"owner": 1}})),
    ],
)
async def test_unchecked_nested_updates_are_revalidated(field, item):
    provider = FixtureProvider()
    result = getattr(provider, field).model_copy(update={"items": (item,)})
    setattr(provider, field, result)
    with pytest.raises(ValidationError):
        type(result).model_validate(result)
    with pytest.raises(ValidationError):
        await collect(provider, SCOPE)
    assert provider.observed == (field == "telemetry")


async def test_mutated_tags_rejected_before_telemetry():
    provider = FixtureProvider()
    row = Resource(**(ROW.model_dump() | {"tags": {"owner": "lab"}}))
    provider.inventory = Inventory(
        version=VERSION, scope=SCOPE, status=Status.COMPLETE, items=(row,)
    )
    provider.inventory.items[0].tags["owner"] = 1
    with pytest.raises(ValidationError):
        Inventory.model_validate(provider.inventory)
    with pytest.raises(ValidationError):
        await collect(provider, SCOPE)
    assert not provider.observed


def test_revalidate_nested_scope_and_issue():
    result = Inventory(version=VERSION, scope=SCOPE, status=Status.PARTIAL, issues=(WARNING,))
    for change in (
        {"scope": SCOPE.model_copy(update={"authority": ""})},
        {"issues": (WARNING.model_copy(update={"message": ""}),)},
    ):
        with pytest.raises(ValidationError):
            Inventory.model_validate(result.model_copy(update=change))


async def test_explicit_partial_and_zero_survive_collection():
    provider = FixtureProvider()
    missing = sample(metric="writes", complete=False, issue="Timeout", timestamps=(), values=())
    provider.telemetry = Telemetry(
        version=VERSION, scope=SCOPE, status=Status.PARTIAL, items=(sample(), missing)
    )
    _, result = await collect(provider, SCOPE)
    assert result.items[0].values == (0.0,) and result.items[1] == missing
    assert Telemetry.model_validate_json(result.model_dump_json()) == result
