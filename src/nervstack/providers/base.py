"""Read-only collection inside a provider-owned access and worker lifetime."""

from enum import StrEnum
from typing import Protocol

from nervstack.providers.contracts import Inventory, Scope, Status, Telemetry


class Capability(StrEnum):
    INVENTORY = "inventory"
    TELEMETRY = "telemetry"


class Provider(Protocol):
    @property
    def scope(self) -> Scope: ...

    @property
    def capabilities(self) -> frozenset[Capability]: ...

    async def discover(self) -> Inventory: ...

    async def observe(self, inventory: Inventory) -> Telemetry: ...


class CollectionError(Exception):
    """The requested collection cannot safely be used."""


async def collect(provider: Provider, scope: Scope) -> tuple[Inventory, Telemetry]:
    """Check both results against the operation, before dropping any identity fields."""
    if provider.scope != scope:
        raise CollectionError("Unexpected provider or collection scope.")
    if not set(Capability) <= provider.capabilities:
        raise CollectionError("Unsupported collection capability.")
    inventory = Inventory.model_validate(await provider.discover())
    if inventory.scope != scope or inventory.status in (Status.FAILED, Status.UNSUPPORTED):
        raise CollectionError("Inventory unavailable for the requested scope.")

    telemetry = Telemetry.model_validate(await provider.observe(inventory))
    if telemetry.scope != scope or telemetry.status == Status.UNSUPPORTED:
        raise CollectionError("Unexpected telemetry scope or unsupported capability.")
    identities = {item.identity for item in inventory.items}
    if any(item.identity not in identities for item in telemetry.items):
        raise CollectionError("Telemetry has no matching resource.")
    return inventory, telemetry
