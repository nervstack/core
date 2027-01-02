"""Scan-local relationship evidence. Projections never participate in policy or cost."""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain, islice
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from nervstack.providers.contracts import Instant, ResourceIdentity, Scope

MAX_NODES = 20_000
MAX_EDGES = 50_000
MAX_FACTS = 60_000
MAX_SOURCE = 512
MAX_BYTES = 16 * 1024 * 1024
DETAIL_LIMIT = 12
RESERVED_KEYS = ("dependencies", "_dependencies", "dependency_graph", "_dependency_graph")

# The kind registry is independent of financial ResourceType.
EC2, VOLUME, DB, LB = "ec2_instance", "ebs_volume", "rds_instance", "load_balancer"
GROUP, CLUSTER, NAT = "target_group", "rds_cluster", "nat_gateway"
NETWORK = {EC2, NAT, LB}
RELATIONS = {
    "attached_volume": ({EC2}, {VOLUME}),
    "in_vpc": (NETWORK | {DB, GROUP, "subnet"}, {"vpc"}),
    "in_subnet": (NETWORK, {"subnet"}),
    "subnet_group_context": ({DB}, {"subnet"}),
    "replicates_from": ({DB, CLUSTER}, {DB, CLUSTER}),
    "member_of_cluster": ({DB}, {CLUSTER}),
    "associated_target_group": ({LB}, {GROUP}),
    "registered_target": ({GROUP}, {EC2, LB}),
}

Reason = Literal[
    "missing_field",
    "malformed",
    "unknown_state",
    "conflict",
    "out_of_scope",
    "permission_denied",
    "pagination",
    "lookup_failed",
    "incomplete_inventory",
    "unsupported_resource",
    "snapshot_lineage_unknown",
    "ip_target",
    "lambda_target",
    "unsupported_target",
    "observation_limit",
    "node_limit",
    "edge_limit",
    "size_limit",
]


def node_id(identity: ResourceIdentity) -> str:
    identity = ResourceIdentity.model_validate(identity)
    return hashlib.sha256(identity.canonical().encode("ascii")).hexdigest()


class Contract(BaseModel):
    model_config = ConfigDict(
        strict=True,
        frozen=True,
        extra="forbid",
        revalidate_instances="always",
        hide_input_in_errors=True,
    )


class Node(Contract):
    id: str
    identity: ResourceIdentity
    resolution: Literal["discovered", "referenced"]
    finding: bool

    @model_validator(mode="after")
    def canonical(self) -> Self:
        if self.id != node_id(self.identity) or (self.finding and self.resolution != "discovered"):
            raise ValueError("Invalid graph identity.")
        return self


class Evidence(Contract):
    field: str = Field(max_length=80)
    observed_at: Instant
    reported_by: str
    device: str | None = Field(default=None, pattern=r"^/dev/[a-zA-Z0-9._-]{1,48}$")
    port: int | None = Field(default=None, ge=1, le=65535)
    target_type: Literal["instance", "alb", "ip", "lambda", "unknown"] | None = None


class Edge(Contract):
    source: str
    target: str
    relation: str
    status: Literal["observed"]
    evidence: tuple[Evidence, ...] = Field(min_length=1, max_length=MAX_FACTS)

    @property
    def key(self):
        return (self.source, self.relation, self.target)


class Limitation(Contract):
    node: str | None
    field: str
    reason: Reason
    observed_at: Instant
    timing: Literal["collection_close"] | None = None
    unresolved: bool = False
    peer: str | None = None
    count: int = Field(default=1, ge=1, le=MAX_SOURCE)


class Snapshot(Contract):
    version: Literal["1"]
    scan_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    scope: Scope
    started_at: Instant
    completed_at: Instant
    lookback_days: int = Field(ge=7, le=90)
    inventory_complete: bool
    unavailable: Literal["node_limit", "edge_limit", "size_limit", "observation_limit"] | None = (
        None
    )
    nodes: tuple[Node, ...] = Field(max_length=MAX_NODES)
    edges: tuple[Edge, ...] = Field(max_length=MAX_EDGES)
    limitations: tuple[Limitation, ...] = Field(max_length=MAX_FACTS)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        nodes = {n.id: n for n in self.nodes}
        if (
            self.started_at > self.completed_at
            or len(nodes) != len(self.nodes)
            or any(n.identity.scope != self.scope for n in self.nodes)
            or self.unavailable
            and (nodes or self.edges or self.limitations)
        ):
            raise ValueError("Inconsistent graph scope or window.")
        findings = [n.identity.native_id for n in self.nodes if n.finding]
        if len(findings) != len(set(findings)):
            raise ValueError("Ambiguous graph finding.")
        keys = set()
        used = set()
        total = 0
        for edge in self.edges:
            a, b = nodes.get(edge.source), nodes.get(edge.target)
            if (
                not a
                or not b
                or a == b
                or edge.key in keys
                or edge.relation not in RELATIONS
                or a.identity.kind not in RELATIONS[edge.relation][0]
                or b.identity.kind not in RELATIONS[edge.relation][1]
                or (
                    edge.relation != "replicates_from"
                    and a.identity.location != b.identity.location
                )
                or len(set(edge.evidence)) != len(edge.evidence)
                or any(
                    e.reported_by not in nodes
                    or nodes[e.reported_by].resolution != "discovered"
                    or not self.started_at <= e.observed_at <= self.completed_at
                    for e in edge.evidence
                )
            ):
                raise ValueError("Invalid dependency edge.")
            used.update((edge.source, edge.target))
            keys.add(edge.key)
            total += len(edge.evidence)
        issues = set()
        for issue in self.limitations:
            key = (issue.node, issue.field, issue.reason, issue.peer, issue.unresolved)
            if (
                key in issues
                or issue.node is not None
                and issue.node not in nodes
                or issue.peer is not None
                and issue.peer not in nodes
                or (issue.timing == "collection_close" and issue.observed_at != self.completed_at)
                or not self.started_at <= issue.observed_at <= self.completed_at
            ):
                raise ValueError("Invalid graph limitation.")
            issues.add(key)
            used.update((issue.node, issue.peer))
            total += issue.count
        if total > MAX_FACTS or any(
            n.resolution == "referenced" and n.id not in used for n in self.nodes
        ):
            raise ValueError("Invalid relationship coverage.")
        return self


@dataclass(frozen=True)
class Traversal:
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    truncated: bool


class Graph:
    """Indexed queries over a validated snapshot. No implicit transitive relations."""

    def __init__(self, snapshot: Snapshot):
        self.snapshot = Snapshot.model_validate(snapshot)
        self._nodes = {n.id: n for n in self.snapshot.nodes}
        self._findings = {n.identity.native_id: n.id for n in self.snapshot.nodes if n.finding}
        self._out = defaultdict(list)
        self._in = defaultdict(list)
        self._issues = defaultdict(list)
        for edge in sorted(self.snapshot.edges, key=lambda e: e.key):
            self._out[edge.source].append(edge)
            self._in[edge.target].append(edge)
        for issue in self.snapshot.limitations:
            self._issues[issue.node].append(issue)
            if issue.peer and issue.peer != issue.node:
                self._issues[issue.peer].append(issue)

    def node(self, key: str | ResourceIdentity) -> Node:
        return self._nodes[node_id(key) if isinstance(key, ResourceIdentity) else key]

    def incoming(self, key: str) -> tuple[Edge, ...]:
        return tuple(self._in.get(self.node(key).id, ()))

    def outgoing(self, key: str) -> tuple[Edge, ...]:
        return tuple(self._out.get(self.node(key).id, ()))

    def neighbors(self, key: str) -> tuple[Node, ...]:
        keys = {e.source for e in self.incoming(key)} | {e.target for e in self.outgoing(key)}
        return tuple(self.node(k) for k in sorted(keys))

    def traverse(
        self,
        key: str,
        *,
        direction: Literal["upstream", "downstream"],
        relations: set[str],
        depth: int = 1,
        max_nodes: int = 500,
        max_edges: int = 1000,
    ) -> Traversal:
        if (
            direction not in ("upstream", "downstream")
            or not isinstance(relations, (set, frozenset))
            or not relations
            or not relations <= RELATIONS.keys()
            or any(
                type(n) is not int or not 1 <= n <= bound
                for n, bound in ((depth, 5), (max_nodes, 500), (max_edges, 1000))
            )
        ):
            raise ValueError("Invalid traversal bounds or relation selection.")
        nodes = {key: self.node(key)}
        edges = []
        queue = deque([(key, 0)])
        downstream = direction == "downstream"
        while queue:
            current, level = queue.popleft()
            if level >= depth:
                continue
            for edge in (self._out if downstream else self._in).get(current, ()):
                if edge.relation not in relations:
                    continue
                other = edge.target if downstream else edge.source
                if len(edges) >= max_edges or other not in nodes and len(nodes) >= max_nodes:
                    return Traversal(tuple(nodes.values()), tuple(edges), True)
                edges.append(edge)
                if other not in nodes:
                    nodes[other] = self.node(other)
                    queue.append((other, level + 1))
        return Traversal(tuple(nodes.values()), tuple(edges), False)

    def summary(self) -> dict:
        s = self.snapshot
        if s.unavailable:
            return unknown(s.unavailable)
        reasons = {i.reason for i in s.limitations}
        if not s.inventory_complete:
            reasons.add("incomplete_inventory")
        discovered = sum(n.resolution == "discovered" for n in s.nodes)
        return dict(
            state="partial" if reasons else "available",
            discovered=discovered,
            referenced=len(s.nodes) - discovered,
            observed=len(s.edges),
            unresolved=sum(i.count for i in s.limitations if i.unresolved),
            other_dependencies_unknown=True,
            inventory_complete=s.inventory_complete,
            collection_complete=not any(
                i.reason
                in {
                    "missing_field",
                    "malformed",
                    "permission_denied",
                    "pagination",
                    "lookup_failed",
                    "incomplete_inventory",
                }
                for i in s.limitations
            ),
            limitations=sorted(reasons),
        )

    def detail(self, native_id: str) -> dict:
        key = self._findings.get(native_id)
        if key is None:
            return unknown(self.snapshot.unavailable)
        incoming, outgoing = self._in.get(key, ()), self._out.get(key, ())
        direct = []
        groups = []
        for e in islice(chain(outgoing, incoming), DETAIL_LIMIT):
            peer = self.node(e.target if e.source == key else e.source)
            direct.append(
                dict(
                    direction="outgoing" if e.source == key else "incoming",
                    relation=e.relation,
                    node_id=peer.id,
                    kind=peer.identity.kind,
                    resolution=peer.resolution,
                    evidence_count=len(e.evidence),
                )
            )
            if e.relation == "associated_target_group":
                groups.append(peer.id)

        # Group registrations are contextual, never direct load balancer edges.
        def registrations() -> Iterable[dict]:
            for group in groups:
                for edge in self._out.get(group, ()):
                    if edge.relation == "registered_target":
                        peer = self.node(edge.target)
                        yield dict(
                            group=group,
                            node_id=peer.id,
                            kind=peer.identity.kind,
                            resolution=peer.resolution,
                            registrations=len(edge.evidence),
                        )

        targets = list(islice(registrations(), DETAIL_LIMIT + 1))
        issues = [
            i
            for k in (
                None,
                key,
                *(e.target for e in outgoing if e.relation == "associated_target_group"),
            )
            for i in self._issues.get(k, ())
        ]
        unresolved = [i for i in issues if i.unresolved]
        reasons = {i.reason for i in issues}
        if not self.snapshot.inventory_complete:
            reasons.add("incomplete_inventory")
        return dict(
            state="partial" if reasons else "available",
            node_id=key,
            incoming=len(incoming),
            outgoing=len(outgoing),
            direct=direct,
            truncated=len(incoming) + len(outgoing) > len(direct)
            or len(targets) > DETAIL_LIMIT
            or len(unresolved) > DETAIL_LIMIT,
            registrations=targets[:DETAIL_LIMIT],
            limitations=sorted(reasons),
            unresolved=sum(i.count for i in unresolved),
            unresolved_evidence=[
                dict(field=i.field, reason=i.reason, resolution="unresolved", count=i.count)
                for i in unresolved[:DETAIL_LIMIT]
            ],
            other_dependencies_unknown=True,
        )


def unknown(reason: str | None = None) -> dict:
    return dict(
        state="unavailable" if reason else "unverified",
        limitations=[reason or "missing_or_invalid_history"],
        other_dependencies_unknown=True,
    )
