"""Allowlisted AWS response fields, collected once inside the inventory workers."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from threading import Lock

from nervstack import aws_runtime
from nervstack import dependencies as dep
from nervstack.dependencies import CLUSTER, DB, EC2, GROUP, LB, NAT, VOLUME
from nervstack.providers.contracts import Inventory, ResourceIdentity, Scope, Status
from nervstack.schemas import ResourceType, utc_now

FINDING_KINDS = frozenset(ResourceType)

MAPPING = "DescribeInstances.BlockDeviceMappings"
ATTACHMENT = "DescribeVolumes.Attachments"
ASSOCIATION = "DescribeTargetGroups.LoadBalancerArns"
FILTERED_GROUP = "DescribeTargetGroups.LoadBalancerArn"
ASSOCIATION_FIELDS = (ASSOCIATION, FILTERED_GROUP)
TARGET = "DescribeTargetHealth.Target"
SNAPSHOT = "DescribeSnapshots.VolumeId"
SUBNET = "DescribeDBInstances.DBSubnetGroup.Subnets"
RDS = "DescribeDBInstances."
SOURCE_DB = RDS + "ReadReplicaSourceDBInstanceIdentifier"
SOURCE_CLUSTER = RDS + "ReadReplicaSourceDBClusterIdentifier"
REPLICAS = RDS + "ReadReplicaDBInstanceIdentifiers"
REPLICA_CLUSTERS = RDS + "ReadReplicaDBClusterIdentifiers"
MEMBER = RDS + "DBClusterIdentifier"
# Each field names its observer kind, peer kind, relationship and direction.
FIELDS = {
    MAPPING: (EC2, VOLUME, "attached_volume", False),
    ATTACHMENT: (VOLUME, EC2, "attached_volume", True),
    SOURCE_DB: (DB, DB, "replicates_from", False),
    SOURCE_CLUSTER: (DB, CLUSTER, "replicates_from", False),
    REPLICAS: (DB, DB, "replicates_from", True),
    REPLICA_CLUSTERS: (DB, CLUSTER, "replicates_from", True),
    MEMBER: (DB, CLUSTER, "member_of_cluster", False),
    SUBNET: (DB, "subnet", "subnet_group_context", False),
    ASSOCIATION: (LB, GROUP, "associated_target_group", False),
    FILTERED_GROUP: (LB, GROUP, "associated_target_group", False),
    TARGET: (GROUP, EC2, "registered_target", False),
}
NETWORK = {
    EC2: "DescribeInstances",
    NAT: "DescribeNatGateways",
    LB: "DescribeLoadBalancers",
    GROUP: "DescribeTargetGroups",
    DB: "DescribeDBInstances.DBSubnetGroup",
}
for kind, operation in NETWORK.items():
    FIELDS[operation + ".VpcId"] = (kind, "vpc", "in_vpc", False)
    if kind in dep.NETWORK:
        FIELDS[operation + ".SubnetId"] = (kind, "subnet", "in_subnet", False)

_PREFIX = {EC2: "i", VOLUME: "vol", "subnet": "subnet", "vpc": "vpc", NAT: "nat"}
_ELB_NAME = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,30}[a-zA-Z0-9])?/[0-9a-f]{16}"


@cache
def _regions():
    return frozenset(aws_runtime.supported_regions())


def validate_scope(scope: Scope):
    if (
        scope.provider != "aws"
        or scope.namespace != "aws"
        or (
            scope.authority != "demo"
            if scope.synthetic
            else not re.fullmatch("[0-9]{12}", scope.authority)
        )
    ):
        raise ValueError("Invalid AWS graph scope.")


def _account(scope):
    # Moto's default account is confined to the synthetic namespace.
    return "123456789012" if scope.synthetic else scope.authority


def _valid(kind, value, region, scope):
    if not isinstance(value, str) or len(value) > 256 or region not in _regions():
        return False
    if kind == VOLUME and value == "vol-ffffffff":
        return False
    if kind in _PREFIX:
        return bool(
            re.fullmatch(_PREFIX[kind] + r"-(?:[0-9a-f]{8}|[0-9a-f]{17})", value)
            and value.split("-")[1].strip("0")
        )
    if kind in (DB, CLUSTER):
        return bool(
            re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]{0,62}", value)
            and "--" not in value
            and not value.endswith("-")
        )
    if kind in (LB, GROUP):
        prefix = f"arn:aws:elasticloadbalancing:{region}:{_account(scope)}:"
        path = r"loadbalancer/(?:app|net|gwy)/" if kind == LB else "targetgroup/"
        return bool(
            value.startswith(prefix) and re.fullmatch(path + _ELB_NAME, value[len(prefix) :])
        )
    return False


def _reference(owner, kind, raw):
    region, scope = owner.location, owner.scope
    if not isinstance(raw, str) or len(raw) > 256:
        return None, "malformed"
    if raw.startswith("arn:"):
        parts = raw.split(":", 5)
        if len(parts) != 6 or parts[1] != "aws" or parts[4] != _account(scope):
            return None, "out_of_scope"
        if kind in (DB, CLUSTER):
            prefix = "db:" if kind == DB else "cluster:"
            if parts[2] != "rds" or not parts[5].startswith(prefix):
                return None, "malformed"
            raw, region = parts[5][len(prefix) :], parts[3]
        elif parts[3] != region:
            return None, "out_of_scope"
    if not _valid(kind, raw, region, scope) or (kind == LB and ":loadbalancer/app/" not in raw):
        return None, "malformed"
    return ResourceIdentity(scope=scope, kind=kind, location=region, native_id=raw), None


@dataclass(frozen=True)
class Fact:
    field: str
    observed_at: datetime
    peer: ResourceIdentity | None = None
    reason: dep.Reason | None = None
    unresolved: bool = False
    device: str | None = None
    port: int | None = None
    target_type: str | None = None


@dataclass
class Record:
    identity: ResourceIdentity
    # Each response gets one local processing time, copied into its immutable facts.
    observed_at: datetime
    complete_replica_lists: set[str] = field(default_factory=set)
    facts: list[Fact] = field(default_factory=list)
    zone: str | None = None
    multi: bool | None = None
    complete: bool = False
    available: bool = False
    root: bool = False
    overflow: bool = False

    def add(self, fact: Fact) -> None:
        if len(self.facts) >= dep.MAX_SOURCE:
            self.overflow = True
        else:
            self.facts.append(fact)

    def gap(self, name: str, reason: dep.Reason, unresolved: bool = False) -> None:
        self.add(Fact(name, self.observed_at, reason=reason, unresolved=unresolved))

    def link(self, name, raw, *, target_type=None, reason=None, **attrs):
        kind = LB if target_type == "alb" and name == TARGET else FIELDS[name][1]
        peer, error = _reference(self.identity, kind, raw)
        if name == MEMBER and peer and peer.location != self.identity.location:
            peer, error = None, "out_of_scope"
        if peer == self.identity:
            peer, error = None, "conflict"
        if not peer:
            self.gap(name, error, True)
        else:
            self.add(
                Fact(
                    name,
                    self.observed_at,
                    peer,
                    reason,
                    bool(reason),
                    target_type=target_type,
                    **attrs,
                )
            )
        return peer

    def items(self, name, rows):
        if not isinstance(rows, list):
            self.gap(name, "missing_field" if rows is None else "malformed")
            return ()
        if len(rows) > dep.MAX_SOURCE:
            self.overflow = True
            return ()
        return rows

    def network(self, row):
        kind = self.identity.kind
        prefix = NETWORK[kind]
        vpc = row.get("VpcId")
        if vpc is not None:
            self.link(prefix + ".VpcId", vpc)
        elif kind != GROUP or row.get("TargetType") != "lambda":
            self.gap(prefix + ".VpcId", "missing_field")
        if kind == GROUP:
            return
        name = SUBNET if kind == DB else prefix + ".SubnetId"
        if kind in (DB, LB):
            key = "SubnetIdentifier" if kind == DB else "SubnetId"
            rows = self.items(name, row.get("Subnets" if kind == DB else "AvailabilityZones"))
            for item in rows:
                self.link(name, item.get(key) if isinstance(item, dict) else None)
        elif "SubnetId" in row:
            self.link(name, row["SubnetId"])
        else:
            self.gap(name, "missing_field")

    def attachments(self, row):
        instance = self.identity.kind == EC2
        name = MAPPING if instance else ATTACHMENT
        placement = row.get("Placement") if instance else row
        zone = placement.get("AvailabilityZone") if isinstance(placement, dict) else None
        if zone is not None:
            if isinstance(zone, str) and re.fullmatch(
                self.identity.location + r"(?:-[a-z0-9-]+)?[a-z]", zone
            ):
                self.zone = zone
            else:
                self.gap(name, "malformed")
                self.zone = "invalid"
        if not instance:
            self.available = row.get("State") == "available"
            self.root = (
                isinstance(row.get("Attachments"), list)
                and len(row["Attachments"]) == 1
                and isinstance(row["Attachments"][0], dict)
                and row["Attachments"][0].get("Device") in ("/dev/sda1", "/dev/xvda")
            )
            if type(row.get("MultiAttachEnabled")) is bool:
                self.multi = row["MultiAttachEnabled"]
            elif "MultiAttachEnabled" in row:
                self.gap(name, "malformed")
        rows = self.items(name, row.get("BlockDeviceMappings" if instance else "Attachments"))
        self.complete = isinstance(rows, list)
        for item in rows:
            if instance and isinstance(item, dict) and "Ebs" not in item and "VirtualName" in item:
                continue
            if not isinstance(item, dict) or instance and not isinstance(item.get("Ebs"), dict):
                self.gap(name, "malformed", True)
                self.complete = False
                continue
            data = item["Ebs"] if instance else item
            device = item.get("DeviceName" if instance else "Device")
            reason = None
            if device is not None and (
                not isinstance(device, str)
                or not re.fullmatch(r"/dev/[a-zA-Z0-9._-]{1,48}", device)
            ):
                device, reason = None, "malformed"
            if data.get("Status" if instance else "State") != "attached":
                reason = "unknown_state"
            if not instance and (
                data.get("VolumeId", self.identity.native_id) != self.identity.native_id
                or self.available
            ):
                reason = "conflict"
            peer = self.link(
                name,
                data.get("VolumeId" if instance else "InstanceId"),
                reason=reason,
                device=device,
            )
            if peer is None:
                self.complete = False

    def database(self, row):
        for name in (SOURCE_DB, SOURCE_CLUSTER, MEMBER):
            key = name.removeprefix(RDS)
            if key in row:
                self.link(name, row[key])
            elif (
                name == SOURCE_DB
                and row.get("ReplicaMode")
                and not row.get(SOURCE_CLUSTER.removeprefix(RDS))
            ):
                self.gap(name, "missing_field", True)
        for name in (REPLICAS, REPLICA_CLUSTERS):
            rows = self.items(name, row.get(name.removeprefix(RDS)))
            valid = isinstance(rows, list)
            for raw in rows:
                if self.link(name, raw) is None:
                    valid = False
            if valid:
                self.complete_replica_lists.add(name)
        group = row.get("DBSubnetGroup")
        if isinstance(group, dict):
            self.network(group)
        else:
            self.gap(SUBNET, "missing_field" if group is None else "malformed")

    def registration(self, target, kind):
        if kind in ("ip", "lambda"):
            self.gap(TARGET, "ip_target" if kind == "ip" else "lambda_target", True)
        elif kind not in ("instance", "alb"):
            self.gap(TARGET, "unsupported_target", True)
        elif not isinstance(target, dict):
            self.gap(TARGET, "malformed", True)
        else:
            port = target.get("Port")
            if port is not None and (type(port) is not int or not 1 <= port <= 65535):
                self.gap(TARGET, "malformed", True)
            else:
                self.link(TARGET, target.get("Id"), target_type=kind, port=port)


class Capture:
    """Bounded side channel for describe results. Never attached to financial metadata."""

    def __init__(self, scope: Scope, clock: Callable[[], datetime] = utc_now):
        self._clock = clock
        validate_scope(scope)
        self.scope = scope
        self.records: dict[ResourceIdentity, Record] = {}
        self.gaps: set[dep.Reason] = set()
        self.lock = Lock()
        self.total = 0
        self.failure = None

    def gap(self, reason: dep.Reason):
        with self.lock:
            self.gaps.add(reason)

    def timestamp(self) -> datetime:
        stamp = self._clock()
        if stamp.utcoffset() is None:
            raise ValueError("Missing observation timezone.")
        return stamp.astimezone(UTC)

    def record(self, kind, region, native, row, *, observed_at=None):
        identity = ResourceIdentity(scope=self.scope, kind=kind, location=region, native_id=native)
        record = Record(identity, observed_at or self.timestamp())
        if kind in (EC2, VOLUME):
            record.attachments(row)
        if kind in dep.NETWORK or kind == GROUP:
            record.network(row)
        if kind == DB:
            record.database(row)
        if kind == "ebs_snapshot":
            record.gap(
                SNAPSHOT,
                "snapshot_lineage_unknown" if row.get("VolumeId") else "missing_field",
                True,
            )
        return record

    def save(self, record: Record):
        with self.lock:
            self.total += len(record.facts)
            if record.overflow or self.total > dep.MAX_FACTS:
                self.failure = "observation_limit"
            elif self.failure:
                return
            elif len(self.records) >= dep.MAX_NODES:
                self.failure = "node_limit"
            elif record.identity in self.records:
                raise aws_runtime.ProviderError("Ambiguous AWS dependency observation.")
            else:
                self.records[record.identity] = record

    def observe(self, kind, region, native, row):
        self.save(self.record(kind, region, native, row))

    def load_balancer(self, region, arn, row):
        if not _valid(LB, arn, region, self.scope):
            raise aws_runtime.ProviderError("Inconsistent load balancer scope.")
        return self.record(LB, region, arn, row)

    def group(self, lb, row):
        arns = row.get("LoadBalancerArns")
        target_type = row.get("TargetType")
        if target_type not in ("instance", "alb", "ip", "lambda"):
            lb.gap(ASSOCIATION, "unsupported_target")
            target_type = "unknown"
        # The describe request itself is filtered by this exact LoadBalancerArn.
        source = ASSOCIATION
        if "LoadBalancerArns" not in row:
            lb.gap(ASSOCIATION, "missing_field")
            source = FILTERED_GROUP
        elif (
            not isinstance(arns, list)
            or len(arns) > dep.MAX_SOURCE
            or lb.identity.native_id not in arns
            or any(not _valid(LB, a, lb.identity.location, self.scope) for a in arns)
        ):
            lb.gap(ASSOCIATION, "conflict", True)
            return None
        peer = lb.link(source, row.get("TargetGroupArn"), target_type=target_type)
        if peer:
            return self.record(
                GROUP, peer.location, peer.native_id, row, observed_at=lb.observed_at
            )
        return None


@dataclass(frozen=True)
class Inputs:
    inventory: Inventory
    capture: Capture
    started_at: datetime

    def build(self, scan_id: str, completed_at: datetime, days: int) -> dep.Snapshot:
        inventory = self.inventory
        if inventory.scope != self.capture.scope or inventory.status in (
            Status.FAILED,
            Status.UNSUPPORTED,
        ):
            raise ValueError("Inconsistent dependency input.")
        header = dict(
            version="1",
            scan_id=scan_id,
            scope=inventory.scope,
            started_at=self.started_at,
            completed_at=completed_at,
            lookback_days=days,
            inventory_complete=inventory.status != Status.PARTIAL,
        )

        def unavailable(reason):
            return dep.Snapshot(**header, nodes=(), edges=(), limitations=(), unavailable=reason)

        if len(inventory.items) > dep.MAX_NODES:
            return unavailable("node_limit")
        inventory = Inventory.model_validate(inventory)
        if any(r.source != "aws.inventory" for r in inventory.items):
            raise ValueError("Unexpected dependency source.")
        if self.capture.failure:
            return unavailable(self.capture.failure)
        if any(len(item.identity.native_id) > 256 for item in inventory.items):
            return unavailable("size_limit")
        try:
            snapshot = _assemble(header, inventory, self.capture)
        except _Limit as exc:
            return unavailable(str(exc))
        if len(snapshot.model_dump_json(exclude_defaults=True).encode()) > dep.MAX_BYTES:
            return unavailable("size_limit")
        return snapshot


class _Limit(Exception):
    pass


def _attachment_conflict(instance, volume, facts, records, findings, attached, devices):
    inst, vol = records.get(instance), records.get(volume)
    names = {f.field for f in facts}
    slots = {f.device for f in facts if f.device}
    # Absence matters only for a fully collected, explicit attachment list.
    for key, record, name in ((instance, inst, MAPPING), (volume, vol, ATTACHMENT)):
        if record and record.complete and key in findings and findings[key].complete:
            if name not in names:
                return True
        if record and record.zone == "invalid":
            return True
    if len(slots) > 1 or any(len(devices[instance, d]) > 1 for d in slots):
        return True
    if vol and (vol.available or (len(attached[volume]) > 1 and vol.multi is not True)):
        return True
    return bool(inst and vol and inst.zone and vol.zone and inst.zone != vol.zone)


def _assemble(header, inventory, capture):
    records = capture.records
    findings = {r.identity: r for r in inventory.items}
    if any(
        not header["started_at"] <= r.discovered_at <= header["completed_at"]
        for r in inventory.items
    ):
        raise ValueError("Inventory outside scan window.")
    if len({i.native_id for i in findings}) != len(findings):
        raise ValueError("Ambiguous financial inventory.")
    # A filtered gp2 root can be described independently of financial selection.
    discovered = set(findings)
    for key, record in records.items():
        if key != record.identity or key.scope != inventory.scope:
            raise ValueError("Out-of-scope relationship observations.")
        if (
            key.kind == VOLUME
            and record.root
            and _valid(VOLUME, key.native_id, key.location, key.scope)
        ):
            discovered.add(key)
        if key.kind == LB and key in findings:
            discovered.update(
                f.peer for f in record.facts if f.field in ASSOCIATION_FIELDS and f.peer in records
            )
    ids = {}

    def index(identity):
        if identity not in ids:
            if len(ids) >= dep.MAX_NODES:
                raise _Limit("node_limit")
            ids[identity] = dep.node_id(identity)
        return ids[identity]

    candidates = defaultdict(set)
    sources = defaultdict(set)
    attached = defaultdict(set)
    devices = defaultdict(set)
    issues = Counter()
    networks = defaultdict(lambda: defaultdict(dict))
    issue_times = {}

    def gap(owner, name, reason, unresolved=False, peer=None, *, stamp=None):
        key = (
            index(owner) if owner else None,
            name,
            reason,
            unresolved,
            index(peer) if peer else None,
        )
        issues[key] += 1
        if stamp is not None:
            issue_times[key] = max(stamp, issue_times.get(key, stamp))

    for reason in capture.gaps:
        gap(None, "inventory", reason)
    for code in {i.code for i in inventory.issues}:
        reason = (
            "permission_denied"
            if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation")
            else "incomplete_inventory"
        )
        issues[None, "inventory", reason, False, None] = 1
    for owner in discovered:
        index(owner)
        record = records.get(owner)
        if not record:
            gap(
                owner,
                "inventory",
                "unsupported_resource"
                if owner.kind in ("elastic_ip", "s3_bucket")
                else "missing_field",
            )
            continue
        if (
            not _valid(owner.kind, owner.native_id, owner.location, owner.scope)
            and owner.kind != "ebs_snapshot"
        ):
            gap(owner, "inventory", "malformed")
            continue
        if len(record.facts) > dep.MAX_SOURCE or record.overflow:
            raise _Limit("observation_limit")
        vpc = next((f.peer for f in record.facts if f.peer and f.peer.kind == "vpc"), None)
        for fact in record.facts:
            if not header["started_at"] <= fact.observed_at <= header["completed_at"]:
                raise ValueError("Relationship observation outside scan window.")
            if fact.peer is None:
                gap(owner, fact.field, fact.reason, fact.unresolved, stamp=fact.observed_at)
                continue
            _, _, relation, reverse = FIELDS[fact.field]
            a, b = (fact.peer, owner) if reverse else (owner, fact.peer)
            index(fact.peer)
            candidates[a, relation, b].add(fact)
            if vpc and fact.peer.kind == "subnet":
                networks[fact.peer][vpc][owner] = fact.observed_at
            if relation == "replicates_from":
                sources[a].add(b)
            if relation == "attached_volume":
                attached[b].add(a)
                if fact.device:
                    devices[a, fact.device].add(b)
    if len(candidates) + len(networks) > dep.MAX_EDGES:
        raise _Limit("edge_limit")

    edges = []
    for subnet, vpcs in networks.items():
        for vpc, reporters in vpcs.items():
            if len(vpcs) > 1:
                gap(subnet, "in_vpc", "conflict", True, vpc)
                continue
            evidence = tuple(
                dep.Evidence(
                    field=NETWORK[r.kind] + ".SubnetVpc",
                    reported_by=index(r),
                    observed_at=reporters[r],
                )
                for r in sorted(reporters, key=index)
            )
            edges.append(
                dep.Edge(
                    source=index(subnet),
                    target=index(vpc),
                    relation="in_vpc",
                    status="observed",
                    evidence=evidence,
                )
            )
    for (a, relation, b), facts in candidates.items():
        conflict = False
        if relation == "replicates_from":
            # Only DB instances have independently described outbound lists.
            # An omitted peer is comparable only within the same regional collection.
            omitted = (
                a.kind == b.kind == DB
                and a.location == b.location
                and a in findings
                and b in findings
                and findings[a].complete
                and findings[b].complete
                and b in records
                and REPLICAS in records[b].complete_replica_lists
                and not any(f.field == REPLICAS for f in facts)
            )
            conflict = len(sources[a]) > 1 or omitted
        if relation == "attached_volume":
            conflict = _attachment_conflict(a, b, facts, records, findings, attached, devices)
        reasons = sorted({f.reason for f in facts if f.reason})
        if conflict or reasons:
            stamp = None if conflict else max(f.observed_at for f in facts if f.reason)
            gap(a, relation, "conflict" if conflict else reasons[0], True, b, stamp=stamp)
            continue
        evidence = tuple(
            sorted(
                (
                    dep.Evidence(
                        field=f.field,
                        device=f.device,
                        port=f.port,
                        reported_by=index(b if FIELDS[f.field][3] else a),
                        observed_at=f.observed_at,
                        target_type=f.target_type,
                    )
                    for f in facts
                ),
                key=lambda e: e.model_dump_json(),
            )
        )
        edges.append(
            dep.Edge(
                source=index(a),
                target=index(b),
                relation=relation,
                status="observed",
                evidence=evidence,
            )
        )

    if sum(len(e.evidence) for e in edges) + sum(issues.values()) > dep.MAX_FACTS:
        raise _Limit("observation_limit")
    nodes = [
        dep.Node(
            id=value,
            identity=i,
            finding=i in findings,
            resolution="discovered" if i in discovered else "referenced",
        )
        for i, value in ids.items()
    ]
    # Derived conflicts and scan-wide gaps are assessed at collection close.
    limitations = [
        dep.Limitation(
            node=n,
            field=f,
            reason=r,
            unresolved=u,
            peer=p,
            count=count,
            observed_at=issue_times.get((n, f, r, u, p), header["completed_at"]),
            timing=None if (n, f, r, u, p) in issue_times else "collection_close",
        )
        for (n, f, r, u, p), count in issues.items()
    ]
    return dep.Snapshot(
        **header,
        nodes=tuple(sorted(nodes, key=lambda n: n.id)),
        edges=tuple(sorted(edges, key=lambda e: e.key)),
        limitations=tuple(sorted(limitations, key=lambda i: i.model_dump_json())),
    )


def validate_snapshot(s: dep.Snapshot, rows, owner, mode, regions):
    """Bind history to real findings and check AWS-specific provenance and locators."""
    validate_scope(s.scope)
    if (
        mode != ("demo" if s.scope.synthetic else "live")
        or owner
        and owner != s.scope.authority
        or not regions
        or len(set(regions)) != len(regions)
        or not set(regions) <= _regions()
    ):
        raise ValueError("Unexpected graph scope.")
    if s.unavailable:
        return
    inventory = {
        (native, kind, None if kind == "s3_bucket" else region)
        for native, kind, region, provider in rows
        if provider == "aws"
    }
    nodes = {n.id: n for n in s.nodes}
    actual = set()
    groups = {}
    required_types = {}
    direct = {e.key for e in s.edges}
    replicas = set()
    counts = Counter()
    for edge in s.edges:
        a, b = nodes[edge.source], nodes[edge.target]
        if edge.relation == "associated_target_group":
            if b.id in groups or len(edge.evidence) != 1:
                raise ValueError("Ambiguous target group.")
            groups[b.id] = edge.evidence[0].target_type
        if edge.relation == "replicates_from":
            if a.id in replicas:
                raise ValueError("Ambiguous replica source.")
            replicas.add(a.id)
        for evidence in edge.evidence:
            reporter = nodes[evidence.reported_by]
            if a.identity.kind == "subnet":
                placement = "subnet_group_context" if reporter.identity.kind == DB else "in_subnet"
                if (
                    evidence.field != NETWORK[reporter.identity.kind] + ".SubnetVpc"
                    or (reporter.id, placement, a.id) not in direct
                    or (reporter.id, "in_vpc", b.id) not in direct
                    or evidence.port
                    or evidence.device
                    or evidence.target_type
                ):
                    raise ValueError("Unsubstantiated subnet context.")
                continue
            if evidence.field not in FIELDS:
                raise ValueError("Unknown relationship field.")
            observer, peer, relation, reverse = FIELDS[evidence.field]
            start, end = (b, a) if reverse else (a, b)
            if evidence.field == TARGET:
                if required_types.setdefault(a.id, evidence.target_type) != evidence.target_type:
                    raise ValueError("Ambiguous registration type.")
                if evidence.target_type == "alb":
                    peer = LB
            if (
                reporter != start
                or start.resolution != "discovered"
                or start.identity.kind != observer
                or end.identity.kind != peer
                or edge.relation != relation
                or evidence.device
                and relation != "attached_volume"
                or evidence.port
                and evidence.field != TARGET
                or (evidence.target_type is not None)
                != (evidence.field in (*ASSOCIATION_FIELDS, TARGET))
                or evidence.field == TARGET
                and evidence.target_type not in ("instance", "alb")
                or peer == LB
                and ":loadbalancer/app/" not in end.identity.native_id
                or not _valid(peer, end.identity.native_id, end.identity.location, s.scope)
                or not _valid(observer, start.identity.native_id, start.identity.location, s.scope)
            ):
                raise ValueError("Inconsistent dependency provenance.")
            counts[start.id] += 1
    root_observations = {
        e.reported_by
        for edge in s.edges
        for e in edge.evidence
        if e.field == ATTACHMENT and e.device in ("/dev/xvda", "/dev/sda1")
    }
    root_observations.update(i.peer for i in s.limitations if i.field == "attached_volume")
    root_observations.update(i.node for i in s.limitations if i.field == ATTACHMENT)
    for n in s.nodes:
        i = n.identity
        if n.finding:
            actual.add((i.native_id, i.kind, i.location))
            if (
                i.kind not in FINDING_KINDS
                or i.kind != "s3_bucket"
                and i.location not in regions
                or i.kind == LB
                and not _valid(LB, i.native_id, i.location, s.scope)
            ):
                raise ValueError("Unexpected finding identity.")
        elif (
            not _valid(i.kind, i.native_id, i.location, s.scope)
            or i.kind not in (DB, CLUSTER)
            and i.location not in regions
            or n.resolution == "discovered"
            and n.id not in root_observations
            and n.id not in groups
        ):
            raise ValueError("Invalid contextual identity.")
    for issue in s.limitations:
        if issue.field in FIELDS:
            if (
                not issue.node
                or nodes[issue.node].identity.kind != FIELDS[issue.field][0]
                or issue.peer
                or nodes[issue.node].resolution != "discovered"
            ):
                raise ValueError("Invalid source for dependency limitation.")
            counts[issue.node] += issue.count
        if issue.field == SNAPSHOT and (
            not issue.node
            or not issue.unresolved
            or issue.peer
            or nodes[issue.node].identity.kind != "ebs_snapshot"
            or issue.count != 1
        ):
            raise ValueError("Invalid snapshot context.")
        if issue.field in dep.RELATIONS:
            sources, targets = dep.RELATIONS[issue.field]
            if (
                not issue.unresolved
                or issue.count != 1
                or not issue.node
                or not issue.peer
                or nodes[issue.node].identity.kind not in sources
                or nodes[issue.peer].identity.kind not in targets
                or (issue.node, issue.field, issue.peer) in direct
            ):
                raise ValueError("Invalid unresolved relationship.")
        if (
            issue.field not in FIELDS
            and issue.field
            not in (SNAPSHOT, "inventory", "attached_volume", "replicates_from", "in_vpc")
            or issue.field == "inventory"
            and (issue.peer or issue.unresolved or issue.count != 1)
        ):
            raise ValueError("Unknown limitation source.")
    if (
        len(rows) != len(inventory)
        or actual != inventory
        or max(counts.values(), default=0) > dep.MAX_SOURCE
        or not required_types.items() <= groups.items()
        or any(nodes[key].resolution != "discovered" for key in groups)
    ):
        raise ValueError("Graph does not match scan inventory.")
