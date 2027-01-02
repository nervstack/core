"""Offline graph evidence, adversarial history and scanner regressions."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from pydantic import ValidationError

from nervstack import aws_runtime
from nervstack import dependencies as dep
from nervstack.config import Settings
from nervstack.paths import PathError
from nervstack.providers import aws
from nervstack.providers import relationships as rel
from nervstack.providers.contracts import Inventory, Resource, ResourceIdentity, Scope, Status
from nervstack.scanners.network_s3 import NetworkS3Scanner
from nervstack.schemas import ResourceFinding, ScanReport
from nervstack.storage.lakehouse import FinOpsLakehouse, managed_storage

NOW = datetime(2026, 12, 1, tzinfo=UTC)
EAST, WEST = "us-east-1", "us-west-2"
LIVE = Scope(provider="aws", namespace="aws", authority="111111111111", synthetic=False)
INSTANCE, SECOND, VOLUME, ROOT = "i-12345678", "i-12345679", "vol-12345678", "vol-87654321"
NET = dict(VpcId="vpc-12345678", SubnetId="subnet-12345678")
LB_PREFIX = "arn:aws:elasticloadbalancing:us-east-1:111111111111:"
LB = LB_PREFIX + "loadbalancer/net/demo/0123456789abcdef"
ALB = LB_PREFIX + "loadbalancer/app/other/abcdef0123456789"
GROUP = LB_PREFIX + "targetgroup/group/0123456789abcde"
DB = dict(
    ReadReplicaDBInstanceIdentifiers=[],
    ReadReplicaDBClusterIdentifiers=[],
    DBSubnetGroup=dict(VpcId=NET["VpcId"], Subnets=[dict(SubnetIdentifier=NET["SubnetId"])]),
)


def inputs(*rows, scope=LIVE, partial=False, capture=None):
    captured = capture or rel.Capture(scope, lambda: NOW)
    items = []
    for kind, native, region, raw in rows:
        identity = ResourceIdentity(scope=scope, kind=kind, location=region, native_id=native)
        if raw is not None:
            captured.observe(kind, region, native, raw)
        items.append(
            Resource(
                identity=identity,
                source="aws.inventory",
                discovered_at=NOW,
                complete=not partial,
                monthly_cost_usd=1,
            )
        )
    inventory = Inventory(
        version="1",
        scope=scope,
        status=Status.PARTIAL if partial else Status.COMPLETE,
        items=tuple(items),
    )
    return rel.Inputs(inventory, captured, NOW)


def build(*rows, **kwargs):
    data = inputs(*rows, **kwargs)
    snapshot = data.build("test", NOW + timedelta(seconds=1), 14)
    rel.validate_snapshot(
        snapshot,
        [(n, k, r, "aws") for k, n, r, _ in rows],
        None,
        "live" if not data.inventory.scope.synthetic else "demo",
        [EAST, WEST],
    )
    return dep.Graph(snapshot)


def instance(*volumes, native=INSTANCE):
    return (
        dep.EC2,
        native,
        EAST,
        dict(
            **NET,
            Placement={"AvailabilityZone": EAST + "a"},
            BlockDeviceMappings=[
                dict(DeviceName=device, Ebs=dict(VolumeId=volume, Status="attached"))
                for device, volume in volumes
            ],
        ),
    )


def volume(*ids, state="attached", **attrs):
    return (
        dep.VOLUME,
        VOLUME,
        EAST,
        dict(
            State="in-use",
            Attachments=[
                dict(InstanceId=key, Device="/dev/sdf", VolumeId=VOLUME, State=state) for key in ids
            ],
            **attrs,
        ),
    )


def links(graph, relation):
    return [
        (graph.node(e.source).identity.native_id, graph.node(e.target).identity.native_id)
        for e in graph.snapshot.edges
        if e.relation == relation
    ]


def test_identity_and_stable_promotion():
    row = instance(("/dev/xvda", ROOT), ("/dev/sdf", VOLUME))
    one = build(row)
    v = next(n for n in one.snapshot.nodes if n.identity.native_id == VOLUME)
    assert not v.finding and v.resolution == "referenced"
    assert v.id == dep.node_id(ResourceIdentity.model_validate_json(v.identity.canonical()))
    assert (
        len(
            {
                v.id,
                *(
                    dep.node_id(v.identity.model_copy(update=change))
                    for change in (
                        dict(kind=dep.EC2),
                        dict(location=WEST),
                        dict(scope=aws.DEMO),
                        dict(scope=LIVE.model_copy(update={"authority": "222222222222"})),
                        dict(scope=LIVE.model_copy(update={"synthetic": True})),
                        dict(scope=LIVE.model_copy(update={"namespace": "another"})),
                    )
                ),
            }
        )
        == 7
    )
    with pytest.raises(ValidationError):
        dep.node_id(v.identity.model_copy(update={"native_id": " " + VOLUME}))
    both = build(row, volume(INSTANCE))
    assert both.snapshot == build(volume(INSTANCE), row).snapshot
    assert both.node(v.identity).resolution == "discovered"
    assert len(both.incoming(v.id)[0].evidence) == 2
    assert both.detail(VOLUME)["incoming"] == 1 and both.detail(INSTANCE)["outgoing"] == 4
    assert sum(n.finding for n in both.snapshot.nodes) == 2
    assert set(links(both, "attached_volume")) == {(INSTANCE, VOLUME), (INSTANCE, ROOT)}


@pytest.mark.parametrize("state", ["attaching", "detached", "detaching", "unknown", None])
def test_transition_never_becomes_an_edge(state):
    graph = build(instance(("/dev/sdf", VOLUME)), volume(INSTANCE, state=state))
    assert not links(graph, "attached_volume")
    assert graph.summary()["unresolved"] == graph.detail(VOLUME)["unresolved"] == 1
    assert "unknown_state" in graph.detail(INSTANCE)["limitations"]


def test_attachment_conflicts_partial_and_multi_attach():
    for inst, vol in (
        (instance(), volume(INSTANCE)),
        (instance(("/dev/sdg", VOLUME)), volume(INSTANCE)),
        (instance(("/dev/sdf", VOLUME)), volume(INSTANCE, AvailabilityZone=EAST + "b")),
        (instance(("/dev/sdf", VOLUME)), volume(INSTANCE, AvailabilityZone=WEST + "a")),
        (instance(("/dev/sdf", VOLUME)), volume(SECOND, MultiAttachEnabled=False)),
    ):
        graph = build(inst, vol)
        assert not links(graph, "attached_volume")
        assert "conflict" in graph.detail(INSTANCE)["limitations"]
    graph = build(instance(), volume(INSTANCE), partial=True)
    assert links(graph, "attached_volume") == [(INSTANCE, VOLUME)]
    assert graph.summary()["state"] == "partial"
    graph = build(volume(INSTANCE, SECOND, MultiAttachEnabled=True))
    assert set(links(graph, "attached_volume")) == {(INSTANCE, VOLUME), (SECOND, VOLUME)}
    assert not links(build(volume(INSTANCE, SECOND, MultiAttachEnabled=False)), "attached_volume")
    assert build(volume("not-an-instance")).detail(VOLUME)["unresolved"] == 1
    row = instance()
    row[-1]["BlockDeviceMappings"] = [{"VirtualName": "ephemeral0"}, None]
    assert build(row).summary()["unresolved"] == 1


@pytest.mark.parametrize("source", [VOLUME, "vol-ffffffff", "vol-00000000000000000", None])
def test_snapshot_never_resolves_even_when_volume_present(source):
    graph = build(("ebs_snapshot", "snap-12345678", EAST, dict(VolumeId=source)), volume())
    assert not graph.snapshot.edges and len(graph.snapshot.nodes) == 2
    assert graph.summary()["unresolved"] == 1


def test_network_has_no_traffic_or_endpoint_inference():
    graph = build(
        instance(),
        (dep.NAT, "nat-12345678", EAST, dict(**NET, has_s3_gateway_endpoint=True)),
        (dep.DB, "main", EAST, dict(**DB, MultiAZ=True)),
    )
    assert {e.relation for e in graph.snapshot.edges} == {
        "in_vpc",
        "in_subnet",
        "subnet_group_context",
    }
    assert {a for a, b in links(graph, "in_subnet")} == {INSTANCE, "nat-12345678"}
    assert links(graph, "subnet_group_context") == [("main", NET["SubnetId"])]
    assert graph.summary()["referenced"] == 2


def test_cross_region_and_replica_corroboration():
    arn = "arn:aws:rds:us-west-2:111111111111:db:primary"
    replica = (dep.DB, "replica", EAST, DB | dict(ReadReplicaSourceDBInstanceIdentifier=arn))
    main = (
        dep.DB,
        "primary",
        WEST,
        DB
        | dict(
            ReadReplicaDBInstanceIdentifiers=["arn:aws:rds:us-east-1:111111111111:db:replica"],
            ReadReplicaDBClusterIdentifiers=["child-cluster"],
        ),
    )
    graph = build(replica, main)
    edges = [e for e in graph.snapshot.edges if e.relation == "replicates_from"]
    assert len(edges) == 2 and sorted(len(e.evidence) for e in edges) == [1, 2]
    assert ("child-cluster", "primary") in links(graph, "replicates_from")
    replica[-1]["ReadReplicaSourceDBInstanceIdentifier"] = "primary"
    graph = build(replica, (dep.DB, "primary", WEST, DB))
    matches = [n for n in graph.snapshot.nodes if n.identity.native_id == "primary"]
    assert {(n.identity.location, n.resolution) for n in matches} == {
        (EAST, "referenced"),
        (WEST, "discovered"),
    }
    cluster = build(
        (
            dep.DB,
            "replica",
            EAST,
            DB | dict(ReadReplicaSourceDBClusterIdentifier="primary", DBClusterIdentifier="member"),
        )
    )
    assert links(cluster, "member_of_cluster") == [("replica", "member")]
    assert links(cluster, "replicates_from") == [("replica", "primary")]
    assert all(
        n.identity.kind == dep.CLUSTER
        for n in cluster.snapshot.nodes
        if n.identity.native_id in {"primary", "member"}
    )


@pytest.mark.parametrize(
    "raw",
    [
        "arn:aws:rds:us-east-1:222222222222:db:main",
        "arn:aws-cn:rds:us-east-1:111111111111:db:main",
        "arn:aws:ec2:us-east-1:111111111111:db:main",
        "arn:aws:rds:us-east-1:111111111111:cluster:main",
        "arn:aws:rds:us-test-1:111111111111:db:main",
        "10.0.0.8",
        "db:x",
        "",
        None,
        "replica",
    ],
)
def test_invalid_source_never_joined(raw):
    graph = build((dep.DB, "replica", EAST, DB | dict(ReadReplicaSourceDBInstanceIdentifier=raw)))
    assert not links(graph, "replicates_from")
    assert graph.detail("replica")["unresolved"] == 1
    assert "222222222222" not in graph.snapshot.model_dump_json()


def test_replication_conflicts_and_bounded_cycle():
    a = (
        dep.DB,
        "a",
        EAST,
        DB
        | dict(ReadReplicaDBInstanceIdentifiers=["b"], ReadReplicaSourceDBInstanceIdentifier="b"),
    )
    b = (
        dep.DB,
        "b",
        EAST,
        DB
        | dict(ReadReplicaSourceDBInstanceIdentifier="a", ReadReplicaDBInstanceIdentifiers=["a"]),
    )
    graph = build(a, b)
    key = graph.detail("a")["node_id"]
    opts = dict(relations={"replicates_from"}, depth=5)
    for direction in ("upstream", "downstream"):
        result = graph.traverse(key, direction=direction, **opts)
        assert len(result.nodes) == len(result.edges) == 2 and not result.truncated
        assert graph.traverse(key, direction=direction, max_edges=1, **opts).truncated
        assert graph.traverse(key, direction=direction, max_nodes=1, **opts).truncated
    assert len(graph.neighbors(key)) == 3
    for change in (
        dict(depth=6),
        dict(depth=True),
        dict(max_edges=1001),
        dict(max_nodes=501),
        dict(relations={"all"}),
        dict(relations=set()),
        dict(direction="sideways"),
    ):
        with pytest.raises(ValueError):
            graph.traverse(key, **(opts | dict(direction="upstream") | change))
    b[-1]["ReadReplicaSourceDBInstanceIdentifier"] = "third"
    graph = build(a, b)
    assert links(graph, "replicates_from") == [("a", "b")]
    assert "conflict" in graph.detail("b")["limitations"]


def elb(tmp_path, types, responses, *, timer=lambda: NOW):
    capture = rel.Capture(LIVE, timer)
    scanner = NetworkS3Scanner(
        settings=Settings(data_dir=tmp_path, demo_mode=True), capture=capture
    )
    client = Mock()
    client.can_paginate.return_value = False
    client.describe_load_balancers.return_value = {
        "LoadBalancers": [
            dict(
                LoadBalancerArn=LB,
                VpcId=NET["VpcId"],
                AvailabilityZones=[dict(SubnetId=NET["SubnetId"])],
            )
        ]
    }
    client.describe_target_groups.return_value = {
        "TargetGroups": [
            dict(
                TargetGroupArn=GROUP + str(i),
                LoadBalancerArns=[LB],
                TargetType=kind,
                VpcId=NET["VpcId"],
            )
            for i, kind in enumerate(types)
        ]
    }
    client.describe_tags.return_value = {"TagDescriptions": []}
    client.describe_target_health.side_effect = responses
    return scanner, client, capture


def health(*targets):
    return {
        "TargetHealthDescriptions": [{"Target": {"Id": key, "Port": port}} for key, port in targets]
    }


def test_single_elb_pass_counts_and_privacy(tmp_path):
    scanner, client, capture = elb(
        tmp_path,
        ["instance", "alb", "ip", "lambda", "other"],
        [
            health((INSTANCE, 80), (INSTANCE, 81), (INSTANCE, 80)),
            health((ALB, 443)),
            health(("10.0.0.8", 80)),
            health(("arn:aws:lambda:private", 1)),
            health((SECOND, 80)),
        ],
    )
    (row,) = scanner._fetch_load_balancers(client, EAST)
    assert row.metadata["registered_targets"] == 7
    assert (
        client.describe_target_groups.call_count == 1
        and client.describe_target_health.call_count == 5
    )
    graph = build((dep.LB, LB, EAST, None), instance(), (dep.LB, ALB, EAST, None), capture=capture)
    assert len(links(graph, "associated_target_group")) == 5
    assert set(links(graph, "registered_target")) == {(GROUP + "0", INSTANCE), (GROUP + "1", ALB)}
    detail = graph.detail(LB)
    assert {t["registrations"] for t in detail["registrations"]} == {1, 2}
    assert all(t["resolution"] == "discovered" for t in detail["registrations"])
    assert detail["unresolved"] == 3
    assert set(detail["limitations"]) == {"ip_target", "lambda_target", "unsupported_target"}
    assert LIVE.authority not in json.dumps(detail)
    assert "10.0.0.8" not in graph.snapshot.model_dump_json()
    assert "arn:aws:lambda" not in graph.snapshot.model_dump_json()


def error(code):
    return ClientError({"Error": {"Code": code, "Message": "private"}}, "DescribeTargetHealth")


@pytest.mark.parametrize(
    ("response", "reason"),
    [(error("AccessDenied"), "permission_denied"), ({}, "missing_field"), (health(), None)],
)
def test_partial_target_health(tmp_path, response, reason):
    scanner, client, capture = elb(tmp_path, ["instance"] * 2, [health((INSTANCE, 80)), response])
    (row,) = scanner._fetch_load_balancers(client, EAST)
    assert row.metadata["registered_targets"] == (None if reason else 1)
    graph = build((dep.LB, LB, EAST, None), capture=capture)
    assert links(graph, "registered_target") == [(GROUP + "0", INSTANCE)]
    assert graph.summary()["collection_complete"] is (reason is None)
    if reason:
        assert reason in graph.detail(LB)["limitations"]
    assert "private" not in graph.snapshot.model_dump_json()


@pytest.mark.parametrize(
    "failure",
    [
        aws_runtime.ProviderError("limit"),
        aws_runtime.AWSReadOnlyViolation("ec2", "Write"),
        aws_runtime.AuthenticationError("expired"),
        error("ExpiredToken"),
    ],
)
def test_fatal_target_failures(tmp_path, failure):
    scanner, client, _ = elb(tmp_path, ["instance"], [failure])
    with pytest.raises((aws_runtime.ProviderError, aws_runtime.AWSReadOnlyViolation)):
        scanner._fetch_load_balancers(client, EAST)


def test_bad_association_and_pagination(tmp_path):
    for key, value in (
        ("TargetGroupArn", GROUP.replace(LIVE.authority, "222222222222") + "0"),
        ("LoadBalancerArns", [ALB]),
        ("TargetGroupArn", "not-an-arn"),
    ):
        scanner, client, capture = elb(tmp_path, ["instance"], [])
        client.describe_target_groups.return_value["TargetGroups"][0][key] = value
        (row,) = scanner._fetch_load_balancers(client, EAST)
        assert row.metadata["registered_targets"] is None
        client.describe_target_health.assert_not_called()
        assert build((dep.LB, LB, EAST, None), capture=capture).summary()["unresolved"] == 1
    scanner, client, capture = elb(tmp_path, ["instance"], [health((INSTANCE, 80))])
    client.describe_target_groups.return_value["NextMarker"] = "more"
    (row,) = scanner._fetch_load_balancers(client, EAST)
    assert row.metadata["registered_targets"] is None
    graph = build((dep.LB, LB, EAST, None), capture=capture)
    assert "pagination" in graph.summary()["limitations"] and links(graph, "registered_target")


def report(data):
    return ScanReport(
        scan_id="saved",
        started_at=NOW,
        completed_at=NOW + timedelta(minutes=2),
        regions=[EAST, WEST],
        account_mode="live",
        lookback_days=14,
        inventory_complete=True,
        findings=[
            ResourceFinding(
                resource_id=r.identity.native_id,
                resource_type=r.identity.kind,
                region=r.identity.location,
                discovered_at=NOW,
                monthly_cost_usd=1,
                estimated_monthly_savings_usd=0,
                metadata={"dependencies": {"state": "forged"}},
            )
            for r in data.inventory.items
        ],
    )


def test_atomic_replacement_revalidation_and_legacy(tmp_path):
    data = inputs(instance(("/dev/sdf", VOLUME)), volume(INSTANCE))
    settings = Settings(data_dir=tmp_path)
    with FinOpsLakehouse(settings) as lake:
        first = report(data)
        lake.ingest_report(first, dependencies=data)
        original = lake.get_dependency_graph().snapshot
        assert original == data.build("saved", first.completed_at, 14)
        second = inputs(instance())
        with pytest.raises(ValueError):
            lake.ingest_report(report(second), dependencies=data)
        assert lake.get_dependency_graph().snapshot == original
        with pytest.raises(ValueError):
            lake.ingest_report(first, dependencies=original)
        with pytest.raises(ValueError):
            lake.ingest_report(first, dependencies=inputs(instance(), scope=aws.DEMO))
        assert lake.get_scan_trend()[0]["total_monthly_spend_usd"] == 2
        assert "dependencies" not in lake.get_top_offenders()[0]["metadata"]
        assert set(lake.export_parquet_lake("saved")) == {"findings", "metrics"}
    before = settings.duckdb_path.read_bytes()
    with FinOpsLakehouse(settings, read_only=True) as lake:
        assert lake.get_dependency_graph("saved").snapshot == original
        detail = lake.get_live_report("saved", 1)
        assert detail["dependencies"]["discovered"] == 2
        assert detail["offenders"][0]["metadata"] is None
        assert LIVE.authority not in json.dumps(detail["offenders"][0]["dependencies"])
        with pytest.raises(ValueError):
            lake.get_dependency_graph("../bad")
    assert settings.duckdb_path.read_bytes() == before
    with FinOpsLakehouse(settings) as lake:
        lake.ingest_report(report(second), dependencies=second)
        assert lake.get_dependency_graph().summary()["discovered"] == 1
        assert lake.get_top_offenders()[0]["dependencies"]["outgoing"] == 2
        lake.ingest_report(first)
        assert lake.get_dependency_graph() is None
        lake._conn.execute("DROP TABLE scan_dependencies")
    before = settings.duckdb_path.read_bytes()
    with FinOpsLakehouse(settings, read_only=True) as lake:
        assert lake.get_live_report(None, 1)["dependencies"]["state"] == "unverified"
        assert "incoming" not in lake.get_top_offenders()[0]["dependencies"]
    assert settings.duckdb_path.read_bytes() == before


def test_history_rejects_corrupt_snapshots(tmp_path):
    data = inputs(instance(("/dev/sdf", VOLUME)), volume(INSTANCE))
    with FinOpsLakehouse(Settings(data_dir=tmp_path)) as lake:
        lake.ingest_report(report(data), dependencies=data)
        sql = lake._conn.execute
        raw = sql("SELECT snapshot_json FROM scan_dependencies").fetchone()[0]

        def tamper(change):
            saved = json.loads(raw)
            change(saved)
            return json.dumps(saved, separators=(",", ":"))

        for bad in (
            raw.replace('{"version":', '{"version":"1","version":'),
            tamper(lambda g: g.update(version="2")),
            tamper(lambda g: g.update(scan_id="wrong")),
            tamper(lambda g: g.update(observed=99)),
            tamper(lambda g: g.update(lookback_days=30)),
            tamper(lambda g: g["nodes"][0].update(id="different")),
            tamper(lambda g: g["nodes"].append(g["nodes"][0])),
            tamper(lambda g: g["edges"].append(g["edges"][0])),
            tamper(lambda g: g["edges"][0].update(target="missing")),
            tamper(lambda g: g["edges"][0].update(target=g["edges"][0]["source"])),
            tamper(lambda g: g["edges"][0].update(relation="communicates_with")),
            tamper(lambda g: g["edges"][0].update(relation="replicates_from")),
            tamper(lambda g: g["edges"][0]["evidence"][0].update(field="private")),
            tamper(
                lambda g: g["edges"][0]["evidence"][0].update(observed_at="2020-01-01T00:00:00Z")
            ),
            tamper(lambda g: g["scope"].update(synthetic=True)),
            tamper(lambda g: g["scope"].update(authority="222222222222")),
        ):
            sql("UPDATE scan_dependencies SET snapshot_json=?", [bad])
            assert lake.get_dependency_graph() is None
        sql("UPDATE scan_dependencies SET snapshot_json=repeat('x',?)", [dep.MAX_BYTES + 1])
        assert lake.get_dependency_graph() is None
        sql("UPDATE scan_dependencies SET snapshot_json=?", [raw])
        assert lake.get_dependency_graph()
        sql("DELETE FROM findings WHERE resource_id=?", [VOLUME])
        assert lake.get_live_report("saved", 1)["dependencies"]["state"] == "unverified"


@pytest.mark.parametrize(
    "ddl",
    [
        "CREATE VIEW scan_dependencies AS SELECT 'x' scan_id, 'y' snapshot_json",
        "CREATE TABLE scan_dependencies(scan_id VARCHAR,snapshot_json VARCHAR NOT NULL)",
        "CREATE TABLE scan_dependencies(scan_id VARCHAR PRIMARY KEY,"
        "snapshot_json INTEGER NOT NULL)",
    ],
)
def test_optional_table_must_match(tmp_path, ddl):
    settings = Settings(data_dir=tmp_path)
    with FinOpsLakehouse(settings) as lake:
        lake._conn.execute("DROP TABLE scan_dependencies")
        lake._conn.execute(ddl)
    with pytest.raises(PathError, match="dependency table"):
        FinOpsLakehouse(settings, read_only=True)


def test_managed_account_and_nested_corruption(tmp_path):
    data = inputs(instance())
    with FinOpsLakehouse(managed_storage(Settings(data_dir=tmp_path), "222222222222")) as lake:
        with pytest.raises(ValueError):
            lake.ingest_report(report(data), dependencies=data)
        assert not lake.get_scan_trend()
    data.inventory.items[0].attributes["x"] = object()
    with pytest.raises(ValidationError):
        data.build("test", NOW, 14)
    snapshot = build(instance()).snapshot
    edge = snapshot.edges[0]
    for stamp in (NOW.replace(tzinfo=None), NOW - timedelta(days=1)):
        evidence = edge.evidence[0].model_copy(update={"observed_at": stamp})
        corrupted = edge.model_copy(update={"evidence": (evidence,)})
        with pytest.raises(ValidationError):
            dep.Graph(snapshot.model_copy(update={"edges": (corrupted,)}))


def test_display_limit_does_not_bound_inventory(tmp_path):
    data = inputs(*(instance(native=f"i-{i:08x}") for i in range(1, 206)))
    with FinOpsLakehouse(Settings(data_dir=tmp_path)) as lake:
        lake.ingest_report(report(data), dependencies=data)
        result = lake.get_live_report("saved", 50)
        assert len(result["offenders"]) == 50
        assert result["dependencies"]["discovered"] == 205
        assert lake.get_dependency_graph().detail("i-000000cd")["outgoing"] == 2
        assert "nodes" not in result and "edges" not in result


@pytest.mark.parametrize(
    ("bound", "limit", "reason"),
    [
        ("MAX_NODES", 2, "node_limit"),
        ("MAX_EDGES", 1, "edge_limit"),
        ("MAX_BYTES", 500, "size_limit"),
        ("MAX_SOURCE", 1, "observation_limit"),
        ("MAX_FACTS", 1, "observation_limit"),
    ],
)
def test_overflow_is_unknown(monkeypatch, bound, limit, reason):
    monkeypatch.setattr(dep, bound, limit)
    graph = build(instance())
    assert graph.summary()["state"] == "unavailable" and graph.summary()["limitations"] == [reason]
    assert "incoming" not in graph.detail(INSTANCE)


def test_missing_lists_and_unsupported_context_are_not_empty():
    assert build(volume()).summary()["state"] == "available"
    no_list = build((dep.VOLUME, VOLUME, EAST, {}))
    assert no_list.summary()["state"] == "partial" and not no_list.summary()["collection_complete"]
    unsupported = build(("elastic_ip", "eipalloc-12345678", EAST, None))
    assert unsupported.summary()["limitations"] == ["unsupported_resource"]
    assert unsupported.detail("eipalloc-12345678")["other_dependencies_unknown"]
    row = instance(("/dev/sdf", VOLUME))
    row[-1]["BlockDeviceMappings"] *= 2
    graph = build(row)
    assert len(links(graph, "attached_volume")) == 1
    assert (
        len(next(e for e in graph.snapshot.edges if e.relation == "attached_volume").evidence) == 1
    )


def test_partial_page_retains_valid_groups(tmp_path):
    scanner, client, capture = elb(tmp_path, ["instance"], [health((INSTANCE, 80))])
    client.describe_target_groups.return_value["NextMarker"] = ""
    (row,) = scanner._fetch_load_balancers(client, EAST)
    assert row.metadata["registered_targets"] is None
    graph = build((dep.LB, LB, EAST, None), capture=capture)
    assert links(graph, "registered_target") == [(GROUP + "0", INSTANCE)]
    assert graph.detail(LB)["limitations"] == ["pagination"]


def test_context_resolution_is_not_a_finding_or_ownership():
    graph = build(instance(("/dev/xvda", ROOT)))
    snapshot = graph.snapshot
    volume_node = next(n for n in snapshot.nodes if n.identity.native_id == ROOT)
    forged = volume_node.model_copy(update={"resolution": "discovered"})
    changed = snapshot.model_copy(
        update={"nodes": tuple(forged if n == volume_node else n for n in snapshot.nodes)}
    )
    with pytest.raises(ValueError):
        rel.validate_snapshot(changed, [(INSTANCE, dep.EC2, EAST, "aws")], None, "live", [EAST])
    assert graph.node(volume_node.id).identity.scope == LIVE
    assert not any(n.finding for n in snapshot.nodes if n.identity.kind in ("vpc", "subnet"))


def test_filtered_association_missing_fields(tmp_path):
    scanner, client, capture = elb(tmp_path, ["instance"], [health()])
    group = client.describe_target_groups.return_value["TargetGroups"][0]
    del group["LoadBalancerArns"], group["VpcId"]
    (row,) = scanner._fetch_load_balancers(client, EAST)
    assert row.metadata["registered_targets"] == 0
    graph = build((dep.LB, LB, EAST, None), capture=capture)
    (edge,) = [e for e in graph.snapshot.edges if e.relation == "associated_target_group"]
    assert edge.evidence[0].field == rel.FILTERED_GROUP
    assert graph.detail(LB)["limitations"] == ["missing_field"]
    assert not graph.summary()["collection_complete"]


def replication_pair():
    return (
        (dep.DB, "primary", EAST, DB.copy()),
        (dep.DB, "child", EAST, DB | dict(ReadReplicaSourceDBInstanceIdentifier="primary")),
    )


@pytest.mark.parametrize("replicas", [[], ["other"]])
def test_complete_replica_list_disagreement(replicas):
    primary, child = replication_pair()
    primary[-1]["ReadReplicaDBInstanceIdentifiers"] = replicas
    graph = build(primary, child)
    assert ("child", "primary") not in links(graph, "replicates_from")
    assert graph.summary()["state"] == "partial"
    assert graph.summary()["unresolved"] == 1
    assert graph.detail("child")["limitations"] == ["conflict"]
    (issue,) = graph.snapshot.limitations
    assert issue.timing == "collection_close" and issue.observed_at == graph.snapshot.completed_at
    assert graph.detail("primary")["unresolved"] == 1
    if replicas:
        assert links(graph, "replicates_from") == [("other", "primary")]


@pytest.mark.parametrize(
    "replicas", [None, "bad", ["other", None], ["arn:aws:rds:us-east-1:222222222222:db:other"]]
)
def test_unusable_replica_list_does_not_negate_source(replicas):
    primary, child = replication_pair()
    if replicas is None:
        del primary[-1]["ReadReplicaDBInstanceIdentifiers"]
    else:
        primary[-1]["ReadReplicaDBInstanceIdentifiers"] = replicas
    graph = build(primary, child)
    assert ("child", "primary") in links(graph, "replicates_from")
    assert graph.summary()["state"] == "partial"


def test_replica_comparison_requires_complete_regional_peers():
    primary, child = replication_pair()
    assert links(build(primary, child, partial=True), "replicates_from") == [("child", "primary")]
    child[-1]["ReadReplicaSourceDBInstanceIdentifier"] = (
        "arn:aws:rds:us-west-2:111111111111:db:primary"
    )
    remote = (dep.DB, "primary", WEST, DB)
    assert links(build(remote, child), "replicates_from") == [("child", "primary")]


def clock():
    return iter(NOW + timedelta(milliseconds=i * 100) for i in range(1, 10)).__next__


def test_corroborated_replica_times_round_trip(tmp_path):
    primary, child = replication_pair()
    primary[-1]["ReadReplicaDBInstanceIdentifiers"] = ["child", "child"]
    data = inputs(primary, child, capture=rel.Capture(LIVE, clock()))
    with FinOpsLakehouse(Settings(data_dir=tmp_path)) as lake:
        lake.ingest_report(report(data), dependencies=data)
    with FinOpsLakehouse(Settings(data_dir=tmp_path), read_only=True) as lake:
        graph = lake.get_dependency_graph("saved")
    assert graph.summary()["state"] == "available"
    (edge,) = [e for e in graph.snapshot.edges if e.relation == "replicates_from"]
    assert len(edge.evidence) == 2
    assert {e.field: e.observed_at for e in edge.evidence} == {
        rel.REPLICAS: NOW + timedelta(milliseconds=100),
        rel.SOURCE_DB: NOW + timedelta(milliseconds=200),
    }
    assert graph.snapshot == data.build("saved", report(data).completed_at, 14)


def test_root_and_attachment_response_times():
    capture = rel.Capture(LIVE, clock())
    capture.observe(
        dep.VOLUME,
        EAST,
        ROOT,
        dict(Attachments=[dict(InstanceId=INSTANCE, Device="/dev/xvda", State="attached")]),
    )
    graph = build(
        instance(("/dev/xvda", ROOT), ("/dev/sdf", VOLUME)), volume(INSTANCE), capture=capture
    )
    for edge in graph.snapshot.edges:
        for fact in edge.evidence:
            offset = 200
            if fact.field == rel.ATTACHMENT:
                offset = 100 if graph.node(edge.target).identity.native_id == ROOT else 300
            assert fact.observed_at == NOW + timedelta(milliseconds=offset)
    assert (
        sum(len(e.evidence) for e in graph.snapshot.edges if e.relation == "attached_volume") == 4
    )


def test_target_health_has_own_response_time(tmp_path):
    scanner, client, capture = elb(
        tmp_path, ["instance"], [health((INSTANCE, 80), (INSTANCE, 80))], timer=clock()
    )
    scanner._fetch_load_balancers(client, EAST)
    graph = build((dep.LB, LB, EAST, None), capture=capture)
    times = {e.field: e.observed_at for edge in graph.snapshot.edges for e in edge.evidence}
    assert times["DescribeLoadBalancers.VpcId"] == NOW + timedelta(milliseconds=100)
    assert (
        times[rel.ASSOCIATION]
        == times["DescribeTargetGroups.VpcId"]
        == NOW + timedelta(milliseconds=200)
    )
    assert times[rel.TARGET] == NOW + timedelta(milliseconds=300)
    assert graph.detail(LB)["registrations"][0]["registrations"] == 1


@pytest.mark.parametrize(
    "stamp", [NOW - timedelta(seconds=1), NOW + timedelta(seconds=2), NOW.replace(tzinfo=None)]
)
def test_invalid_response_time(stamp):
    with pytest.raises(ValueError):
        build(instance(), capture=rel.Capture(LIVE, lambda: stamp))
