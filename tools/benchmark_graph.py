"""Fixed offline graph exercise. No cloud clients, telemetry or storage."""

import json
import resource
from datetime import UTC, datetime
from time import perf_counter

from nervstack.dependencies import DB, EC2, Graph
from nervstack.providers.aws import DEMO
from nervstack.providers.contracts import Inventory, Resource, Status
from nervstack.providers.relationships import Capture, Inputs, validate_snapshot

AT = datetime(2026, 12, 1, tzinfo=UTC)
REGION = "us-east-1"


def fixture():
    capture = Capture(DEMO, lambda: AT)
    for number in range(1, 999):
        root = {
            "DeviceName": "/dev/xvda",
            "Ebs": {"VolumeId": f"vol-{number:08x}", "Status": "attached"},
        }
        mappings = [root, root]
        if number % 20 == 0:
            mappings.append(
                {"Ebs": {"Status": "detaching", "VolumeId": f"vol-{number + 1000:08x}"}}
            )
        capture.observe(
            EC2,
            REGION,
            f"i-{number:08x}",
            {
                "BlockDeviceMappings": mappings,
                "VpcId": "vpc-12345678",
                "SubnetId": f"subnet-{1 + number % 10:08x}",
            },
        )
    for name, peer in (("first", "second"), ("second", "first")):
        capture.observe(
            DB,
            REGION,
            name,
            {
                "ReadReplicaDBInstanceIdentifiers": [peer],
                "ReadReplicaSourceDBInstanceIdentifier": peer,
                "ReadReplicaDBClusterIdentifiers": [],
                "DBSubnetGroup": {"VpcId": "vpc-12345678", "Subnets": []},
            },
        )
    items = tuple(
        Resource(identity=i, discovered_at=AT, source="aws.inventory", complete=True)
        for i in capture.records
    )
    return Inputs(
        Inventory(version="1", scope=DEMO, status=Status.COMPLETE, items=items), capture, AT
    )


def main():
    data = fixture()
    rows = [(i.native_id, i.kind, REGION, "aws") for i in data.capture.records]
    start = perf_counter()
    snapshot = data.build("benchmark", AT, 14)
    validate_snapshot(snapshot, rows, "demo", "demo", [REGION])
    graph = Graph(snapshot)
    built = perf_counter() - start
    root = next(n.id for n in snapshot.nodes if n.identity.kind == "vpc")
    start = perf_counter()
    result = graph.traverse(root, direction="upstream", relations={"in_vpc", "in_subnet"}, depth=5)
    elapsed = perf_counter() - start
    cycle = graph.traverse(
        graph.detail("first")["node_id"],
        direction="downstream",
        relations={"replicates_from"},
        depth=5,
    )
    if len(cycle.edges) != 2 or not result.truncated or len(result.nodes) != 500:
        raise RuntimeError("Unexpected bounded traversal")
    print(
        json.dumps(
            dict(
                **graph.summary(),
                total_nodes=len(snapshot.nodes),
                construction_seconds=built,
                bytes=len(snapshot.model_dump_json(exclude_defaults=True).encode()),
                traversal_seconds=elapsed,
                returned_nodes=len(result.nodes),
                returned_edges=len(result.edges),
                peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
