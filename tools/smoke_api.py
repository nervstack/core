"""Run inside the isolated container or against the installed loopback launcher."""

import json
import os
import time
from collections import Counter
from http.client import HTTPConnection


def request(path, body=None, *, auth=True, expected=200):
    client = HTTPConnection("127.0.0.1", 8000, timeout=90)
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + os.environ["NERVSTACK_API_TOKEN"]
    try:
        if body is None:
            client.request("GET", path, headers=headers)
        else:
            client.request("POST", path, json.dumps(body), headers)
        response = client.getresponse()
        if response.status != expected:
            raise RuntimeError(f"{path} returned HTTP {response.status}")
        raw = response.read()
        return json.loads(raw) if path.startswith("/api/") else raw
    finally:
        client.close()


for _ in range(60):
    try:
        if b"nervstack" in request("/health", auth=False):
            break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit("Server startup timed out")

for path, marker in (
    ("/", b"/dashboard.js"),
    ("/dashboard.js", b"runScan("),
    ("/dashboard.css", b":root"),
    ("/favicon.svg", b"<svg"),
):
    if marker not in request(path, auth=False):
        raise SystemExit("Dashboard asset missing")

request("/api/scans", auth=False, expected=401)
scan = request("/api/scans", {"demo": True})
if (
    scan["account_mode"] != "demo"
    or scan["total_potential_savings_usd"] != 0
    or scan["total_monthly_spend_usd"] != 1260.99
    or scan["patches"]
    or scan["dependencies"]["state"] != "partial"
    or scan["dependencies"]["observed"] < 1
    or not all("node_id" in row["dependencies"] for row in scan["offenders"])
    or request("/api/scans/" + scan["scan_id"])["dependencies"] != scan["dependencies"]
    or scan["telemetry_gaps"] != 0
    or sum(r["seasonal_evidence"]["state"] == "possible_recurrence" for r in scan["offenders"]) != 1
    or sum(row["workload_evidence"]["sufficient_count"] for row in scan["offenders"]) != 17
    or Counter(row["evidence_status"] for row in scan["offenders"])
    != {"protected": 3, "insufficient": 3, "observed": 4}
):
    raise SystemExit("Unexpected demo results")
preview = request(
    "/api/patches/preview", {"scan_id": scan["scan_id"], "demo": True, "export": True}
)
if (
    preview["patches"]
    or preview["provider_evidence_refreshed"]
    or not request("/api/scans")["scans"]
):
    raise SystemExit("Unexpected preview or history")
print("Loopback API smoke passed")
