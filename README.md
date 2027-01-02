# NervStack

**Open-source infrastructure intelligence engine.**

NervStack helps engineering teams understand infrastructure and evaluate
optimization opportunities using evidence. The current Community Alpha
focuses on read-only AWS investigation from a CLI or local dashboard,
combining inventory, CloudWatch measurements and protection rules to expose
modeled costs, evidence gaps and reviewable changes.

**Community Alpha v0.1.0** · AWS only · Single operator · [Apache-2.0](LICENSE)

[Try the demo](#quick-start) · [Connect AWS](#connect-aws) ·
[Safety and limits](#safety-and-limits) · [Development](docs/development.md) ·
[Security](SECURITY.md)

A payroll server can look idle between Fridays. A detached disk can hold the
only copy of an export. A missing CPU sample tells you nothing about activity.
NervStack keeps those uncertainties visible. A finding is a reason to
investigate, never permission to delete.

## Quick start

Start with synthetic data. No AWS account, Terraform installation or hosted
service is needed. Use a trusted Linux x86-64 machine, CPython 3.11–3.14
and a current pip with `--python` support. Installation needs access to the
dependencies. Use a clean checkout of [nervstack/core](https://github.com/nervstack/core)
and a shell without AWS credentials or NervStack overrides. Upgrading from
CloudReaper? Read the [migration guide](docs/development.md#migration-to-nervstack).

```sh
python3 -m venv --without-pip .venv-nervstack
python3 -m pip --python .venv-nervstack/bin/python install -c constraints/linux.txt pip
. .venv-nervstack/bin/activate
python -m pip install -c constraints/linux.txt --build-constraint constraints/linux.txt .
nervstack --version
nervstack --help
```

Run the offline demo in a fresh directory. Keep `--demo` on **scan, doctor
and patch**. Omitting it enables live AWS access and may incur charges.

```sh
work=$(mktemp -d)
cd "$work" || exit 1
export XDG_DATA_HOME="$work/xdg"
nervstack doctor --demo --json
nervstack scan --demo --output-dir bundle
nervstack report --demo --json
cat bundle/PR_SUMMARY.md
```

The default two-region fixture contains 14 days of synthetic metrics across
17 series. Compare the two low-CPU instances. Only one has silent network
interfaces. The database shows reads without connections, and the NAT
gateway receives bytes even though its primary egress metric is zero.
The protected Sunday worker shows **possible weekly recurrence**. Its two
matching weeks fall short of the three required for observed recurrence.
Look for **10 findings, $1,260.99 in modeled monthly cost, $0.00 in
estimated actionable savings and zero Terraform proposals**.

| Evidence | Findings | Why |
| --- | ---: | --- |
| Protected | 3 | A production batch worker and two recovery snapshots |
| Insufficient evidence | 3 | Detached volumes with unresolved ownership and recovery needs |
| Observed | 4 | Workload observations alone cannot justify a change |
| Eligible for review | 0 | No volume meets the gp3 review criteria |

An empty `bundle/patches.json` list and an empty `bundle/remediation.patch`
are expected. Read the reasons in the summary. The demo measures no realized savings.

### Local dashboard

In the same environment, run this in a private, unrecorded terminal.

```sh
nervstack start --no-browser
```

1. Open [127.0.0.1:8000](http://127.0.0.1:8000/). Paste the generated
   **local dashboard token** into **Unlock**. Never enter AWS keys there.
2. Select **Synthetic Demo** and **Run Synthetic Demo**. Open a finding
   to inspect its evidence. **Scan History** reopens saved results.
3. **Lock** clears the page. Stop the server with Ctrl+C to end access.
   Keep the loopback port private. Never forward it.

`nervstack start` can open the browser for you. Use `--port 8001` if needed.
Each start generates a fresh token unless `NERVSTACK_API_TOKEN` is already
set. There is no automatic token expiry. Follow the
[rotation steps](SECURITY.md#rotate-a-dashboard-token) if it was exposed.

## Connect AWS

**Optional and billable.** Use a restricted, non-root identity in the
commercial AWS partition. Review effective IAM grants independently.
NervStack never installs policies. Start from the
[example read policy](deploy/aws-readonly-audit-policy.json) and
[operation and IAM mapping](docs/architecture.md#read-only-aws-execution).

| Access | Purpose and failure behavior |
| --- | --- |
| STS `GetCallerIdentity` | Required identity check, no explicit IAM grant needed. Failed verification stops the scan. |
| EC2, RDS, ELBv2 and S3 reads | Inventory and related metadata. Denied reads can leave whole services or regions missing, or an attribute unknown. S3 bucket discovery is account-wide before region filtering. |
| CloudWatch `GetMetricData` | Each required metric adds monitoring queries and may increase AWS charges. Missing hours or failed collection block classification. |
| Pricing `GetProducts` | Optional for live prices. The model can use cached or fallback rates. |
| Cost Explorer and Cost Optimization Hub | Optional commitment context. Coverage and recommendation lookups can be unavailable. |

The scanner can attempt optional reads even without grants. Check collection
notes, partial results and telemetry gaps before interpreting a total.
Identity verification alone says nothing about access to individual services.

1. Configure a trusted local [Boto3 profile or default credential chain](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html).
   The default chain can use environment credentials. A selected profile can
   run a credential helper or refresh a role or SSO session. Renew sign-in
   outside NervStack. See [profile troubleshooting](docs/development.md#private-api-and-docker).
2. In `nervstack start`, choose **Live AWS**, a profile and **Connect AWS**.
   This checks STS in us-east-1. Confirm the displayed account and identity.
3. Select 1–32 distinct regions and 7–90 days. **Run Analysis** rechecks
   identity and starts collection. Guided analysis requires no workspace
   and generates **no Terraform proposals**.

For a live CLI scan, use `nervstack scan --profile NAME --regions us-east-1 --lookback-days 7`
with your profile name. Omit `--profile` for the SDK defaults. By default,
`scan` requests 14 days in us-east-1 and us-west-2. Run `nervstack storage` to see the
data root and `nervstack report` to read the last managed selection offline.
Use separate private directories for different accounts with custom storage.

### Recorded AWS demonstration

In a seven-day lab investigation, the instance had a gap in its CPU history
and the detached volume lacked evidence for removal. The snapshot was
protected. Those three findings modeled **$7.72 per month**, with **$0 in
estimated actionable savings** and **zero proposals**. No realized savings
were verified. This lab is separate from the ten-finding synthetic demo.

## Architecture

The CLI and FastAPI dashboard share a [scan pipeline](docs/architecture.md).

1. **Collect.** Bounded workers read selected running EC2 instances, EBS
   volumes and snapshots, unassociated Elastic IPs, RDS instances, NAT
   gateways, ELBv2 load balancers and S3 multipart upload metadata.
2. **Evaluate.** Check EC2 CPU and network traffic, RDS connections,
   CPU and storage IOPS, and four NAT traffic directions. Every required
   metric needs a valid observation for every closed UTC hour in the
   selected window. Seven days require 168 observations per metric. Protection
   and local policy apply even when a workload looks idle. Structural findings use inventory evidence.
   Open a finding or use `nervstack report --json` to inspect
   [telemetry quality](docs/architecture.md#telemetry-quality). A measured zero
   counts as an observation. Unknown coverage stays unknown. Check
   `workload_evidence` for the combined result. Older reports may have only
   primary `telemetry_quality`. The [seasonal evidence](docs/architecture.md#seasonal-evidence)
   in `seasonal_evidence` tests each metric for recurring activity over at least
   seven complete days or three complete weeks. A short weekly history does
   not create a telemetry gap. These observations cannot authorize scheduling,
   resizing or removal. Scans stop before telemetry collection if
   the plan exceeds two million hourly points.
3. **Review.** Inspect reasons, estimates and gaps. DuckDB stores history
   and Parquet holds exported findings and metrics. Managed CLI and guided
   AWS histories are separated by account. Reopening a report never
   refreshes AWS evidence.

### Dependency evidence

Open **Dependencies** in a finding or inspect `dependencies` in
`nervstack report --json`. For the complete local snapshot of a demo scan,
run `nervstack report --demo --graph`. Add `--scan-id ID` to select a saved
scan. The graph JSON contains scoped identifiers. Keep it private.

The [graph](docs/architecture.md#dependency-graph) records observed attachments,
network context, replication, cluster membership and load balancer registrations.
Referenced resources can be outside inventory. Context adds no cost or change
authority. Other dependencies may exist even when no links appear.

### Terraform previews

The only supported change is a [gp2-to-gp3 data volume review](docs/architecture.md#from-observations-to-recommendations).
It requires an explicit `NervStackReview=gp3` volume tag, matching owner
and non-production environment on the volume and running instance, a
confirmed non-root attachment, compatible performance, positive modeled
savings and policy approval. A preview also needs a unique compatible
literal Terraform match. Names cannot prove identity.

Use `nervstack patch --demo` for an offline preview. A live CLI preview
requires an explicit `--tf-dir`. The [advanced workspace API](docs/development.md#private-api-and-docker)
also supports previews with explicit live opt-in. Cached API previews expire
15 minutes after scan start. They recheck policy and local source only.
NervStack checks HCL syntax in memory. It never rewrites Terraform source,
runs Terraform, merges pull requests or changes cloud resources.

### Advanced local dashboard

`nervstack serve` requires an operator-supplied `NERVSTACK_API_TOKEN`
and disables guided profile connections. Use a fresh private token for one
process. See [local API setup](docs/development.md#private-api-and-docker)
for the launch procedure, read-only access to an existing CLI report and
the workspace and export boundaries.

## Safety and limits

- The application rejects unlisted SDK operations before dispatch. AWS IAM
  independently controls access. The guard assumes trusted dependencies,
  SDK configuration and host. Moto provisioning is confined to the offline fixture.
- All EBS snapshots are protected, including old ones. Known recovery
  resources, replicas and standbys are protected. **Observed** can include
  quiet workloads. **Eligible for review** still requires a person to verify
  identity, ownership, dependencies, performance and recovery.
- Costs cover selected findings only. Attached gp3 volumes, many AWS
  services and some recent snapshots are outside inventory. Estimates can
  differ from the AWS bill. Eligible savings can exist without a matching diff.
- This early Alpha is for one operator on a trusted machine. Treat local
  reports, diffs and storage as sensitive. Native macOS and Windows runs
  remain unverified. Read the [limitations](docs/limitations.md).

## Roadmap and community

The [community roadmap](docs/roadmap.md) prioritizes deeper AWS evidence
and resource relationships. Kubernetes correlation is planned. This Alpha
collects AWS evidence only.

Report ordinary bugs in [Issues](https://github.com/nervstack/core/issues)
with synthetic examples. See [Contributing](CONTRIBUTING.md) for local
checks and [Security](SECURITY.md) for private disclosure. Keep credentials,
account IDs, state and customer reports out of public discussions.

NervStack is licensed under the [Apache License 2.0](LICENSE).
Earlier CloudReaper packages credited InfraNerv Engineering as maintainer.
See [NOTICE](NOTICE) for attribution. Dependencies retain their own licenses.
