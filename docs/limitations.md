# Community Alpha limitations

Use isolated synthetic environments. A high confidence score never authorizes
infrastructure changes. IDs refer to the [roadmap](roadmap.md).

## Evidence and recovery

- **Dependency coverage.** The [graph](architecture.md#dependency-graph)
  covers selected inventory only. Missing relationships never prove isolation.
  A reference does not verify continued existence. Network membership and
  target health cannot establish communication, traffic, routing or ownership.
  Unresolved IP, Lambda, foreign-account and malformed targets stay outside
  traversal. [Copied snapshots can contain arbitrary volume IDs](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Snapshot.html).
  Snapshot source context stays unresolved and every snapshot stays protected.
  Graph evidence never authorizes a change. Local history is unauthenticated.
- **Telemetry.** Any missing hour, failed collection or stale window defers
  classification if it affects any required metric. Complete hourly data
  cannot establish a stop window, deletion eligibility or spare capacity.
  EC2 memory, disk demand and effective network capacity remain unknown.
  RDS CPU and storage activity can reflect maintenance, replication or
  provider work. Zero connections cannot prove abandonment. NAT directions
  can reflect related traffic. Never total these measurements for billing
  or infer S3 use, route requirements or dependencies from them.
  Historical primary-only findings retain their original labels with
  unverified multi-metric context.
  Reports show quality at collection time. Missing or inconsistent summaries
  remain unverified even if stored points appear complete. Reports bound
  finding metadata parsing to 1,048,576 characters. Local records are
  operator-controlled and unauthenticated. Never use historical quality to
  authorize a proposal. Retained points can include rejected finite readings
  and only one value per timestamp. Consult the reason before interpreting them.
- **Seasonality.** A valid seven-day series supports daily assessment
  but leaves weekly behavior unresolved. Two matching weeks suggest
  possible recurrence. Observed weekly recurrence requires three complete
  weeks. These cycle counts, activity thresholds and 80% overlap rules
  are engineering heuristics without calibration on representative
  customer workloads. UTC masks can miss drifting phases, local clock
  changes and exceptional activity. Daily precedence can hide additional
  weekly structure. Longer periods are outside scope. Matching fractions
  describe past overlap. Neither those fractions nor fitted or constant CPU
  diagnostics predict safe future intervals. Quiet hours and absence of
  recurrence cannot justify scheduling, remediation or savings.
  Missing or invalid seasonal history stays unverified even when an older
  report labels a workload periodic.
- **Recovery.** All EBS snapshots are protected. Age and an available source
  volume cannot establish retention expiry, backup ownership, AMI references,
  recovery requirements or cross-account dependencies. Snapshot cost uses
  volume size when available and can differ from incremental storage charges.
  Known replicas, protected databases and standby resources remain protected.
- **Inventory.** Missing attachment, association, target, endpoint, location
  or lifecycle evidence stays unknown. Empty targets and unattached resources
  cannot establish removal eligibility. Observed multipart bytes can be
  partial. Bucket protection and scope for unrelated uploads are unverified,
  so NervStack defers lifecycle changes. Tags can be missing or outdated.
- **Model quality.** Synthetic regression cases exercise selected patterns.
  Accuracy and confidence calibration on representative labeled workloads
  remain unmeasured.

## Changes and access

- **AWS access.** The [application guard](architecture.md#read-only-aws-execution)
  checks operation identities. It does not filter individual request parameters,
  restrict which resources a permitted call can return or control SDK credential
  providers. Reads may cost money and reveal tags, configuration or object keys.
  Unauthorized SDK follow-up operations also fail closed. Offline tests cover
  local enforcement. A limited lab demonstration does not validate other
  accounts, permissions, endpoints or production workloads. Three or four
  CloudWatch queries per metered resource can raise monitoring charges.
  The two-million-point guard limits planned hourly observations. It cannot
  guarantee memory availability or limit actual billing. CLI scans,
  doctor and previews can contact AWS without `--demo`.
- **Terraform.** Literal identifiers and names can be ambiguous. Matching
  does not establish account, region, state, module or instance identity.
  Indexing can skip malformed files. Cached proposals can become stale.
  HCL checks cover syntax only. Provider behavior, plan effects and recovery
  feasibility remain unverified. The only current proposal is a limited
  gp3 review. `rollback_steps` offers guidance. Reverting text cannot restore
  deleted resources. Never deploy a generated bundle.
- **Local files.** Keep read-only workspaces, private data and exports separate.
  Links, redirects and non-regular targets are rejected. Use operator-owned
  directories on a trusted local filesystem. New directories and staged files
  request POSIX modes 0700 and 0600. DuckDB creates files inside private
  storage and controls its own transient files. On other platforms enforce
  equivalent privacy with OS permissions. Existing permissions are preserved.
  Path checks and later opens can race, including in DuckDB. No protection
  against administrators, malicious same-user processes or a compromised OS.
- **Exports.** Reports and diffs can contain sensitive configuration. Review as
  untrusted text. Reusing destinations can replace partitions or artifacts.
  A late failure can leave a partially refreshed bundle or lake.
- **API.** One operator, one worker and one local machine. Anyone with the
  token can read reports and request enabled operations. No TLS, tenant
  isolation, proxies or shared storage. The bearer has no time limit.
  [Rotate it](../SECURITY.md#rotate-a-dashboard-token) after exposure.
  Only managed CLI and guided AWS data use verified account partitions.
  Use separate private roots for custom paths and advanced workspaces.
  Never run concurrent CLI or server processes against the same files.
- **Demo isolation.** Moto temporarily changes process-wide AWS configuration
  and transport. The scan lock covers NervStack's shared scan path and live
  doctor check. Unrelated SDK clients, direct library calls and other processes
  are outside that lock. Synthetic identities prove nothing about live access.
  Run one scan at a time in an isolated process and directory.

## Estimates and reproducibility

Monthly estimates use simplified pricing assumptions, fixed rates and action
ratios. Region, usage, discounts, commitments and overlapping recommendations
can change the outcome. Scan trends alone cannot establish realized savings.
Billing reconciliation and outcome verification remain future work.

Unconstrained installs can resolve differently. Linux release constraints pin
versions by interpreter, without artifact hashes or a pinned container base
digest. Other platforms and Docker runtime behavior require separate checks.
AWS is the only production provider. Internal collection contracts do not
enable Kubernetes or multi-cloud scans. Scoped identities persist in the
dependency snapshot. Financial findings remain keyed by scan and native ID.
Duplicate IDs fail closed.
Scan regions separately when names collide. Telemetry and database indexes
still consume memory proportional to the window and number of resources.
A local Python build covers only the tested environment. See the
[development checks](development.md) for reproduction steps.
