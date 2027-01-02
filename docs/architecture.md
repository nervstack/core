# How a scan works

NervStack runs in a local Python process. The [overview](../README.md#architecture)
shows the shared path. Module paths below are relative to [src/nervstack](../src/nervstack/).

## Entry points and scope

Typer in `cli.py` and FastAPI in `api/server.py` both call `_execute_scan`.
FastAPI serves the HTML, CSS, JavaScript and SVG assets locally. The guided
dashboard uses a verified account without indexing Terraform. The CLI and
advanced workspace API can also generate previews.
`config.py` reads `NERVSTACK_` environment settings. CLI jobs also read local `.env`.
See the [migration guide](development.md#migration-to-nervstack) for data and policy paths.
Only operators select filesystem locations. `schemas.py` defines the
findings, time series, verdicts, patches and scan report passed between stages.

The CLI defaults to live access for scans. In demo mode, `demo/seed_moto.py`
seeds Moto in memory, substitutes AWS settings and blocks outbound SDK requests
during inventory and telemetry collection. Pricing uses fallback rates and
commitment advice uses a synthetic example. The same analysis and storage
code runs in both modes. Keep data directories separate.

## Provider collection boundary

Both entry points use the same read-only `Provider` protocol in
`providers/base.py`. The collector checks the required capabilities, asks
for inventory and then telemetry, and verifies the operation scope and
resource associations. Capabilities describe supported reads. Authorization
and completeness are checked separately. The production path selects only
`providers/aws.py`. There is no plugin loader.

`providers/contracts.py` defines the internal version `"1"` inventory and
telemetry envelopes. Each requires an exact version. Unknown fields and
unsupported versions fail validation. Incompatible changes require a new
version and an explicit reader. The version does not apply to public reports.

- A resource locator includes provider, administrative authority, optional
  namespace, synthetic flag, kind, location and case-preserved native ID.
  Canonical JSON keeps these fields separate. A null location means global.
  Names, costs, tags and timestamps are observations. Native IDs may be reused
  after deletion, so a locator cannot prove continuity across scans.
- AWS uses the verified commercial account for this operation or a distinct
  synthetic `demo` scope. A bucket has global identity and a separately
  observed region, which can be unknown. Other inventory is regional.
- Inventory carries discovery time, source, modeled cost when available,
  tags and provider attributes. Telemetry identifies the resource, metric,
  unit, interval and source. Timestamps are aware and normalized to UTC.
  Requested windows include the start and exclude the end. Missing samples
  stay absent. Partial observations retain their limitations.
- Each result distinguishes complete, known empty, partial, failed and
  unsupported collection. Failed inventory and unsupported required reads
  stop analysis. Unavailable CloudWatch data produces gaps. Regional warnings
  and operation notes remain visible through the existing report fields.

The AWS adapter shares bounded workers and pricing across the existing
scanners. It rejects duplicate native IDs before CloudWatch queries and
checks the full identity, metric, unit, period and window before handing
`ResourceFinding` and `MetricSeries` to the AWS analysis path. Version 1 observations remain
keyed by full identity and metric until validation. The detector receives
a mapping from native ID to metric name to series. Pricing, commitment advice, classification
rules and Terraform proposals remain AWS-specific. Workers shut down before
the advisory reads and before leaving the authorized context.

DuckDB, Parquet, proposals and dashboard joins still use native IDs within
a scan. The dependency snapshot retains scoped identities. Ambiguous batches fail closed
without rewriting history or upgrading historical evidence.

## Dependency graph

The AWS workers pass selected response fields to a shared, bounded
`providers/relationships.py` collector. The analysis handoff keeps those
observations and checked inventory separate from financial metadata.
Publication builds the graph for the full scan. It makes no provider calls.
`dependencies.py` defines version 1 nodes, directed edges, limitations and
indexed queries. Node IDs are SHA-256 digests of canonical `ResourceIdentity`
JSON, including provider, observing authority, namespace, synthetic flag,
kind, location and native ID. The observing account does not establish
ownership of shared networks.

A discovered node represents an inventory finding, a directly described
root volume or a target group. An exact reference to an uncollected peer
creates a referenced node. Only direct observation in the same scan can
resolve that exact identity. An unresolved candidate stays in limitations,
with no invented identity or traversable edge. Observed edges retain the
reporting node, operation and normalized field, UTC observation time and
applicable device, target type or port. Repeated identical observations
collapse. Independent observations can corroborate one edge. Times record
local UTC response processing. AWS event times remain unknown. Aggregated
limitations use the latest contributing observation. Derived conflicts and
scan-wide gaps use the scan completion time marked `collection_close`.

If two complete DB instances in the same region disagree about replication,
a valid explicit outbound instance list that omits the reported replica
makes that relationship unresolved. Missing, malformed or incomplete lists
cannot contradict a reported source. Cluster and cross-region references
do not imply comparable list coverage.

| Relation | Direction and interpretation |
| --- | --- |
| `attached_volume` | EC2 → EBS, including root mappings. Transitional states and contradictions stay unresolved. |
| `in_vpc` | EC2, NAT, ELB, target group or RDS network context → VPC. Subnet → VPC requires both IDs in one observation. |
| `in_subnet` | EC2, NAT or ELB → explicitly listed subnet. |
| `subnet_group_context` | RDS → DB subnet group member. Actual placement is unknown. |
| `replicates_from` | Replica → source, distinguishing [DB instances and clusters](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html). Plain IDs stay regional. Cross-region links require an exact commercial RDS ARN in the observed account. |
| `member_of_cluster` | DB instance → named cluster. |
| `associated_target_group` | Load balancer → group from the existing filtered describe call. Listener routing is unknown. |
| `registered_target` | Group → EC2 instance or exact ALB ARN. Distinct ports survive on the edge. [IP and Lambda registrations](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetDescription.html) remain unresolved without retaining their identifiers. |

Graph state is **available** for supported observations without known gaps,
**partial** for incomplete inventory, missing fields, unsupported classes,
lookup failures or unresolved evidence, and **unavailable** on a graph limit.
Missing or invalid historical snapshots are **unverified**. Inventory
completeness, relationship collection, resolution and telemetry quality are
separate. All states leave other dependencies unknown.

DuckDB stores one canonical JSON snapshot per scan in `scan_dependencies`,
replaced or removed atomically with the scan. Readers check the optional
table, version, mode, managed owner, identities, window, evidence and exact
finding membership. Legacy read-only access creates no tables. Reports derive
counts on read. The graph adds no Parquet rows, verdicts, costs or authority.

## Read-only AWS execution

The [runtime](../src/nervstack/aws_runtime.py) owns the immutable
`READ_ONLY_OPERATIONS` map. The scanner factory delegates to it with the
existing timeouts and adaptive retries. Explicit sessions and the normal
boto3 credential chain still work. Unknown services fail before session
creation. Each client registers a [boto3 event handler](https://docs.aws.amazon.com/boto3/latest/guide/events.html#provide-client-params)
on `provide-client-params`. It compares the modeled service and operation
with the requested service and its exact entries before serialization,
signing, stubs or transmission. This covers each paginator page, waiter
poll and worker call without changing other SDK clients. No current scan
uses a waiter or boto3 resource.

```mermaid
flowchart LR
    Call[Scanner, pricing, advisor or doctor] --> Guard{Known service and operation?}
    Guard -->|No| Stop[Local policy error]
    Guard -->|Yes| SDK[SDK builds request]
    SDK -->|Live| IAM[AWS authorization]
    SDK -->|Demo| Moto[In-process Moto]
    Seed[Private demo seeder] --> Moto
```

| SDK service | Required operations | Caller |
| --- | --- | --- |
| `ec2` | DescribeInstances, DescribeVolumes, DescribeSnapshots, DescribeAddresses, DescribeNatGateways, DescribeVpcEndpoints | EC2/EBS and network inventory in configured regions |
| `rds` | DescribeDBInstances | Database inventory |
| `elbv2` | DescribeLoadBalancers, DescribeTargetGroups, DescribeTargetHealth, DescribeTags | Target counts and load balancer metadata |
| `s3` | ListBuckets, GetBucketLocation, GetBucketLifecycleConfiguration, ListMultipartUploads, ListParts | Global pass from us-east-1, filtered by bucket region |
| `cloudwatch` | GetMetricData | Regional telemetry, including continuation tokens |
| `pricing` | GetProducts | EC2 and RDS rates via us-east-1 |
| `ce` | GetSavingsPlansCoverage | Commitment advisor via us-east-1 |
| `cost-optimization-hub` | ListRecommendations | Advisor in the primary region |
| `sts` | GetCallerIdentity | Guided connection and identity recheck, live CLI and workspace scans, live doctor. Skipped in demo |

An unapproved operation raises `AWSReadOnlyViolation` with only the service
and operation. The workers propagate it through regional error handling.
It stops the scan before report storage, exits the CLI with code 1 and
returns HTTP 403 from the local API. Approved requests retain SDK retry
and error handling. Neither YAML recommendation rules nor environment
settings grant AWS operations.

### IAM scope

The [example identity policy](../deploy/aws-readonly-audit-policy.json)
lists 20 grants for the 21 SDK operations. AWS requires no grant for
[GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).
The ELBv2 IAM prefix is [elasticloadbalancing](https://docs.aws.amazon.com/service-authorization/latest/reference/list_elb-v2.html).
For [S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html),
ListBuckets maps to ListAllMyBuckets, GetBucketLifecycleConfiguration to
GetLifecycleConfiguration, ListMultipartUploads to ListBucketMultipartUploads
and ListParts to ListMultipartUploadParts.

- `Resource: "*"` covers the listed [EC2](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)
  and ELB discovery actions, S3 account bucket listing, classic CloudWatch
  metric queries, Pricing, Cost Explorer and Cost Optimization Hub reads.
  These queries have no individual resource ARN to target. The unfiltered
  [RDS inventory](https://docs.aws.amazon.com/service-authorization/latest/reference/list_rds.html)
  also uses this scope because it starts without DB identifiers.
- S3 bucket and object ARN patterns cover discovered names and keys in
  the commercial partition. The [resource account condition](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html)
  limits both to the principal's account. Listing parts reads metadata
  without granting GetObject. Review partition, regions and narrower bucket
  or key scopes for each deployment.

Live access resolves temporary or static credentials once per operation and
checks a non-root commercial identity. Guided analysis checks that the account
and principal still match the connection. A modeled operation limit of 5,000
includes the identity call. SDK retries and credential-provider calls are
outside that limit. AWS evaluates the principal's effective permissions independently. The
example does not revoke grants from other policies. Credential providers
may make their own calls to obtain or refresh credentials. The application
adds no role assumption or credential management operations.

### Synthetic provisioning

Only the private fixture seeder creates separate write-capable clients.
It runs inside `synthetic_aws()` with in-process Moto, disposable credentials,
isolated AWS settings and blocked SDK HTTP transport. It creates synthetic
network, compute, storage and database resources and publishes mock metrics.
Scanners receive the same guarded clients in both modes. The context yields
only the fixture manifest and restores process settings after use.

The shared scan path holds a process-local lock during AWS work. A competing
scan or live identity check fails immediately (HTTP 409 for API scans).
When a scanner or telemetry query fails or is cancelled, its concurrent
group cancels and awaits unfinished siblings before propagating the error.
Regional collection still waits for partial results and records ordinary
failures as warnings. Cancellation and policy denials propagate. Running
workers finish before transport is restored and the lock is released.
Other code can still observe temporary settings. Run the demo in its own process.

## Inventory and telemetry

`asyncio.gather` starts three scanner families together. They share an
`AsyncScanRunner` in `scanners/base.py`. A semaphore limits in-flight work
and a thread pool runs blocking boto3 operations. Both limits default to 16
per runner. The runner shuts down in a finally block. Some collection errors
produce warnings or empty results, so a finished scan can be incomplete.

| Scanner in `scanners/` | Selected inventory |
| --- | --- |
| `ec2_ebs.py` | Running EC2 instances, available EBS volumes, selected attached gp2 volumes, self-owned snapshots filtered by age or source volume, unassociated Elastic IPs |
| `rds.py` | RDS DB instances filtered by status |
| `network_s3.py` | NAT gateways and S3 endpoint context, active ELBv2 load balancers and target counts, S3 multipart observations, lifecycle status and collection gaps |

The registry in `telemetry.py` fixes each 3,600-second CloudWatch query.
The first listed signal per kind is the legacy primary.

| Namespace and dimension | Required metrics | Statistic | Unit |
| --- | --- | --- | --- |
| [AWS/EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/viewing_metrics_with_cloudwatch.html) · InstanceId | CPUUtilization | Average | Percent |
| AWS/EC2 · InstanceId | NetworkIn, NetworkOut | Sum | Bytes |
| [AWS/RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html) · DBInstanceIdentifier | DatabaseConnections | Maximum | Count |
| AWS/RDS · DBInstanceIdentifier | CPUUtilization | Average | Percent |
| AWS/RDS · DBInstanceIdentifier | ReadIOPS, WriteIOPS | Average | Count/Second |
| [AWS/NATGateway](https://docs.aws.amazon.com/vpc/latest/userguide/metrics-dimensions-nat-gateway.html) · NatGatewayId | BytesOutToDestination, BytesInFromSource, BytesInFromDestination, BytesOutToSource | Sum | Bytes |

`scanners/cloudwatch.py` plans all queries before sending work to regional
workers. More than 2,000,000 planned points stops collection. Choose fewer
regions or a shorter supported window. Each
[GetMetricData](https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricData.html)
batch uses the smaller of 500 queries and 100,800 divided by expected hours,
rounded down. A resource can span batches. Scan-local query IDs identify
responses even when reordered. An unknown ID invalidates its batch. An
individual denied query leaves other verified results available. Pagination
remains subject to the page and modeled request limits. Retention allows one
point per expected timestamp and counts duplicate readings as invalid evidence.
Additional metrics can increase monitoring charges. These bounds guarantee
neither a cost ceiling nor a particular memory footprint.

A scan anchors collection at the start of the current UTC hour. The requested
window ends there, exclusively. Every hour must have exactly one observation,
including the last closed hour. Seven days (168 buckets) is the minimum for
one weekly cycle. Missing hours, stale or future samples, invalid values,
mismatched identities, incompatible units or periods and incomplete results
skip ML. There is no interpolation. Interrupted pages retain usable samples
for investigation. Equal IDs across regions cannot share evidence. Scans
bypass the disk metric cache because it lacks verified account identity.

### Telemetry quality

`telemetry.assess` checks the AWS handoff, detector inputs and stored summaries.
`telemetry_issue()` wraps the same decision. The fetcher carries a bounded
reason, received count and query completion flag in the existing version 1
observation limitation. Unrecognized limitations block classification.

| State | Meaning |
| --- | --- |
| `sufficient` | The expected signal passed every check for at least seven complete days. Only behavioral observation is supported. |
| `partial` | Hours are missing, the window is shorter than seven days or the provider reported partial data. |
| `missing` | No series was supplied or a completed query returned no samples. |
| `invalid` | A response, association, window, sample, timestamp order or collection flag is inconsistent. |
| `unavailable` | A request, permission or pagination failure, or an unresolved collection limitation, prevents verification. |
| `unverified` | Required metadata or trustworthy historical context is absent. |
| `not_applicable` | This resource kind has no required behavioral metric. Inventory and recovery checks still apply. |

Structural resources skip the signal gate and gap count. Otherwise the gate
checks presence, collection flags, association, sampling metadata and window
before counting. For an aligned window, collection failure takes precedence
over invalid points, then partial or empty results, then suitability.
Provider identity conflicts and operation-policy failures still stop the scan.

`expected` is the number of closed UTC hours requested at scan start.
`received` counts returned values before filtering. `valid` counts unique
on-grid hours with a valid value, including measured zero. `missing` is
expected minus valid and `coverage` is valid divided by expected (0–1).
Unknown quantities are null. A completed query can yield sparse or invalid
samples. Duplicate hours, ordering errors or interrupted pagination can
leave coverage at 1 while `suitable` remains false. No gaps are filled.
Percent accepts fractional values from 0 through 100. Bytes and Count
require exact nonnegative integers through 2^53. Count/Second permits
fractions within the same range. All measurements must be finite numbers.

`assess_workload` runs the same quality check independently for each signal.
The version 1 `workload_evidence` projection lists required and insufficient
names, per-signal quality, sufficient count, activity signals, total joint quiet
hours and the longest contiguous quiet interval. The verdict's
`idle_streak_hours` retains the CPU streak for EC2 and uses the longest
joint interval for RDS and NAT. `telemetry_gaps` counts affected resources
once each, even if several signals failed. Activity names use only individually sufficient series.
Joint quiet hours stay null without a complete aligned set. A quiet hour
requires EC2 CPU at or below 2.5% with zero bytes in and out, or all zeros
for RDS or NAT. Hours outside those thresholds identify activity signals.
These descriptive counts supply no authority to change infrastructure.

## Seasonal evidence

`ml/seasonality.py` uses the same activity thresholds as joint quiet hours.
EC2 CPU is active above 2.5%. EC2 network bytes and every registered RDS
and NAT signal are active above zero. Each metric has its own binary mask.
The detector never pools different signals to establish recurrence.

Phase zero is the first requested UTC hour. The complete, ordered grid makes
phase the number of hours since that instant modulo 24 or 168. Each test
uses consecutive whole cycles from that same start. The trailing partial
week still contributes to daily and full-window activity. No data crosses
scans. For each metric and period the detector does the following.

1. Reserve the last complete cycle as a chronological holdout. Use only
   preceding complete cycles to select phases active in at least 80% of them.
   A template needs active and quiet phases.
2. For each cycle, count active phases shared with the template. Divide by
   the cycle's active hours for precision and by the template's active hours
   for recall. Both must reach 80%. The implementation compares integer
   products. Empty and all-active cycles cannot match. Undefined fractions
   are null.
3. Require the holdout and at least 80% of preceding cycles to match.
   Require at least two distinct active runs within the complete cycles
   so one continuous burst across a boundary cannot qualify.
4. Record `observed_recurrence` after at least seven daily or three weekly
   cycles pass the history requirement and the overlap tests succeed.
   Two matching weeks support only `possible_recurrence`. A daily match
   suppresses a weekly harmonic on that same metric. A different signal
   can independently show weekly recurrence.

Each period retains its state and supporting names. Overall evidence
prioritizes observed, then possible recurrence. Otherwise a short weekly
window yields `insufficient_history` even if the daily assessment found
`no_recurrence_observed`. With enough history, failure to establish a
pattern means only that it was absent from this test. Failed telemetry
gives `insufficient_evidence` without joint statistics. Structural findings
use `not_applicable`. Neither weekly history nor seasonality changes gap counts.
Only observed recurrence earns the legacy `periodic_batch` label on new
scans. It describes timing without inferring job type or owner intent.
Behavioral findings retain `no_action` and zero actionable savings.

## From observations to recommendations

One insufficient signal makes workload behavior unknown. Recovery and
policy protections still take precedence. For complete EC2 evidence, the
detector computes CPU peaks, idle runs, autocorrelation and Holt-Winters
forecasts. After identity and coverage checks, up to 64
identical regional vectors and thresholds can reuse statistical features
within one analysis. No verdicts or telemetry are shared between scans.

Spikes and autocorrelation can block a low-activity conclusion. They
cannot establish recurrence. Constant series have undefined correlation
and retain zero in the legacy diagnostic. Failed, nonconvergent or nonfinite
forecasts block low activity. An exact constant can supply its own labeled
value. Isolation Forest and Holt-Winters run only on EC2 CPU. EC2 low
activity requires all CPU readings at or below 2.5%, mean
CPU below 2.5%, p95 and forecast peak below 5%, maximum below 10%, at
least 168 consecutive idle hours, weekly autocorrelation below 0.35 and
zero traffic in both directions throughout. RDS and NAT require every
reading to be zero throughout. A positive secondary signal blocks low
activity even when the primary appears idle. No units are added together.
The legacy `zombie` label means observed low activity. The compatibility
label `healthy` conveys no assurance of health or capacity. These observations
support at most `observed` status. Protected resources retain `protected`.
Historical or unrecognized evidence can appear as `unverified`.
The API and reports expose `evidence_status` and `rationale`. Only `eligible` findings
can carry actionable savings. Policy checks include ignore tags, names,
protected environments, per-patch cost and proposal count. They apply
before matching. An unmatched recommendation can consume a slot.

The sole proposal is a gp3 data-volume review. The local convention
`NervStackReview=gp3` on the named volume requests review only. Both the
volume and running instance must have the same `Owner` and a matching
`Environment` of dev, development, test, sandbox or staging. The scanner
requires a single confirmed non-root attachment in the same zone, disabled
multi-attach and consistent gp2 IOPS for 1–1,000 GiB. Recovery and policy
exclusions apply to both resources. Operators must confirm identity,
ownership, dependencies, performance and recovery before deciding.

The model uses [EBS example rates](https://aws.amazon.com/ebs/pricing/)
of $0.10 and $0.08 per GiB-month. It deducts $0.04 per additional MiB/s-month
above the 125 MiB/s baseline to preserve the [gp2 throughput ceiling](https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html)
of 128 MiB/s through 170 GiB or 250 MiB/s above that. Only positive estimates
qualify. EC2 and RDS costs use a 730-hour month with cached rates, AWS Pricing
lookups or fallbacks. Estimates do not reconcile a bill.

## Terraform and local outputs

`iac/terraform_patcher.py` indexes local resource blocks using python-hcl2
and source spans. It requires a unique literal volume name, matching size
and zone, literal gp2 type and compatible tags. It skips ambiguous blocks,
instance expansion, lifecycle overrides and explicit performance settings.
The engine checks the syntax of each proposal and renders changes together
in memory, working from the bottom of each file. It never rewrites source or
runs Terraform. A finding can have no matching patch. The optional review
bundle contains `patches.json`, `remediation.patch` and `PR_SUMMARY.md`.

`storage/lakehouse.py` ingests scan metadata, findings, metrics, verdicts
and patches into DuckDB and exports findings and metrics to Parquet.
The metric key includes scan ID, resource ID, metric name and timestamp.
The primary `_telemetry_quality`, combined `_workload_evidence` and version 1
`_seasonal_evidence` metadata
are checked against actual series before writing and revalidated against
the registry and scan window on read. The seasonal reader checks counts,
overlap fractions, metric order and aggregate states against the recorded
quality. Missing combined or seasonal history stays
unverified. Stored points cannot refresh or upgrade historical evidence.
The writer streams Arrow batches per metric series with one DuckDB thread
to limit peak memory. Re-ingesting a scan ID replaces the entire DuckDB
snapshot atomically within the same mode. The next Parquet export checks
partitions dropped by the replacement. It writes an empty partition only
if all row groups still identify that scan. Exports replace individual files
outside the database transaction. Retry interrupted exports before use.
CLI reports query DuckDB for service totals, ranked findings and
trends. Managed CLI scans and guided analysis verify a saved owner in each
account database. Workspace API history is keyed by mode and workspace
directory identity. Use separate roots per account for live workspaces
and explicit CLI storage. The API lock covers scans, history, previews and exports.
Synchronous analysis and file I/O can delay requests. A scan can persist
before export fails.

The dashboard waits for a token before requesting session information.
Connecting an AWS profile and submitting an analysis require separate
confirmations. The server checks Host, Origin and authorization before parsing
API options. Previews
require an existing cached scan. See the [contract](development.md#private-api-and-docker)
and [limitations](limitations.md) before interpreting a diff.
