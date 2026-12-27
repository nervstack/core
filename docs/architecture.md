# How a scan works

NervStack runs in a local Python process. The [overview diagram](../README.md#architecture)
shows the shared path. Module paths below are relative to [src/nervstack](../src/nervstack/).

## Product direction

NervStack is an open-core infrastructure intelligence and optimization product.
AWS and Kubernetes are the initial platforms. Only AWS collection is implemented
in this preview. Planned EKS-to-AWS resource correlation will connect workloads
to their underlying resources so shared costs can be counted once. Azure and
GCP are future expansion targets.

Python remains the primary backend. The planned React and TypeScript frontend
will offer a Groundcover-inspired infrastructure topology view. Investigators
will be able to edit connected-node workflows to explore resource relationships
without changing the infrastructure itself. The current dashboard is static HTML
and JavaScript served by FastAPI.

Essential infrastructure safety checks remain open source. Provider access is
read-only and default-deny. AI must never override deterministic safety policies.
Infrastructure changes require human review and validation. Autonomous mutation
is prohibited. Preserve feature-based Git history and keep commits, merges and
pushes under explicit maintainer control.

## Entry points and scope

Typer in `cli.py` and FastAPI in `api/server.py` both call `_execute_scan`.
`config.py` reads `NERVSTACK_` settings from the environment and local `.env`.
See the [migration guide](development.md#migration-to-nervstack) for data and policy paths.
Command options and API requests supply overrides. `schemas.py` defines the
findings, time series, verdicts, patches and scan report passed between stages.

The CLI defaults to live access for scans. In demo mode, `demo/seed_moto.py`
seeds Moto in memory, substitutes AWS settings and blocks outbound SDK requests
during inventory and telemetry collection. Pricing uses fallback rates and
commitment advice uses a synthetic example. The same analysis and storage
code runs in both modes. Keep data directories separate.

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
| `sts` | GetCallerIdentity | Live doctor only, skipped in demo |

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

AWS evaluates the principal's effective permissions independently. The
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
| `network_s3.py` | NAT gateways and S3 endpoint context, active ELBv2 load balancers and target counts, S3 buckets with stale multipart uploads and no detected abort rule |

`scanners/cloudwatch.py` groups queries by region, batches GetMetricData
requests and sorts returned samples by timestamp. Each supported resource
gets **one hourly signal**.

| Resource | Metric | Statistic |
| --- | --- | --- |
| EC2 | CPUUtilization | Average |
| RDS | DatabaseConnections | Maximum |
| NAT gateway | BytesOutToDestination | Sum |

Live collection can reuse a DuckDB metric cache keyed by lookback and
regional resource IDs. Demo scans bypass it. The merged series map uses
resource ID alone, so equal IDs in different regions can collide.

## From observations to recommendations

1. Inventory assigns estimated monthly USD costs. The pricing catalog uses
   cached rates, AWS Pricing lookups and fallbacks for EC2 and RDS. It
   assumes 730 hours per month and uses fixed hourly or storage rates for
   other services.
2. `ml/detector.py` combines statistics and explicit rules. EC2 checks idle
   streaks, peaks, burst ratios, daily and weekly autocorrelation and a
   statsmodels Holt-Winters forecast with fallbacks. A batch pattern can
   lead to scheduled stops before termination rules run. RDS and NAT rules
   use different connection and traffic thresholds. The scikit-learn
   Isolation Forest anomaly fraction is computed but does not select actions.
   Other resources use structural checks. Action-specific ratios or caps
   convert cost into estimated savings.
3. `policy.py` loads the working directory's `.nervstack.yaml`, falling back to
   the legacy policy and then embedded defaults. Tag and name exclusions,
   protected environment actions, a
   monthly cost ceiling and a count limit can suppress actions and zero
   their savings. This happens before Terraform matching, so an unmatched
   recommendation can consume a slot.
4. `scanners/commitments.py` summarizes potential EC2 savings and attempts
   Cost Explorer and Cost Optimization Hub reads in live mode. The report
   carries advisory text. This step does not reconcile a bill.

## Terraform and local outputs

`iac/terraform_patcher.py` indexes local resource blocks using python-hcl2
and source spans. It filters by type, checks identifier or bucket literals,
then tries the Name tag. A claimed address is skipped on subsequent matches.
The engine checks the syntax of each proposal and renders changes together
in memory, working from the bottom of each file. It never rewrites source or
runs Terraform. A finding can have no matching patch. The optional review
bundle contains `patches.json`, `remediation.patch` and `PR_SUMMARY.md`.

`storage/lakehouse.py` ingests scan metadata, findings, metrics, verdicts
and patches into DuckDB via PyArrow and exports findings and metrics to
Parquet. CLI reports query DuckDB for service totals, ranked findings and
trends. FastAPI caches reports in memory. `POST /api/patches/preview`
renders cached proposals against the selected workspace. An absent or
uncached scan ID starts a new scan. A scan can persist before export fails.

The bundled `dashboard/index.html` calls FastAPI and starts a demo on load.
Local storage avoids a hosted service, but synchronous analysis and file I/O
can block API requests. The process shares AWS settings and filesystem
permissions across requests. There is no authentication or tenant isolation.
See [limitations](limitations.md) before using the API or interpreting a diff.
