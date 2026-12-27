# How a scan works

CloudReaper runs in a local Python process. The [overview diagram](../README.md#architecture)
shows the shared path. Module paths below are relative to [src/cloudreaper](../src/cloudreaper/).

## Entry points and scope

Typer in `cli.py` and FastAPI in `api/server.py` both call `_execute_scan`.
`config.py` reads Pydantic settings from the environment and local `.env`.
Command options and API requests supply overrides. `schemas.py` defines the
findings, time series, verdicts, patches and scan report passed between stages.

The CLI defaults to live access for scans. In demo mode, `demo/seed_moto.py`
seeds Moto in memory, substitutes AWS settings and blocks outbound SDK requests
during inventory and telemetry collection. Pricing uses fallback rates and
commitment advice uses a synthetic example. The same analysis and storage
code runs in both modes. Keep data directories separate.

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
3. `policy.py` loads the working directory's `.cloudreaper.yaml` or embedded
   defaults. Tag and name exclusions, protected environment actions, a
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
The engine renders proposed HCL and checks parsing. A finding can have no
matching patch. The optional review bundle contains diffs, JSON and Markdown.

`storage/lakehouse.py` ingests scan metadata, findings, metrics, verdicts
and patches into DuckDB via PyArrow and exports findings and metrics to
Parquet. CLI reports query DuckDB for service totals, ranked findings and
trends. FastAPI also caches reports in memory for patch requests. A cache
miss on the apply endpoint can trigger a new scan.

The bundled `dashboard/index.html` calls FastAPI and starts a demo on load.
Local storage avoids a hosted service, but synchronous analysis and file I/O
can block API requests. The process shares AWS settings and filesystem
permissions across requests. There is no authentication or tenant isolation.
See [limitations](limitations.md) before using the API or interpreting a diff.
