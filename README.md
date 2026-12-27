# CloudReaper

**Proof before delete.** CloudReaper is a local-first, open-source AWS FinOps
tool for investigating potential waste. It combines inventory, CloudWatch
signals and policy checks to explain recommendations, estimate monthly costs
and preview Terraform changes. No hosted service is required.

> **Development preview · Use synthetic data in an isolated environment.**
> Short or missing histories can lead to unsafe conclusions. Findings never
> authorize production changes. Generated Terraform can request destruction,
> even when it parses successfully. The API allows unauthenticated filesystem
> writes. Keep it private. Read the [limitations](docs/limitations.md).

[Quick start](#quick-start) · [Architecture](#architecture) ·
[Development](docs/development.md) · [Roadmap](docs/roadmap.md) ·
[Security](SECURITY.md)

## Why investigate idle resources?

An unused instance and a Sunday billing job can look identical on Tuesday.
A gap in telemetry tells you nothing about activity. A quiet database may be
a disaster-recovery standby, and an old snapshot may be a required backup.
If ownership or dependencies are unresolved, investigate before deciding.
CloudReaper can suggest where to look. A human reviewer still needs to
establish workload purpose, recovery needs and likely impact.

## Quick start

From the source checkout, use Python 3.11+ and a POSIX shell. Installation
needs access to dependencies. The synthetic demo runs offline without AWS
credentials or the Terraform executable.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
cloudreaper --help
work=$(mktemp -d)
cd "$work" || exit 1
cloudreaper doctor --demo --json
cloudreaper scan --demo --output-dir bundle
cloudreaper report --json
cat bundle/PR_SUMMARY.md
```

Keep `--demo` on scans, doctor and patch previews to avoid live AWS access.
Use a clean environment without AWS credentials or CloudReaper overrides.
The temporary directory keeps local DuckDB and Parquet data under `data/`.
The report shows service totals, ranked findings and scan trends. Review
`bundle/patches.json` and `bundle/remediation.patch` as text only.

### Example from the synthetic demo

One two-region Moto run with 14 days of hourly signals returned **10 findings
and 8 Terraform previews**. The synthetic `sunday-billing-aggregator` showed
periodic activity and received a scheduling recommendation. The detector
suggested termination for the simulated idle ETL workers.

| Synthetic monthly estimate | USD |
| --- | ---: |
| Modeled spend | $1,260.99 |
| Potential savings across findings | $1,229.96 |
| Portion represented by Terraform previews | $1,179.96 |

The preview amount is part of the total. All figures are estimates from
invented resources. No customer savings were measured.

### Optional local dashboard

Only on a trusted, isolated single-user machine without sensitive files,
run this from the same temporary directory with the environment active.

```sh
uvicorn cloudreaper.api.server:app --host 127.0.0.1 --port 8000
```

Open [the dashboard](http://127.0.0.1:8000/) to start a new synthetic scan.
Run one scan at a time. Never forward or publish the port. Stop with Ctrl+C.

## Architecture

```mermaid
flowchart TD
    UI[Local dashboard] <--> API[FastAPI]
    CLI[Typer CLI] --> Scan[Shared scan pipeline]
    API --> Scan
    Scan --> Inventory[AWS inventory scanners]
    Pricing[Cached or fallback rates and AWS Pricing] --> Inventory
    Inventory --> CW[CloudWatch collection]
    Inventory --> Detector[Statistical and rule-based analysis]
    CW --> Detector
    Detector --> Policy[YAML policy checks]
    Policy --> HCL[Terraform previews]
    Policy --> Report[Scan report]
    HCL --> Report
    Report --> Store[DuckDB and Parquet export]
    Store --> Queries[DuckDB reports]
    Queries --> CLI
    Queries --> API
    Report --> Bundle[Optional local review bundle]
```

- Boto3 scanners select EC2 instances, EBS volumes and snapshots, Elastic IPs,
  RDS instances, NAT gateways, ELBv2 load balancers and S3 buckets with stale
  multipart uploads.
- Hourly CPU, connection or traffic statistics inform workload rules for
  EC2, RDS and NAT respectively. Other findings use resource attributes.
- A working-directory `.cloudreaper.yaml` overrides built-in policy defaults.
  Rules can suppress recommendations before Terraform matching.

See [how a scan works](docs/architecture.md) for concurrency, pricing,
classification and storage details.

## AWS safety and limitations

CloudReaper checks each AWS operation against a fixed
[service and operation inventory](docs/architecture.md#read-only-aws-execution)
before the SDK sends it. Unknown services, unlisted reads and writes fail
locally even with broader credentials. Only the isolated Moto seeder writes
synthetic resources. Demo scanners use the same guard. Run one scan at a time.

Use independent least-privilege IAM. The [example policy](deploy/aws-readonly-audit-policy.json)
is for review only. Offline tests do not establish live AWS behavior or
the safety of proposed changes. The prototype lacks reliable telemetry
coverage checks, dependency analysis, verified Terraform identity and
measured savings. The [engineering roadmap](docs/roadmap.md)
prioritizes safety before broader investigation, GitOps and financial validation.

## Contributing and security

Start with [contributing](CONTRIBUTING.md) and the
[development guide](docs/development.md). Follow the [security policy](SECURITY.md)
for private reports. Keep credentials, customer data and Terraform state
out of issues and contributions.

## License

CloudReaper is licensed under the [Apache License 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution. Dependencies retain their own licenses.
