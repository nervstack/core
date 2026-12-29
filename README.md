# NervStack

**Proof before delete.**

NervStack is an open-core infrastructure intelligence and optimization product.
This local AWS preview combines inventory, CloudWatch
signals and policy checks to explain recommendations, estimate monthly costs
and preview Terraform changes. No hosted service is required.

> **Community Alpha candidate · 0.1.0 · Unpublished.** Use a trusted single-user machine.
> Findings never authorize production changes. The detector requires complete
> hourly telemetry for at least seven days. All EBS snapshots are protected.
> Keep the authenticated API on loopback in a private environment.
> Read the [limitations](docs/limitations.md).

[Quick start](#quick-start) · [Architecture](#architecture) ·
[Development](docs/development.md) · [Roadmap](docs/roadmap.md) ·
[Security](SECURITY.md)

Use an authorized source checkout or a maintainer-verified local wheel.

## Why investigate idle resources?

An unused instance and a Sunday billing job can look identical on Tuesday.
A gap in telemetry tells you nothing about activity. A quiet database may be
a disaster-recovery standby, and an old snapshot may be a required backup.
If ownership or dependencies are unresolved, investigate before deciding.
NervStack can suggest where to look. A human reviewer still needs to
establish workload purpose, recovery needs and likely impact.

## Quick start

Upgrading an existing workspace? Read the [migration guide](docs/development.md#migration-to-nervstack)
before starting the CLI or dashboard. Settings now use `NERVSTACK_` and
the default data directory is separate from earlier scans.

The release checks target CPython 3.11–3.14 on Linux x86-64. Other hosts
remain unverified. From a clean source checkout in a POSIX shell, installation
needs a patched pip with `--python` support and access to dependencies.
Run from a trusted working directory and a private, unrecorded terminal.

```sh
python3 -m venv --without-pip .venv-nervstack
python3 -m pip --python .venv-nervstack/bin/python install -c constraints/linux.txt pip
. .venv-nervstack/bin/activate
python -m pip install -c constraints/linux.txt --build-constraint constraints/linux.txt .
nervstack start
```

1. Open [the local dashboard](http://127.0.0.1:8000/) if the browser
   doesn't open. Paste the generated **local dashboard token** from your
   terminal into **Unlock**. Never enter AWS keys here.
2. In **Live AWS**, select a trusted AWS SDK profile or the default
   credential chain. Choose **Connect AWS**. This can run an existing
   configured credential process or refresh temporary credentials.
   Prefer a restricted read-only IAM role.
3. Confirm the account and role or user. STS verifies identity only.
   Review the [read-only IAM example](deploy/aws-readonly-audit-policy.json),
   choose regions and a 7–90 day window, and review the scope and potential
   API charges. **Run Analysis** rechecks identity and collects evidence.
4. Open a finding for its rationale. Check partial inventory and telemetry
   warnings before interpreting modeled costs and possible savings. **Scan History**
   reopens saved evidence for this account without refreshing AWS. Guided
   analysis needs no Terraform workspace and generates no proposals.

Modeled costs cover scan findings only. The scanner excludes some resources,
including attached gp3 volumes. See AWS billing for total account spend.

If profiles are hidden, check ownership and permissions. For a shared-writable
default directory you own on Linux or macOS, run `chmod 700 ~/.aws`, then
choose **Check profiles again**. Renew [SSO](https://docs.aws.amazon.com/cli/latest/reference/sso/login.html)
with `aws sso login --profile NAME` or [AWS console login](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html#login-with-console-credentials)
with `aws login --profile NAME` using AWS CLI 2.32.0 or newer. Replace
`NAME` with the profile supplying the session. Console login needs optional
CRT support. In the pinned environment, run
`python -m pip install --only-binary=:all: "botocore[crt]==1.45.8"`
and restart NervStack. Installing CRT is unnecessary for ordinary SSO profiles.

Use **Lock** to clear the page and Ctrl+C to stop the server. Never forward
the port. `nervstack start --no-browser --port 8001` prints the alternate
loopback address. Each launch generates a new token unless you supply
`NERVSTACK_API_TOKEN`. A generated token goes only to the controlling terminal.

For CLI use, `nervstack scan --regions us-east-1` starts a chargeable AWS
analysis with the SDK defaults. Add `--profile NAME` to choose a profile.
`nervstack report` reads the last managed selection offline. Use
`report --account ACCOUNT_ID` or `report --demo` to select another history.
`nervstack storage` shows the private data root. On Linux this is
`$XDG_DATA_HOME/nervstack` or `~/.local/share/nervstack`. Managed CLI and
dashboard AWS history is separate per account. Existing reports stay in place.

### Offline evaluation

Choose **Synthetic Demo** and **Run Synthetic Demo** in the dashboard, or
use a temporary workspace with the installed CLI.

```sh
work=$(mktemp -d)
cd "$work" || exit 1
export XDG_DATA_HOME="$work/xdg"
nervstack doctor --demo --json
nervstack scan --demo --output-dir bundle
nervstack report --json
cat bundle/PR_SUMMARY.md
```

Keep `--demo` on scans, doctor and patch previews to avoid live AWS access.
Use a clean environment without AWS credentials or NervStack overrides.
The report shows costs by resource type, ranked findings and scan trends. Review
`bundle/patches.json` and `bundle/remediation.patch` as text only.

`nervstack patch --demo` runs a scan and displays unified diffs. Use
`--tf-dir` to read a synthetic workspace and `--output-dir` to export a
review bundle. NervStack never rewrites Terraform source or runs Terraform.
Outside demo mode, matching requires explicit `--tf-dir`. Existing data and
bundle directories must be private (0700 on POSIX). The CLI no longer
accepts `--apply`. API clients should use
`POST /api/patches/preview` and omit the old `apply` field. Cached API previews
and exports expire 15 minutes after scan start. They recheck local policy
and source only. Run a new scan to refresh AWS evidence.

### Example from the synthetic demo

The default two-region demo returns **10 findings and 0 Terraform previews**.
The production Sunday batch worker and two recovery snapshots are protected.
Three available volumes lack evidence for removal. The remaining four
workloads show low activity on a single metric. All ten retain their modeled
costs and receive `no_action`.

| Synthetic monthly estimate | USD |
| --- | ---: |
| Modeled cost of findings | $1,260.99 |
| Actionable estimated savings | $0.00 |

The bundle includes evidence and reasons in `PR_SUMMARY.md`, an empty JSON
list and an empty diff. The demo measures no customer savings.

### Advanced local dashboard

`nervstack serve` keeps the advanced workspace API and disables guided
connections. Use a fresh private directory. In a private
POSIX terminal with tracing and recording off, generate a fresh token and copy
it from the terminal into the dashboard. Keep it out of URLs, files and logs.

```sh
cd "$(mktemp -d)" || exit 1
NERVSTACK_API_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
export NERVSTACK_API_TOKEN
printf '%s\n' "$NERVSTACK_API_TOKEN" >/dev/tty
nervstack serve
unset NERVSTACK_API_TOKEN
```

Open [the dashboard](http://127.0.0.1:8000/), enter the token, choose
**Unlock**, then **Synthetic Demo** and **Run Synthetic Demo**.
**Terraform Proposals** can export a local review bundle even when there are
no proposals. **Scan History** is read-only. Lock the workspace to clear the
in-memory token. Stop the server
with Ctrl+C. Never forward or publish the port. See the
[local API contract](docs/development.md#private-api-and-docker) for directories,
authentication and preview requests.

To inspect saved AWS evidence, close the CLI writer and replace the launch line
above with `NERVSTACK_LIVE_REPORT_DIR=/absolute/private/cli-data nervstack serve`.
Use the existing CLI data directory containing `nervstack.duckdb`. After
**Unlock**, select **Live AWS**. Reload reads the latest stored report without
AWS credentials, a Terraform workspace or provider refresh. With
`nervstack start` the same optional source appears as **Stored CLI**.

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
- The only current proposal is a [limited gp2-to-gp3 review](docs/architecture.md#from-observations-to-recommendations).
  A local `.nervstack.yaml` can further restrict proposals. Mandatory evidence
  and recovery checks always apply.

See [how a scan works](docs/architecture.md) for concurrency, pricing,
classification and storage details.

## AWS safety and limitations

NervStack checks each AWS operation against a fixed
[service and operation inventory](docs/architecture.md#read-only-aws-execution)
before the SDK sends it. Unknown services, unlisted reads and writes fail
locally even with broader credentials. Only the isolated Moto seeder writes
synthetic resources. Demo scanners use the same guard. Run one scan at a
time. Live account testing is deferred to
[controlled maintainer validation](docs/development.md#deferred-aws-validation).

Use independent least-privilege IAM. The [example policy](deploy/aws-readonly-audit-policy.json)
is for review only. Offline tests do not establish live AWS behavior or
the safety of proposed changes. The prototype lacks comprehensive
dependency analysis, verified Terraform identity and
measured savings. The [engineering roadmap](docs/roadmap.md) prioritizes
foundation and security, then AWS intelligence and Kubernetes integration.

## Contributing and security

Start with [contributing](CONTRIBUTING.md) and the
[development guide](docs/development.md). Follow the [security policy](SECURITY.md)
for private reports. Keep credentials, customer data and Terraform state
out of issues and contributions.

## License

NervStack is licensed under the [Apache License 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution. Dependencies retain their own licenses.
