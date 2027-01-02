# Development and verification

## Architecture

`pyproject.toml` defines the Hatchling build, Typer console script and tool settings.
Python 3.11 is the floor. CI targets 3.11–3.14. The Docker base uses 3.12.

See [architecture](architecture.md) for module responsibilities and data flow,
[limitations](limitations.md) for safety boundaries and [contributing](../CONTRIBUTING.md)
for review conventions. Record planning changes in the [roadmap](roadmap.md).
Keep quick-start examples in the README and verification steps here.

`tests/` contains pytest unit and integration tests. `deploy/` contains an example
read-only IAM policy. No AWS setup is needed for development. The tracked
`.nervstack.yaml` illustrates the default policy embedded in `policy.py`.
A working-directory policy overrides the defaults. Use a fresh working directory
to avoid local configuration or combining demo and other results.

## Migration to NervStack

Use a fresh virtual environment as shown [below](#reproduce-the-checks).
The distribution, import package and executable changed from `cloudreaper`
to `nervstack`. There is no alias. Old editable installs can leave an
obsolete command and metadata pointing at the same checkout. Check
`python -m pip list --editable` and `command -v nervstack`. Update Python
callers to use `nervstack.policy.NervStackPolicy` in place of `ReaperPolicy`.
Use `nervstack start` for guided setup or `nervstack serve` for the
advanced API. The health service ID is
`nervstack`. Local containers now run as `nervstack` in `/home/nervstack`.

Before starting a scan or opening the dashboard, back up your workspace
and review these settings.

- **Environment.** Replace `CLOUDREAPER_` with `NERVSTACK_` in the shell
  and local `.env`. The old prefix is ignored. For example, use
  `NERVSTACK_MAX_CONCURRENCY=4`. AWS SDK variables are unchanged. Always
  pass `--demo` explicitly for offline work.
- **Policy.** Scans and `nervstack policy-check --json` use `.nervstack.yaml`
  first, then `.cloudreaper.yaml` if present, then built-in defaults. Files
  are never merged or rewritten. Review and copy custom rules into the new
  file without replacing any existing rules. Compare with
  `nervstack policy-check --policy .cloudreaper.yaml --json` when migrating.
  Both `ReaperIgnore` and `NervStackIgnore` remain effective with custom rules.
  The default production policy blocks every change action. Run
  `nervstack policy-check --json` before scanning. Version 1 accepts a YAML
  mapping. Omit the file or use `{}` for defaults. Duplicate keys, unrecognized
  fields, unsupported versions, aliases and non-mappings now fail validation.
  Use positive finite numbers for cost limits and integers for proposal counts.
  Quote tag strings such as `"yes"` so YAML preserves them as text.
- **Storage.** `nervstack storage` prints the active root. Linux uses
  `$XDG_DATA_HOME/nervstack` or `~/.local/share/nervstack`, macOS uses
  `~/Library/Application Support/nervstack` and Windows uses
  `%LOCALAPPDATA%\nervstack`. Managed CLI scans use `demo/` or
  `accounts/<account-id>/` with separate DuckDB, lake and pricing data.
  Guided scans share the latter. `last-report` selects the CLI default.
  Use private operator-owned paths without links or shared writable parents.
  New POSIX directories use 0700 and private files use 0600.
- **History.** Existing `data/nervstack/` and CloudReaper files stay in place.
  Close writers and use `nervstack report --data-dir PATH --json` on a
  private CLI directory containing `nervstack.duckdb`. This reads older
  verdicts without evidence status as unverified and suppresses actions,
  savings and proposals. New writes add optional `scan_context` and `scan_dependencies` tables.
  Historical windows and completeness remain unknown when absent.
  Ranked CLI JSON and API findings include `telemetry_quality` with the
  [state and counts](architecture.md#telemetry-quality) recorded at scan time.
  DuckDB and Parquet use the reserved `_telemetry_quality` key in finding
  metadata. Its version 1 summary is rechecked against the scan window on
  read. The raw key is excluded from report metadata. `collection_complete`
  describes query completion. Legacy series still mark sparse responses
  incomplete. New metric inputs must supply numeric samples and aware times.
  Naive legacy times cannot verify an observation.
  The [registry](architecture.md#inventory-and-telemetry) defines the
  primary returned by `metric_spec(kind)`. Use `metric_specs(kind)` for
  all required signals or `metric_spec(kind, name)` for one. The fetcher
  returns `metrics[resource_id][metric_name]`. Legacy detector and writer
  calls can still supply a single primary series. It cannot satisfy the
  multi-metric gate. `get_metric_series_for_resource(resource_id, scan_id,
  metric_name=None)` defaults to that primary, even for older databases.
  CLI JSON and API ranked findings add `workload_evidence` from reserved
  version 1 `_workload_evidence` metadata. Absent or inconsistent summaries
  stay unverified. The separate version 1 `_seasonal_evidence` summary
  supplies public `seasonal_evidence` for each ranked finding. All three
  reserved keys are removed from public metadata. Never upgrade a legacy
  `periodic_batch` label from stored points. For a new signal, test
  [recurrence](architecture.md#seasonal-evidence) with aligned synthetic
  series in `tests/test_seasonality.py` and check the history round trip.
  `report --json` includes a `cost_scope` explanation. Existing spend fields
  retain their names and sum modeled finding costs within each scan or group.
- **Overrides and exports.** CLI `--data-dir` or `NERVSTACK_DATA_DIR` selects
  the original direct layout. Use separate directories for each account and
  mode. For the API, `NERVSTACK_DATA_DIR` sets the root for partitions.
  Custom `NERVSTACK_DUCKDB_PATH` and `NERVSTACK_PARQUET_DIR` must stay
  inside it. CLI `--data-dir` resets both to defaults under that directory.
  Use a fresh private directory (0700 on POSIX). Existing permissions are
  never repaired automatically. Export DDL as `.sql` or `.txt` outside storage.
- **Generated text.** Athena DDL now defaults to `nervstack_finops`. Specify
  `--database` and `--bucket` for existing names. Terraform previews use
  only the [supported gp3 review](architecture.md#from-observations-to-recommendations).
  Never reuse historical proposals as current recommendations.

## Inspect dependency history

Use `nervstack report --graph` with the existing report selectors to read local
JSON. Ordinary CLI and API detail responses provide counts and up to 12 direct
relationships, 12 target registrations and 12 unresolved details per finding.
They identify peers by opaque ID. An absent count means unknown.

`FinOpsLakehouse.get_dependency_graph(scan_id)` returns a validated local
`Graph` or `None` for unverified history. Check `graph.summary()` before
querying `node`, `incoming`, `outgoing` or `neighbors` by graph ID. For example,
`graph.traverse(key, direction="downstream", relations={"attached_volume"})`
follows only outgoing attachments. Upstream follows incoming edges.
Traversal uses a visited set, defaults to depth 1 and allows at most depth 5,
500 nodes including the start and 1,000 edges. Check `truncated` for result caps.
Reachability cannot establish impact.

Limits are 20,000 nodes, 50,000 directed edges, 60,000 observations including
limitations, 512 input observations per reporting resource, 256 characters
per native ID and 16 MiB per stored snapshot. Exceeding a graph budget leaves
relationship evidence unavailable. AWS execution limits remain fatal.
Run `python -m pytest -q tests/test_dependencies.py` for offline fixtures and
`python tools/benchmark_graph.py` for the fixed 1,000-resource Linux benchmark.
Its build timing includes validation and indexing after fixture preparation.

## Adding an AWS read

1. Use `scanners.base.create_boto_client` for scanners. Other application
   callers use `aws_runtime.create_boto_client`. Keep synchronous scanner
   requests in the bounded worker pool. Do not construct SDK clients directly.
2. Identify the exact SDK service and modeled operation, including requests
   made by paginators and waiters. Review data exposure, cost and the minimum
   resource scope. Add only required reads to `READ_ONLY_OPERATIONS` and the
   [operation inventory](architecture.md#read-only-aws-execution).
3. Check the AWS Service Authorization Reference. Update the
   [IAM example](../deploy/aws-readonly-audit-policy.json) and test any
   differing action names. Keep local allowlist violations fatal. For allowed
   operations denied by AWS, preserve uncertainty and report collection gaps.
4. Add offline success and rejection tests. Use botocore Stubber or
   `synthetic_aws()` and verify denied calls never reach transport. Run
   `python -m pytest -q tests/test_aws_runtime.py tests/test_scanners.py`
   before the full checks below. The tests inspect SDK construction and
   compare the policy with installed SDK models. Live IAM remains untested.

## Reproduce the checks

Use a clean checkout, a private temporary directory and CPython 3.11–3.14
on Linux x86-64. Keep the environment free of AWS credentials. The base
install includes ML, the API and Moto. The historical `ml`, `api` and
unused `ai` extras are empty. Build checks and audits use separate extras.
Use a patched host pip with `--python` support to bootstrap only pinned pip.
This avoids inheriting unneeded setuptools from Python 3.11's venv seed.

```sh
python3 -m venv --without-pip .venv-nervstack
python3 -m pip --python .venv-nervstack/bin/python install -c constraints/linux.txt pip
. .venv-nervstack/bin/activate
export PIP_BUILD_CONSTRAINT="$PWD/constraints/linux.txt"
python -m pip install -c constraints/linux.txt --only-binary=:all: -e '.[dev,release]'
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
node --check src/nervstack/dashboard/dashboard.js
git diff --check
gitleaks detect --redact --log-opts=--all
python -m pip_audit --strict --no-deps --disable-pip -r constraints/linux.txt
out=$(mktemp -d)
python -m build --outdir "$out"
python -m twine check --strict "$out"/*
python tools/check_release.py "$out" --check-environment
bash tools/smoke_wheel.sh "$out"
```

For the offline browser tests, install Google Chrome and keep Playwright
outside the release environment. From the activated environment, run

```sh
browser=$(mktemp -d)
python -m pip install --target "$browser" playwright
PYTHONPATH="$browser" python -m pytest -q -k browser
```

The guided test launches the real loopback server with temporary SDK profiles
and substitutes modeled responses before transport. The CI Python jobs skip
the browser tests when Playwright is absent. Check the separate results.

The default build makes a wheel from the sdist. Keep the Hatch file list
and Docker allowlist synchronized. The environment check requires an exact
match to the applicable pins in a fresh release environment, including
transitive packages. The archive checker rejects extra members and
compares source, assets, metadata, entry point, LICENSE and NOTICE. The
smoke script makes a fresh base environment and reinstalls the same wheel
over a synthetic history. For an upgrade, back up private data first, then
use `python -m pip install --upgrade -c constraints/linux.txt /path/to/verified.whl`
from the checkout. Confirm `nervstack --version` and check a copied database
with `nervstack report --data-dir PATH --json`. Use a fresh environment for
the CloudReaper migration above. Never use old previews to authorize work.

Linux constraints pin the combined runtime, development, release and build
resolution. Python 3.11 needs different scientific wheels. For updates,
resolve `.[dev,release]` in a new environment per minor, including Hatchling,
its editable helper and pip. Compare `python -m pip list --format=freeze`
with the applicable pins, review changed wheel metadata and licenses, merge
identical pins and mark differences by Python version. Repeat every check.
The advisory command reads all pins without installing untrusted projects.
Also audit any additional packages already present in a reused environment.

The default two-region example seeds
14 days of metrics across 17 series (5,712 measurements). The resource
names and workload patterns are synthetic. A longer window leaves gaps.
The Sunday worker should show two matching weekly CPU cycles and possible
recurrence. Test three or more weeks with direct synthetic series.
Timestamps, scan IDs and Moto-generated identifiers vary. The default scan
should report ten resources, three protected findings, three with insufficient
evidence and four observations. Expect zero proposals and $0.00 actionable savings.
A passing HCL parse does not validate ownership, dependencies or safety. Never deploy the sample
or generated bundle. Verify that the packaged example and any synthetic
`--tf-dir` fixture remain byte-for-byte unchanged.

## Private API and Docker

Follow the [quick start](../README.md#quick-start) or
[advanced launch](../README.md#advanced-local-dashboard).
Both launchers bind one worker to 127.0.0.1. Use that
address or localhost with the selected port. Browsers must use the same
origin. Non-browser clients may omit Origin. Send `Authorization: Bearer <token>`
on every `/api/` request. Use a fresh `secrets.token_urlsafe(32)` value.
The server reads its environment at startup and ignores the CLI's `.env`.
Keep the working directory and its policy under operator control.

For `serve`, use a private Bash terminal with recording and tracing off.
The following subshell generates a fresh token, shows it on the controlling
terminal for **Unlock** and discards the variable on exit. Use a temporary
working directory without custom NervStack paths or AWS credentials.

```sh
(
  set -e
  cd "$(mktemp -d)"
  export XDG_DATA_HOME="$PWD/xdg"
  NERVSTACK_API_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
  printf '%s\n' "$NERVSTACK_API_TOKEN" >/dev/tty
  export NERVSTACK_API_TOKEN
  nervstack serve
)
```

Open [the dashboard](http://127.0.0.1:8000/), unlock it and run **Synthetic Demo**.
Stop the process with Ctrl+C. For automated verification, export a new token
in a private subshell, omit the display step and run `python tools/smoke_api.py`
from the checkout with the same token while the server runs. The smoke test
creates synthetic history and a bundle. Use disposable, separate storage.
See [token rotation](../SECURITY.md#rotate-a-dashboard-token).

- Unlock uses `GET /api/session`. Only `start` offers guided AWS access.
  It lists trusted local SDK profile names without resolving credentials.
  Explicit `POST /api/aws/connect` checks STS in us-east-1. The selected
  profile may invoke an operator-configured process, SSO or a role chain.
  Renew expired sessions outside NervStack. Use a non-root commercial AWS
  identity with the [reviewed reads](../deploy/aws-readonly-audit-policy.json).
  **Check profiles again** repeats local discovery only. For
  [console login](https://docs.aws.amazon.com/sdkref/latest/guide/feature-login-credentials.html),
  the pinned SDK's optional `botocore[crt]==1.45.8` selects `awscrt==0.38.3`.
  Follow the [quick start](../README.md#quick-start) in a separate environment
  to keep the exact release dependency check reproducible.
- `POST /api/aws/analyses` requires confirmation, a connection header,
  a single-use ticket, 1–32 distinct regions and 7–90 days. It verifies
  the account and principal again and uses operation-local credentials.
  Inventory includes global S3 discovery and pricing and commitment reads.
  The 5,000 modeled-call and 500-page limits exclude credential resolution
  and SDK retries. They cannot cap charges. Locking or closing a tab does
  not cancel work. Reconnect and check history before retrying.
- `GET /api/aws/history` and `/api/aws/history/{scan_id}` require the
  current connection header and read saved account evidence offline.
  Managed and external history cannot populate the preview cache.
- `NERVSTACK_TF_DIR` selects an existing workspace. The default is the packaged
  demo. Indexing skips hidden and dependency directories and reads only
  `.tf` files (512 files, 2 MiB each, 16 MiB total, 10,000 entries, depth 32).
  Policy YAML is limited to 256 KiB without aliases.
- The workspace API uses subdirectories by mode and workspace identity.
  `NERVSTACK_EXPORT_DIR` defaults to `nervstack-bundles` beside the
  platform's default storage root. Use
  three disjoint roots without links. Existing data and bundle roots must
  be private (0700 on POSIX).
- For an external CLI report, replace the launch line above with
  `NERVSTACK_LIVE_REPORT_DIR=/absolute/private/cli-data nervstack serve`.
  Use a separate, existing private directory with a cleanly closed CLI
  `nervstack.duckdb` (0600 on POSIX). This enables read-only report and
  history access through `GET /api/live-reports`, `/latest` and
  `/scans/{scan_id}` under that prefix. No credentials or workspace
  are needed. Only live rows with a compatible evidence schema are served.
- POST JSON to `/api/scans` with `{}` for a demo. Optional fields are
  `regions`, `lookback_days`, `demo` and `export`. Live workspace scans require
  `NERVSTACK_API_ALLOW_LIVE=true`, an explicit non-demo workspace and
  `demo: false`. Development tests must stay offline.
- POST `{"scan_id":"<id>","export":true}` to `/api/patches/preview` for a
  bundle. Omit `export` to preview only. Match the scan mode. The last 16
  scans are cached in creation order. Missing IDs return 422 and unavailable
  IDs return 404, including after restart. API previews and exports,
  including the initial result, expire
  15 minutes after the UTC scan start. Expired or inconsistent timestamps
  return 410 and require a new scan. Preview rechecks local policy and
  Terraform source against the original findings. A changed proposal or
  a mismatch with the stored scan times or patches returns
  422. The response includes `scan_started_at` and
  `provider_evidence_refreshed: false`. Only a new scan collects fresh evidence.
- GET `/api/scans` or `/api/scans/{scan_id}` for history and detail.
  Overview uses all verdicts and service totals. Investigation filters cover
  up to 50 ranked findings. Scan History lists up to 20 records per source.
  Detail is marked historical. It never refreshes provider evidence. Only
  `limit` and `demo=true|false` are accepted. Remove `tf_dir`, `data_dir`,
  `output_dir` and `apply` from clients. Unknown fields and POST query options
  return 422. The apply route and CLI flag are gone.

Check `/health` and the dashboard, then verify a missing token returns 401
without creating data. Policy denials return 403 and overlapping operations
can return 409. Keep the development container offline with no customer
mounts, AWS credentials, host networking or published ports.

```sh
docker build --pull -t nervstack:dev .
sh tools/smoke_container.sh nervstack:dev
```

The script exercises rejected startup, non-root identity, loopback, authentication,
dashboard assets, synthetic scan, export, reports and graceful shutdown with
networking disabled. It removes only its own containers. The image stays local.

## Synthetic benchmarks

Run one process at a time with a private disk-backed temporary root and
enough RAM. Use a memory limit or an external monitor and stop before
exhausting memory or disk. On Linux, for example,

```sh
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
timeout 450 python tools/benchmark.py --size 100
timeout 450 python tools/benchmark.py --size 1000 --unique
timeout 450 python tools/benchmark.py --size 100 --dense
```

Sizes are 100, 1000, 5000 and opt-in 10000. The mixed case meters one
quarter of resources, with structural observations, protected snapshots
and synthetic gp3 reviews in the rest. Dense mode meters every resource.
Each signal has 720 hourly samples including intentionally invalid vectors.
The harness first interrupts a paged request, then collects independently.
It uses four bounded workers, mocked GetMetricData and preconstructed
inventory. Request counts include the failed attempt. It does not measure
AWS latency, inventory enumeration or HTTP overhead.

JSON reports process CPU time, wall time, peak RSS in KiB, first and
repeated report queries, storage bytes and safety checks. Total includes
a separate seasonal assessment including telemetry validation. The report
counts resources with observed and possible recurrence. Classification revalidates every
series. Default traces repeat, so identical vectors benefit from per-scan
feature reuse. `--unique` varies CPU signals per resource. Compare both
before extrapolating. A dense group of five resources produces 17 series.
At 720 hours per series, dense runs of 1,000 or more and mixed runs of
5,000 or more exceed the 2,000,000-point collection guard and stop.
Use smaller tiers without changing the guard. The single DuckDB worker reduced peak
memory locally. It can limit throughput on larger queries. Compare both
wall time and peak RSS on the intended host. Synthetic results cannot establish
production capacity or relax the 15-minute preview expiry.

## Controlled AWS validation

Only a maintainer with separate authorization should conduct this check.

1. Use a small dedicated test account and temporary least-privilege credentials.
   Review effective permissions and the [operation inventory](architecture.md#read-only-aws-execution),
   including account-wide bucket enumeration, billing reads and pricing calls.
   Select one explicit region, a private empty data root and low concurrency.
2. Estimate metric, request, retry, pagination and resource charges at current
   [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/),
   [Cost Explorer](https://aws.amazon.com/aws-cost-management/aws-cost-explorer/pricing/)
   and service rates. Set a request budget, stop criteria and
   [budget alerts](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html).
   Alerts can lag and do not cap spending. Prefer existing historical resources.
   Avoid creating NAT gateways, clusters, databases or fleets for validation.
3. Check identity privately. Run one explicitly scoped read-only inventory
   with a seven-day window. Record actual calls and retries, wall and CPU
   time, peak RSS and storage. Compare representative responses, pagination,
   dimensions, timestamps, units and gaps against the provider console.
   Confirm all operations are allowed reads, each snapshot remains protected
   and young resources or gaps cannot meet the 168-hour floor.
4. Compare results with the same synthetic mix, documenting differences.
   Stop on unexpected scope, permissions or cost. The operator owns cleanup
   of any separately approved fixtures, local data and temporary access.
   Never share raw reports, identifiers or credentials.

## Before publication

The Community Alpha candidate uses version 0.1.0. A maintainer must
approve the final version and verify package-name availability, publisher
authorization, branding and a [private reporting channel](../SECURITY.md).
Review all public-bound files and history with redacted secret scanning,
third-party licenses, bundled native libraries, source obligations and image
notices. Preserve historical NOTICE and author attribution. Require independent
private CI and container checks on the exact candidate commit. Review any
separately authorized lab results and release assets privately. The workflow
retains no build artifacts and has no publication step or publisher credentials.
