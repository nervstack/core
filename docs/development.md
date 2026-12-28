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
Use `nervstack serve` for the dashboard. The health service ID is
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
  The default production policy blocks every change action.
- **History.** Defaults now live under `data/nervstack/` with
  `nervstack.duckdb`, `lake/` and `pricing_cache.json`. Opening a database adds
  `verdicts.evidence_status` if missing. Old rows remain intact. Reports label
  them `unverified` and suppress actions, savings and proposals. Existing
  Parquet files and bundles retain their original contents until replaced.
  The old `data/cloudreaper.duckdb`, `data/lake/` and
  `data/pricing_cache.json` stay in place. For historical reports, close
  all writers and copy a cleanly closed database to a fresh directory as
  `nervstack.duckdb`. Run `nervstack report --data-dir PATH --json` there.
  Keep archived Parquet and cache files separate from new scans.
- **Overrides and exports.** `NERVSTACK_DATA_DIR` relocates all three paths.
  Custom `NERVSTACK_DUCKDB_PATH` and `NERVSTACK_PARQUET_DIR` must stay
  inside it. CLI `--data-dir` resets both to defaults under that directory.
  Use a fresh private directory (0700 on POSIX). Existing permissions are
  never repaired automatically. Export DDL as `.sql` or `.txt` outside storage.
- **Generated text.** Athena DDL now defaults to `nervstack_finops`. Specify
  `--database` and `--bucket` for existing names. Terraform previews use
  only the [supported gp3 review](architecture.md#from-observations-to-recommendations).
  Never reuse historical proposals as current recommendations.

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
   differing action names. Keep local policy violations fatal. An unauthorized
   read must never turn into a successful scan with missing data.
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
git diff --check
gitleaks detect --redact --log-opts=--all
python -m pip_audit --strict --no-deps --disable-pip -r constraints/linux.txt
out=$(mktemp -d)
python -m build --outdir "$out"
python -m twine check --strict "$out"/*
python tools/check_release.py "$out" --check-environment
bash tools/smoke_wheel.sh "$out"
```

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
14 days of metrics. The resource names and workload patterns are synthetic.
Timestamps, scan IDs and Moto-generated identifiers vary. The default scan
should report ten resources, three protected findings, three with insufficient
evidence and four observations. Expect zero proposals and $0.00 actionable savings.
A passing HCL parse does not validate ownership, dependencies or safety. Never deploy the sample
or generated bundle. Verify that the packaged example and any synthetic
`--tf-dir` fixture remain byte-for-byte unchanged.

## Private API and Docker

Follow the [startup steps](../README.md#optional-local-dashboard).
`nervstack serve [--port 8000]` binds one worker to 127.0.0.1. Use that
address or localhost with the selected port. Browsers must use the same
origin. Non-browser clients may omit Origin. Send `Authorization: Bearer <token>`
on every `/api/` request. Use a fresh `secrets.token_urlsafe(32)` value.
The server reads process environment only at startup. Keep the working
directory and its policy under operator control.

- `NERVSTACK_TF_DIR` selects an existing workspace. The default is the packaged
  demo. Indexing skips hidden and dependency directories and reads only
  `.tf` files (512 files, 2 MiB each, 16 MiB total, 10,000 entries, depth 32).
  Policy YAML is limited to 256 KiB without aliases.
- `NERVSTACK_DATA_DIR` defaults to `data/nervstack`. API storage uses
  subdirectories by mode and workspace identity, separate from CLI history.
  `NERVSTACK_EXPORT_DIR` defaults to `nervstack_pr_dry_run_bundle`. Use
  three disjoint roots without links. Existing data and bundle roots must
  be private (0700 on POSIX).
- POST JSON to `/api/scans` with `{}` for a demo. Optional fields are
  `regions`, `lookback_days`, `demo` and `export`. Live API access requires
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
  The dashboard checks the token with a one-record demo history request.
  Overview uses all verdicts and service totals. Investigation filters cover
  up to 50 ranked findings. Scan History lists up to 20 demo records.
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
timeout 450 python tools/benchmark.py --size 5000 --dense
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
an extra evidence-only pass. Classification always revalidates every
series. Default traces repeat, so identical vectors benefit from per-scan
feature reuse. `--unique` varies CPU signals per resource. Compare both
before extrapolating. Fully metered 10,000 means 7.2 million points.
This exceeded a local memory guard. The single DuckDB worker reduced peak
memory locally. It can limit throughput on larger queries. Compare both
wall time and peak RSS on the intended host. Synthetic results cannot establish
production capacity or relax the 15-minute preview expiry.

## Deferred AWS validation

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

Keep 0.1.0 for this unpublished Community Alpha candidate. A maintainer must
approve the final version and verify package-name availability, publisher
authorization, branding and the [private reporting channel](../SECURITY.md).
Review all public-bound files and history with redacted secret scanning,
third-party licenses, bundled native libraries, source obligations and image
notices. Preserve historical NOTICE and author attribution. Require independent
private CI, container and live checks. The workflow retains no build artifacts
and has no publication step or publisher credentials.
