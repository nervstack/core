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

Run from the project root in a POSIX shell. Use an empty virtual environment.
The base install includes the ML stack and Moto. The old `ml` and `api` extra
names remain accepted. Test and build tools are in `dev`.

```sh
python3 -m venv .venv-nervstack
. .venv-nervstack/bin/activate
python -m pip install -e '.[dev]'
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
nervstack --help
nervstack patch --help
nervstack doctor --demo --json
nervstack policy-check --json
python -m build
```

The default build produces the source archive and builds its wheel from that
archive. Check both archives for `LICENSE` and the unchanged `NOTICE`.
Hatchling should emit `License-Expression: Apache-2.0` and both license file
entries. Keep these files in the Docker build context too.
Verify the wheel alone in a second environment outside the repository.

```sh
work=$(mktemp -d)
python -m venv "$work/runtime"
"$work/runtime/bin/python" -m pip install dist/nervstack-*.whl
(
  cd "$work" || exit 1
  . runtime/bin/activate
  python -m pip check
  python -c 'from nervstack.api.server import app; print(app.version)'
  nervstack --help
  nervstack doctor --demo --json
  nervstack scan --demo --output-dir bundle
  nervstack report --json
  nervstack patch --demo
  python -c 'import json; assert json.load(open("bundle/patches.json")) == []'
)
```

The console has no version command. The default two-region example seeds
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
  three disjoint roots without links.
- POST JSON to `/api/scans` with `{}` for a demo. Optional fields are
  `regions`, `lookback_days`, `demo` and `export`. Live API access requires
  `NERVSTACK_API_ALLOW_LIVE=true`, an explicit non-demo workspace and
  `demo: false`. Development tests must stay offline.
- POST `{"scan_id":"<id>","export":true}` to `/api/patches/preview` for a
  bundle. Omit `export` to preview only. Match the scan mode. The last 16
  scans are cached in creation order. Missing IDs return 422 and unavailable
  IDs return 404, including after restart. Cached previews and exports expire
  15 minutes after the UTC scan start. Expired or inconsistent timestamps
  return 410 and require a new scan. Preview rechecks local policy and
  Terraform source against the original findings. A changed proposal returns
  422. The response includes `scan_started_at` and
  `provider_evidence_refreshed: false`. Only a new scan collects fresh evidence.
- GET `/api/scans` or `/api/scans/{scan_id}` for history and detail. Only
  `limit` and `demo=true|false` are accepted. Remove `tf_dir`, `data_dir`,
  `output_dir` and `apply` from clients. Unknown fields and POST query options
  return 422. The apply route and CLI flag are gone.

Check `/health` and the dashboard, then verify a missing token returns 401
without creating data. Policy denials return 403 and overlapping operations
can return 409. Keep the development container offline with no customer
mounts, AWS credentials, host networking or published ports.

```sh
docker build -t nervstack:dev .
NERVSTACK_API_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
export NERVSTACK_API_TOKEN
id=$(docker run --detach --network none --env NERVSTACK_API_TOKEN nervstack:dev)
unset NERVSTACK_API_TOKEN
docker logs "$id"
# After Uvicorn reports startup complete
docker exec "$id" id -u
docker exec "$id" python -c 'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:8000/health").read())'
docker exec "$id" nervstack scan --demo
docker stop "$id"
docker rm "$id"
```

## Development tracker

### CR-001 · Repository foundation

The original console imported a checkout-only `demo.seed_moto` module. Relative
Terraform paths also broke previews outside the checkout. The base distribution
omitted mandatory detector imports and put Moto in the development extra.
Hatchling now ships the demo and static assets with the application. The demo
blocks outbound SDK requests, isolates AWS configuration and skips live price
caches. The non-root container now launches `nervstack.api.server:app` on
loopback. CI exercises the installed wheel and private container startup.

Implementation and local Python checks are complete on Python 3.14.4. The original
23 tests passed before changes and all 28 passed afterward. Ruff, the editable
install, wheel built from the sdist, offline demo and loopback HTTP checks passed.
Starlette emitted a TestClient deprecation warning for httpx in both suites.
Docker validation is pending because the CLI is unavailable. The remaining Python
versions and container job in `.github/workflows/ci.yml` have not run locally. Live scans, production
safety, realized savings and Terraform deployment are outside this milestone.

### CR-003 · Read-only AWS enforcement

The runtime checks application operations before transmission. Synthetic
provisioning stays inside Moto. Offline tests cover worker propagation,
paginators, waiters, retry behavior, local API and CLI failures, demo isolation
and the example IAM policy. Python 3.14.4 passed 28 tests before this change
and 70 afterward, including nine task and worker lifecycle cases. The existing
Starlette TestClient warning remains. Live AWS access and policy attachment
were outside the verification scope.
