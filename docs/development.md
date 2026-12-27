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
Use `nervstack.api.server:app` for Uvicorn. The health service ID is
`nervstack`. Local containers now run as `nervstack` in `/home/nervstack`.

Before starting a scan or opening the dashboard, back up your workspace
and review these settings. The dashboard starts a synthetic scan on load.

- **Environment.** Replace `CLOUDREAPER_` with `NERVSTACK_` in the shell
  and local `.env`. The old prefix is ignored. For example, use
  `NERVSTACK_MAX_CONCURRENCY=4`. AWS SDK variables are unchanged. Always
  pass `--demo` explicitly for offline work.
- **Policy.** Scans and `nervstack policy-check --json` use `.nervstack.yaml`
  first, then `.cloudreaper.yaml` if present, then built-in defaults. Files
  are never merged or rewritten. Review and copy custom rules into the new
  file without replacing any existing rules. Compare with
  `nervstack policy-check --policy .cloudreaper.yaml --json` when migrating.
  Defaults honor both `ReaperIgnore` and `NervStackIgnore`. Include both
  keys in custom exclusions if you rely on them.
- **History.** Defaults now live under `data/nervstack/` with
  `nervstack.duckdb`, `lake/` and `pricing_cache.json`. Nothing migrates
  automatically. The old `data/cloudreaper.duckdb`, `data/lake/` and
  `data/pricing_cache.json` stay in place. For historical reports, close
  all writers and copy a cleanly closed database to a fresh directory as
  `nervstack.duckdb`. Run `nervstack report --data-dir PATH --json` there.
  Keep archived Parquet and cache files separate from new scans.
- **Overrides and exports.** CLI `--data-dir` and API `data_dir` use the
  selected directory directly for all three paths. Environment settings
  `NERVSTACK_DATA_DIR`, `NERVSTACK_DUCKDB_PATH` and `NERVSTACK_PARQUET_DIR`
  are independent. The dashboard exports to `nervstack_pr_dry_run_bundle/`.
  Use fresh data and export directories. Reusing paths can replace matching
  Parquet files, cached prices or review bundles.
- **Generated text.** Athena DDL now defaults to `nervstack_finops`. Specify
  `--database` and `--bucket` for existing names. Terraform previews use
  `nervstack-` for schedule tags and lifecycle rule IDs. Review downstream
  references manually. The rename makes no AWS or Terraform changes.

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
  python -c 'import json; assert len(json.load(open("bundle/patches.json"))) == 8'
)
```

The console has no version command. The default two-region example seeds
14 days of metrics. The resource names and workload patterns are synthetic.
Timestamps, scan IDs and Moto-generated identifiers vary. The default scan
should report ten resources and eight local previews. A passing HCL parse
does not validate ownership, dependencies or safety. Never deploy the sample
or generated bundle. Verify that the packaged example and any synthetic
`--tf-dir` fixture remain byte-for-byte unchanged.

### Preview client migration

Remove `--apply` from CLI calls. Use `POST /api/patches/preview` in place of
`POST /api/patches/apply` (now 404). Send options in the JSON body, for
example `{"demo": true, "output_dir": "bundle"}`. Scan and preview POSTs
reject query options and unknown fields with 422, including `apply` even
when false. The preview response contains `scan_id`, `patch_count` and
`patches`. Include a cached `scan_id` and the original `tf_dir` if used
to preview again without another scan.

## Private API and Docker

**Development prototype only. Not approved for production infrastructure.**
The API accepts caller-selected paths and can write files without authentication.
Use only a trusted, isolated development environment. Run one scan at a time
because Moto temporarily changes process-wide AWS settings. Keep credentials,
customer files and private volumes out of the container. Do not publish ports,
use host networking or bind to a public interface. API access controls remain
future work.

Overlapping AWS collection in one process returns HTTP 409. A read-only
policy violation returns HTTP 403 and stops the scan. Neither error should
be treated as a successful report.

For a local smoke test start `uvicorn nervstack.api.server:app --host 127.0.0.1 --port 8000`
in the activated environment. From another terminal request `curl -fsS http://127.0.0.1:8000/health`
and `curl -fsS http://127.0.0.1:8000/`. Expect a JSON status of `ok` and dashboard HTML.
Stop the process after checking. The Docker equivalent uses container loopback only.

```sh
docker build -t nervstack:dev .
id=$(docker run --detach --network none nervstack:dev)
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
