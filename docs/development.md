# Development and verification

## Architecture

`pyproject.toml` defines the Hatchling build, Typer console script and tool settings.
Python 3.11 is the floor. CI targets 3.11–3.14. The Docker base uses 3.12.

| Under `src/cloudreaper/` | Responsibility |
| --- | --- |
| `cli.py`, `api/server.py`, `dashboard/` | Typer and FastAPI share the scan pipeline. FastAPI serves the bundled HTML. |
| `scanners/`, `aws_runtime.py`, `config.py` | Regional boto3 calls use asyncio and bounded worker threads. Pydantic settings read `CLOUDREAPER_*` and `.env`. |
| `demo/` | Synthetic Moto resources, hourly signals and a Terraform example. |
| `schemas.py`, `ml/`, `policy.py` | Pydantic records, NumPy, statsmodels and scikit-learn analysis, then policy checks. The scientific stack includes pandas. |
| `iac/`, `storage/` | python-hcl2 previews, DuckDB persistence and PyArrow/Parquet export. |

`tests/` contains pytest unit and integration tests. `deploy/` contains an example
read-only IAM policy. No AWS setup is needed for development. The tracked
`.cloudreaper.yaml` illustrates the default policy embedded in `policy.py`.
A working-directory policy overrides the defaults. Use a fresh working directory
to avoid local configuration or combining demo and other results.

## Reproduce the checks

Run from the project root in a POSIX shell. Use an empty virtual environment.
The base install includes the ML stack and Moto. The old `ml` and `api` extra
names remain accepted. Test and build tools are in `dev`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
cloudreaper --help
cloudreaper doctor --demo --json
cloudreaper policy-check --json
python -m build
```

The default build produces the source archive and builds its wheel from that
archive. Verify the wheel alone in a second environment, outside the repository.

```sh
work=$(mktemp -d)
python -m venv "$work/runtime"
"$work/runtime/bin/python" -m pip install dist/cloudreaper-*.whl
(
  cd "$work" || exit 1
  . runtime/bin/activate
  python -m pip check
  python -c 'from cloudreaper.api.server import app; print(app.version)'
  cloudreaper --help
  cloudreaper doctor --demo --json
  cloudreaper scan --demo --output-dir bundle
  cloudreaper report --json
  python -c 'import json; assert len(json.load(open("bundle/patches.json"))) == 8'
)
```

The console has no version command. The default two-region example seeds
14 days of metrics. The resource names and workload patterns are synthetic.
Timestamps, scan IDs and Moto-generated identifiers vary. The default scan
should report ten resources and eight local previews. A passing HCL parse
does not validate ownership, dependencies or safety. Never deploy the sample
or generated bundle. The packaged example is for preview. Local file edits
require a separate writable workspace specified with `--tf-dir` or API `tf_dir`.

## Private API and Docker

**Development prototype only. Not approved for production infrastructure.**
The API accepts caller-selected paths and can write files without authentication.
Use only a trusted, isolated development environment. Run one scan at a time
because Moto temporarily changes process-wide AWS settings. Keep credentials,
customer files and private volumes out of the container. Do not publish ports,
use host networking or bind to a public interface. API access controls remain
future work.

For a local smoke test start `uvicorn cloudreaper.api.server:app --host 127.0.0.1 --port 8000`
in the activated environment. From another terminal request `curl -fsS http://127.0.0.1:8000/health`
and `curl -fsS http://127.0.0.1:8000/`. Expect a JSON status of `ok` and dashboard HTML.
Stop the process after checking. The Docker equivalent uses container loopback only.

```sh
docker build -t cloudreaper:dev .
id=$(docker run --detach --network none cloudreaper:dev)
docker logs "$id"
# After Uvicorn reports startup complete
docker exec "$id" id -u
docker exec "$id" python -c 'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:8000/health").read())'
docker exec "$id" cloudreaper scan --demo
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
caches. The non-root container now launches `cloudreaper.api.server:app` on
loopback. CI exercises the installed wheel and private container startup.

Implementation and local Python checks are complete on Python 3.14.4. The original
23 tests passed before changes and all 28 passed afterward. Ruff, the editable
install, wheel built from the sdist, offline demo and loopback HTTP checks passed.
Starlette emitted a TestClient deprecation warning for httpx in both suites.
Docker validation is pending because the CLI is unavailable. The remaining Python
versions and container job in `.github/workflows/ci.yml` have not run locally. Live scans, production
safety, realized savings and Terraform deployment are outside this milestone.
