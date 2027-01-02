#!/usr/bin/env bash
# Pass the absolute path of the checked output directory. Leave it untouched.
set -euo pipefail
constraints="$PWD/constraints/linux.txt"
wheel=("$1"/nervstack-*.whl)
test "${#wheel[@]}" = 1
work=$(mktemp -d)
runtime=$(mktemp -d "${RUNNER_TEMP:-$work}/runtime.XXXXXXXX")
trap 'rm -rf -- "$runtime" "$work"' EXIT
python -m venv --without-pip "$runtime"
python -m pip --python "$runtime/bin/python" install -c "$constraints" pip
source "$runtime/bin/activate"
cd "$work"
unset PYTHONPATH NERVSTACK_DATA_DIR NERVSTACK_PARQUET_DIR NERVSTACK_DUCKDB_PATH
export XDG_DATA_HOME="$work/xdg"
python -m pip install --only-binary=:all: -c "$constraints" "${wheel[0]}"
python -m pip check
python - <<'PY'
import sys
from importlib.util import find_spec
from pathlib import Path
import nervstack
from nervstack import dependencies
from nervstack.providers import relationships
assert all(Path(m.__file__).is_relative_to(sys.prefix) for m in (dependencies, relationships))
from nervstack.api.server import app, dashboard, script, stylesheet
from nervstack.demo import SAMPLE_INFRA
from nervstack.ml import seasonality
assert Path(seasonality.__file__).is_relative_to(sys.prefix)
assert Path(nervstack.__file__).is_relative_to(sys.prefix)
assert app.version == nervstack.__version__
assert all(find_spec(n) is None for n in ("ruff", "pytest", "twine", "pip_audit", "hatchling", "setuptools"))
assert b"/dashboard.js" in dashboard().body and b"runScan(" in script().body and stylesheet().body
Path("original").write_bytes((SAMPLE_INFRA / "main.tf").read_bytes())
PY
nervstack --help
test "$(nervstack storage | head -n 1)" = "Data root: $XDG_DATA_HOME/nervstack"
test "$(nervstack --version)" = "nervstack $(python -c 'import nervstack; print(nervstack.__version__)')"
nervstack policy-check --json
nervstack doctor --demo --json
nervstack scan --demo --output-dir bundle
# Reinstall the same candidate to check the upgrade path and retained history.
python -m pip install --upgrade --force-reinstall --no-deps "${wheel[0]}"
python -m pip check
nervstack report --json > report.json
nervstack report --graph > graph.json
nervstack patch --demo
python - <<'PY'
import json
from collections import Counter
from pathlib import Path
from nervstack.demo import SAMPLE_INFRA
report = json.loads(Path("report.json").read_text())
trend, = report["scan_trend"]
graph = json.loads(Path("graph.json").read_text())
assert graph["version"] == "1" and graph["scan_id"] == trend["scan_id"]
assert report["dependencies"]["observed"] == len(graph["edges"]) > 0
assert sum(n["finding"] for n in graph["nodes"]) == 10
assert report["dependencies"]["unresolved"] == 2
assert trend["account_mode"] == "demo" and trend["total_monthly_spend_usd"] == 1260.99
assert trend["total_potential_savings_usd"] == 0 and trend["telemetry_gaps"] == 0
evidence = [r["workload_evidence"] for r in report["top_offenders"]]
assert sum(e["sufficient_count"] for e in evidence) == 17
assert sum(r["seasonal_evidence"]["state"] == "possible_recurrence"
           for r in report["top_offenders"]) == 1
assert any(e["activity_signals"] == ["ReadIOPS"] for e in evidence)
assert Counter(r["evidence_status"] for r in report["top_offenders"]) == {
    "observed": 4, "protected": 3, "insufficient": 3,
}
assert json.loads(Path("bundle/patches.json").read_text()) == []
assert not Path("bundle/remediation.patch").read_bytes()
assert (SAMPLE_INFRA / "main.tf").read_bytes() == Path("original").read_bytes()
PY
