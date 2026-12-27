# CloudReaper engineering guide

CloudReaper is a local-first AWS FinOps prototype. It combines inventory, telemetry
and policy checks to explain potential waste and propose reviewable Terraform changes.

## Working here

- Keep the Python 3.11+ src layout. Put features in the owning module under
  `src/cloudreaper/` and regression tests in `tests/test_*.py`. Avoid unrelated refactoring.
- Typer (`cli.py`) and FastAPI (`api/server.py`, `dashboard/`) share scan orchestration.
  `scanners/` runs boto3 in worker threads. `ml/` uses NumPy, statsmodels and
  scikit-learn. `storage/` owns DuckDB and Parquet. `iac/` parses HCL.
  Use `schemas.py` for shared models and `demo/` for packaged synthetic examples.
- Use pip and Hatchling. Declare dependencies in `pyproject.toml` only with an
  engineering justification. Keep test tools in `dev` and unconditional imports in base.
- Preserve public interfaces unless a change is necessary and documented.
  Update README and `docs/development.md` for changes to usage, setup or limitations.

## Proof before delete

- AWS scans are read-only. Never autonomously modify or delete infrastructure.
  Terraform changes require customer-controlled review and validation.
- Missing telemetry never proves inactivity. Never claim an optimization is safe
  without sufficient evidence.
- Never put credentials, private Terraform state or customer infrastructure data in
  source control or public reports. Keep the unauthenticated API private.
- Use synthetic fixtures and mocks by default. Never run live AWS scans or
  infrastructure-changing commands in development tests. Always specify `--demo`
  for scans, patch previews and doctor. Use temporary storage and fixture copies.

## Definition of done

Install with `python -m pip install -e '.[dev]'` in a virtual environment. Every
feature needs regression tests. Run `ruff check .`, `ruff format --check .`,
`python -m pytest` and `python -m build`. Verify the installed wheel outside the
checkout with `cloudreaper --help` and `cloudreaper scan --demo`. Follow the
development guide for API and container changes. Review the diff and report failures
or skipped checks. Only claim verified test, benchmark and integration results.
Never commit or push without explicit user approval.
