# NervStack engineering guide

NervStack is an open-core infrastructure intelligence and optimization product.
Today's local AWS prototype combines inventory, telemetry and policy checks to
explain potential waste and propose reviewable Terraform changes.

## Product direction

- AWS and Kubernetes are the initial platforms. Plan for EKS-to-AWS resource
  correlation and cost deduplication. Azure and GCP are future expansion.
- Python remains the primary backend. The planned React and TypeScript frontend
  will support Groundcover-inspired infrastructure topology and editable
  connected-node investigation workflows. Editing an investigation must never
  change infrastructure.
- Preserve feature-based Git history. Keep maintenance separate from roadmap
  features. Never commit, merge or push automatically.

## Working here

- Keep the Python 3.11+ src layout. Put features in the owning module under
  `src/nervstack/` and regression tests in `tests/test_*.py`. Avoid unrelated refactoring.
- Typer (`cli.py`) and FastAPI (`api/server.py`, `dashboard/`) share scan orchestration.
  `scanners/` runs boto3 in worker threads. `ml/` uses NumPy, statsmodels and
  scikit-learn. `storage/` owns DuckDB and Parquet. `iac/` parses HCL.
  Use `schemas.py` for shared models and `demo/` for packaged synthetic examples.
- Use pip and Hatchling. Declare dependencies in `pyproject.toml` only with an
  engineering justification. Keep test tools in `dev` and unconditional imports in base.
- Preserve public interfaces unless a change is necessary and documented.
  Update README and `docs/development.md` for changes to usage, setup or limitations.

## Proof before delete

- Keep essential infrastructure safety checks open source. Provider access is
  default-deny and read-only. AI must never override deterministic safety policies.
  Generate proposals only. Never modify infrastructure, rewrite Terraform
  source, execute Terraform or include executable recovery commands.
  Keep HCL syntax checks in memory. Customers control review and validation.
- Require all closed UTC hours in the requested window and at least seven days
  before behavioral classification. A single metric cannot authorize a change.
  Protect all EBS snapshots, replicas, standby and recovery resources. Treat
  failed lookups as unknown. Recheck eligibility at the proposal boundary and
  keep blocked findings at zero actionable savings.
- Never put credentials, private Terraform state or customer infrastructure data in
  source control or public reports. Keep the API on loopback.
  Use `nervstack serve` with an ephemeral `NERVSTACK_API_TOKEN`. Keep paths
  operator-controlled and writable roots separate from the Terraform workspace.
- Use synthetic fixtures and mocks by default. Never run live AWS scans or
  infrastructure-changing commands in development tests. Always specify `--demo`
  for scans, patch previews and doctor. Use temporary storage and fixture copies.

## Definition of done

Install with `python -m pip install -e '.[dev]'` in a virtual environment. Every
feature needs regression tests. Run `ruff check .`, `ruff format --check .`,
`python -m pytest` and `python -m build`. Verify the installed wheel outside the
checkout with `nervstack --help` and `nervstack scan --demo`. Follow the
development guide for the pinned Linux release checks, clean artifact verification,
offline API and container tests. Keep stress benchmarks opt-in. Review the diff
and report failures or skipped checks. Only claim verified test, benchmark and
integration results.
Never commit, merge or push without explicit user approval.
