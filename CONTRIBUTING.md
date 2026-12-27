# Contributing to NervStack

Read [AGENTS.md](AGENTS.md) for engineering rules and the
[development guide](docs/development.md) for installed-wheel and API checks.
From the checkout, use Python 3.11+ and a feature branch such as
`feat/cr-006-telemetry-coverage`. Keep unrelated work separate.

```sh
python3 -m venv .venv-nervstack
. .venv-nervstack/bin/activate
python -m pip install -e '.[dev]'
python -m pip check
ruff format .
ruff check .
ruff format --check .
python -m pytest -q
python -m build
```

## Prepare a change

- Keep code in the owning module under `src/nervstack/`, packaged examples
  in `src/nervstack/demo/`, tests in `tests/test_*.py`, documentation in
  `docs/` and CI in `.github/workflows/`. Justify dependency changes.
- Add regression tests for features and fixes. Cover insufficient evidence
  and failure cases. Use mocks, temporary storage and synthetic fixture
  copies. Always specify `--demo` for scans, doctor and patch previews.
  Never run live scans or infrastructure-changing test commands.
- Keep real credentials, private state and customer data out of code,
  fixtures, logs and review materials. Follow the [security policy](SECURITY.md)
  for private reports.
- Update user instructions, architecture and limitations when behavior
  changes. Preserve [NOTICE](NOTICE) and document the origin and license
  of third-party material before including it.

## Submit for review

Use Conventional Commits, for example `fix(scanner): handle empty metric pages`.
Link the issue or [roadmap](docs/roadmap.md) ID in the pull request. Explain
the behavior, safety implications and remaining limitations. Include actual
check results and any skipped checks with reasons. Use only synthetic
examples in screenshots and sample output.
