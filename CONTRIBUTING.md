# Contributing to NervStack

For a bug, [open an issue](https://github.com/nervstack/core/issues) with
the version, operating system, expected result and a small synthetic example.
Use [private disclosure](SECURITY.md) for security issues. Never share
credentials, account IDs, real resource names, state, reports or raw logs.

## Local setup

Use a clean Git checkout, a focused branch and CPython 3.11–3.14 on Linux
x86-64. Read `AGENTS.md` at the root of the checkout. With a current host pip,
run the following from the repository root without AWS credentials.

```sh
python3 -m venv --without-pip .venv-nervstack
python3 -m pip --python .venv-nervstack/bin/python install -c constraints/linux.txt pip
. .venv-nervstack/bin/activate
export PIP_BUILD_CONSTRAINT="$PWD/constraints/linux.txt"
python -m pip install -c constraints/linux.txt -e '.[dev]'
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
python -m build --outdir "$(mktemp -d)"
git diff --check
```

See the [development guide](docs/development.md) for the separate browser
tests, pinned release environment, archive checks and offline API smoke test.

## Submit a change

- Work in the owning module under `src/nervstack/`. Add a regression in
  `tests/test_*.py` with temporary storage, mocks and fixture copies.
  Cover missing evidence and failures. Use `--demo` for scans, doctor and
  patch previews. Never run live scans or deploy a fixture during testing.
- Keep changes small. Explain dependencies, preserve [NOTICE](NOTICE) and
  document the origin and license of third-party material. Update usage
  and limitations when behavior changes.
- Explain the problem, behavior and safety impact in the pull request.
  Include actual check results and reasons for any skips. Link a related
  issue if available. Use a focused commit such as
  `fix(scanner): handle empty metric pages`.
