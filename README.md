# CloudReaper

CloudReaper is a local-first AWS FinOps development prototype. It analyzes
resource inventory and telemetry, stores results in DuckDB and Parquet, and
generates Terraform diffs for human review.

**Proof before delete.** Missing telemetry does not establish inactivity.
Estimates and generated patches need independent validation. CloudReaper is
not approved for use on production infrastructure.

## Try the offline demo

From a checkout with Python 3.11 or newer, run the following in a POSIX shell.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
cloudreaper --help
cloudreaper doctor --demo --json
cloudreaper scan --demo
cloudreaper report --json
```

The installed demo works from any writable directory. It creates synthetic AWS
resources in memory with Moto and stores results in `./data/`. The default example
includes a Sunday batch worker and idle instances. Expect ten findings and eight
Terraform previews. No AWS credentials or Terraform executable are needed.
Keep `--demo` on scan, doctor and patch commands to avoid live AWS access.

For development, package checks and **private Docker** instructions, see the
[development guide](docs/development.md). The API accepts filesystem paths and
can write files without authentication. Never publish its port.
