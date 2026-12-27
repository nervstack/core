# Security policy

CloudReaper is a development preview. Fixes target current development code.
No released version has a production support commitment or guaranteed backports.

## Report privately

A private reporting channel has not been verified. The owner must configure
and verify one before public release. If the repository's Security tab offers
**Report a vulnerability**, use that private form. Otherwise ask the owner
for a private channel without sharing details. Wait for a verified channel
before disclosing sensitive information.

Include the affected commit, environment, impact and a minimal synthetic
reproduction. Redact logs and paths. Never post vulnerability details,
credentials, private Terraform state, customer data or infrastructure
identifiers in public issues, pull requests or discussions. Coordinate
disclosure privately with the maintainer.

## Deployment boundary

The design aims for local execution, read-only AWS inspection and human
control of changes. Enforcement is incomplete. Use synthetic data in an
isolated, unprivileged environment without credentials or sensitive mounts.
The API has no authentication and accepts filesystem paths for reads and
writes. Bind only to loopback on a trusted single-user system, never forward
the port and stop the server after use. See [known limitations](docs/limitations.md).
