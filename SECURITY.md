# Security policy

NervStack is a development preview. Fixes target current development code.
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

The [AWS runtime](docs/architecture.md#read-only-aws-execution) denies
unlisted application SDK operations before transmission. Use a dedicated
least-privilege identity and review all effective grants independently.
NervStack never installs the example IAM policy. The guard assumes trusted
application code, SDK models, dependencies, credential configuration and
host. It cannot constrain arbitrary Python code or protect a compromised
process. It provides no authorization for local file writes or Terraform
deployment.

Use synthetic data in an isolated, unprivileged environment without
credentials or sensitive mounts. Keep storage and review bundles private
(0700 on POSIX). Treat every saved diff and report as sensitive historical
data. Stop release preparation if secret scanning finds a real credential
or confidential artifact and notify the owner privately with redacted evidence.
Use the [local launcher](README.md#optional-local-dashboard) with a private
bearer token and separate operator-controlled directories. Never forward
the loopback port. Stop the server after use. See [known limitations](docs/limitations.md).
