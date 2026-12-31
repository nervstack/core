# Security policy

Community Alpha v0.1.0 is an early evaluation release. Fixes target current
development code. There is no production support or backport commitment.

## Report privately

Use **Security → Report a vulnerability** on
[nervstack/core](https://github.com/nervstack/core) if that private form
is available. Otherwise ask the maintainer to establish a private channel
without sharing any details. Wait for confirmation before sending a report.
Do not post vulnerabilities in public issues, discussions or pull requests.

Include the affected version or commit, environment, impact and minimal
synthetic reproduction. Remove credentials, account and resource identifiers,
private paths, Terraform state, customer data and unredacted logs. Expect
private triage and coordination of fixes and disclosure with the maintainer.
There is no guaranteed response time.

## Rotate a dashboard token

Anyone with the bearer token and access to the local listener can read
reports and request enabled operations. The dashboard keeps the token in
page memory. **Lock** clears that page. It does not revoke the server token
or cancel a running scan. There is no token timeout.

1. Stop every affected server with Ctrl+C and verify shutdown. Stop any
   supervising service that could restart it with the same configuration.
   Check the relevant port privately, for example with
   `ss -ltn 'sport = :8000'` on Linux. There should be no listener.
2. Close dashboard tabs and clear the clipboard and terminal scrollback.
   Run `unset NERVSTACK_API_TOKEN` in launch shells. Retire any saved
   copy in launch settings, service environments or secret stores. Do not
   display the old value or use it again.
3. From a trusted private terminal without that variable, run
   `nervstack start --no-browser` for a fresh generated token. For
   `nervstack serve`, supply a newly generated token using the
   [one-process setup](docs/development.md#private-api-and-docker).
   Confirm that the new session unlocks. Stop it when finished.

The server reads its configuration at startup. A generated token ends with
its process. Reusing a configured value makes it valid again. Keep tokens out
of URLs, screenshots, recordings, shell history, configuration files and logs.

## Deployment boundary

Use a trusted single-user machine. Both [launchers](README.md#local-dashboard)
bind to IPv4 loopback. Never forward the port. Keep storage and review
bundles private (0700 on POSIX) and separate from Terraform. Treat reports,
diffs and databases as sensitive. Use synthetic data without credentials or
customer mounts for testing.

The [AWS guard](docs/architecture.md#read-only-aws-execution) checks application
SDK operations before transmission. Review the effective grants of a dedicated
least-privilege identity independently. The guard assumes trusted code, SDK
models, dependencies, identity providers and host. It cannot constrain
arbitrary Python code or a compromised process. See the
[limitations](docs/limitations.md) before connecting AWS.
