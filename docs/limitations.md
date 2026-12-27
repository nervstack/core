# Development preview limitations

Use isolated synthetic environments. Even a high confidence score or a
message saying “safe to terminate” provides no authorization to change
infrastructure. IDs refer to the [roadmap](roadmap.md).

## Evidence and recovery

- **Missing data.** Empty EC2, RDS and NAT series initially yield unknown
  and no action. A NAT endpoint rule can still replace no action. Idle
  thresholds can shrink to the sample count, and adjacent samples may span
  gaps. A short quiet interval can trigger termination or deletion. Check
  timestamps, collection failures and full workload cycles. CR-006, CR-008–010.
- **Recovery resources.** Snapshot age or an unattached source volume can
  lead to a delete recommendation. Neither establishes backup expiry.
  Standby systems can look idle by design. Confirm ownership, dependencies,
  retention and recovery options. Tags may be absent, and the default
  protected-environment action list only blocks termination.
  CR-006, CR-011–012, CR-014, CR-024.
- **Model quality.** Synthetic regression cases exercise selected patterns.
  Accuracy and confidence calibration on representative labeled workloads
  remain unmeasured. CR-030–031.

## Changes and access

- **AWS access.** The [application guard](architecture.md#read-only-aws-execution)
  checks operation identities. It does not filter individual request parameters,
  restrict which resources a permitted call can return or control SDK credential
  providers. Reads may cost money and reveal tags, configuration or object keys.
  Unauthorized SDK follow-up operations also fail closed. Offline tests cover
  local enforcement. Effective IAM, live endpoints and production behavior
  remain unverified. The CLI can contact AWS without `--demo`. CR-007.
- **Terraform.** Literal identifiers and names can be ambiguous. Matching
  does not establish account, region, state, module or instance identity.
  Generated removal blocks can specify `destroy = true`. Successful HCL
  parsing leaves provider behavior, plan effects and evidence freshness
  unchecked. Local file writes exist in the CLI and API. Never deploy a
  generated bundle. CR-004, CR-013, CR-020–022.
- **API and storage.** Unauthenticated callers can choose workspace, data
  and export paths, request scans and write files accessible to the process.
  Reports can contain resource names, tags and configuration. Restrict
  filesystem access and keep ports private. CR-005, CR-025.
- **Demo isolation.** Moto temporarily changes process-wide AWS configuration
  and transport. The scan lock covers CloudReaper's shared scan path and live
  doctor check. Unrelated SDK clients, direct library calls and other processes
  are outside that lock. Synthetic identities prove nothing about live access.
  Run one scan at a time in an isolated process and directory. CR-005, CR-007.

## Estimates and reproducibility

Monthly estimates use simplified pricing assumptions, fixed rates and action
ratios. Region, usage, discounts, commitments and overlapping recommendations
can change the outcome. Scan trends alone cannot establish realized savings.
Billing reconciliation and outcome verification remain planned (CR-026–029).

Dependency ranges allow different resolutions across installs. No lockfile
pins the full environment. Docker runtime verification is deferred to CR-007.
A local Python build covers only the tested environment. See the
[development checks](development.md) for reproduction steps.
