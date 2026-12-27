# NervStack community roadmap

Work proceeds in sequence. Terraform remediation is proposal-only.
See the [preview limitations](limitations.md) before reviewing changes.

## CR-001–007 · Foundation and security

| ID | Scope | Status |
| --- | --- | --- |
| CR-001 | Repository foundation and packaging | Complete |
| CR-002 | Documentation and licensing | Complete |
| CR-003 | Read-only AWS enforcement and concurrency | Complete |
| CR-004 | Remove unsafe modification paths | Complete |
| CR-005 | Local API and filesystem security | Complete |
| CR-006 | Data sufficiency and snapshot protection | Complete |
| CR-007 | Release CI and distribution | Implemented, validation pending |

CR-003 covers [application enforcement and scan lifecycles](architecture.md#read-only-aws-execution)
tested offline. Live IAM behavior remains unverified. Keep the API private
and use synthetic fixtures. Private CI, container and maintainer-operated AWS checks precede any Alpha release.

## CR-008–015 · AWS intelligence

Improve workload analysis and explain how telemetry, resource relationships
and ownership affect a finding. Make the evidence easier to investigate
before reviewing any proposed change.

## CR-016–021 · Kubernetes and AWS interconnection

Connect Kubernetes workloads to their AWS infrastructure. Planned EKS
correlation and cost deduplication will help reviewers trace shared
resources without counting the same cost twice.

## Later community milestones

Future work includes broader provider coverage with Azure and GCP, improved
investigation tools and validation of estimated savings. Essential infrastructure
safety checks remain open source. Infrastructure changes stay under human control.
