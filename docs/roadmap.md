# Engineering roadmap

The five phases allocate **340 engineering hours**. A separate 60 hours covers
distribution, documentation, external validation and community adoption.
These are planning estimates. They do not guarantee delivery dates or safety.

Completion refers to the named scope. CR-001 left Docker runtime verification
to CR-007. CR-002 covers repository documentation and packaging. CR-003
covers [application AWS enforcement](architecture.md#read-only-aws-execution)
verified with offline tests. Live IAM behavior remains unverified. See the
[limitations](limitations.md) and [security policy](../SECURITY.md) before
evaluating the preview.

## Phase 1 — Foundation and Safety (60 hours)

| ID | Work | Hours | Status |
| --- | --- | ---: | --- |
| CR-001 | Repository foundation and reproducible packaging | 8 | Completed |
| CR-002 | Documentation, licensing and project conventions | 8 | Completed |
| CR-003 | Read-only AWS enforcement | 10 | Completed |
| CR-004 | Remove unsafe infrastructure modification paths | 6 | Planned |
| CR-005 | Secure local API and filesystem access | 8 | Planned |
| CR-006 | Data sufficiency and snapshot protection | 12 | Planned |
| CR-007 | Regression testing and release CI | 8 | Planned |

## Phase 2 — Workload and Evidence Engine (80 hours)

| ID | Work | Hours | Status |
| --- | --- | ---: | --- |
| CR-008 | Multi-metric workload analysis | 16 | Planned |
| CR-009 | Periodic workload detection | 12 | Planned |
| CR-010 | Telemetry quality and unknown states | 10 | Planned |
| CR-011 | AWS dependency graph | 16 | Planned |
| CR-012 | Deterministic verdict engine | 10 | Planned |
| CR-013 | Terraform resource identity | 10 | Planned |
| CR-014 | Ownership and protection policies | 6 | Planned |

## Phase 3 — Visual Investigation (60 hours)

| ID | Work | Hours | Status |
| --- | --- | ---: | --- |
| CR-015 | Frontend foundation and dashboard | 14 | Planned |
| CR-016 | Interactive resource topology | 12 | Planned |
| CR-017 | Evidence graph and investigation drawer | 18 | Planned |
| CR-018 | Finding history and timeline | 8 | Planned |
| CR-019 | Visual policy editor | 8 | Planned |

## Phase 4 — Terraform and GitOps (65 hours)

| ID | Work | Hours | Status |
| --- | --- | ---: | --- |
| CR-020 | Resource and configuration mapping | 12 | Planned |
| CR-021 | Reviewable Terraform diffs | 12 | Planned |
| CR-022 | Plan validation and stale evidence protection | 14 | Planned |
| CR-023 | GitHub draft pull request integration | 12 | Planned |
| CR-024 | Recovery requirements | 8 | Planned |
| CR-025 | Evidence and decision audit trail | 7 | Planned |

## Phase 5 — Financial Intelligence and Validation (75 hours)

| ID | Work | Hours | Status |
| --- | --- | ---: | --- |
| CR-026 | Regional pricing accuracy | 12 | Planned |
| CR-027 | Commitments and overlapping savings | 8 | Planned |
| CR-028 | Before-and-after verification | 10 | Planned |
| CR-029 | Billing reconciliation | 12 | Planned |
| CR-030 | Labeled workload test laboratory | 16 | Planned |
| CR-031 | ML evaluation | 10 | Planned |
| CR-032 | Professional client reports | 7 | Planned |

## Outside the initial roadmap

Autonomous deletion, hosted multi-tenant SaaS, other cloud providers,
Kubernetes, generic workflow builders and AI chat agents are excluded.
Infrastructure changes stay under human control.
