# 01 — MVP Scope

Osprey v1.0 ships two artifacts: a desktop/CLI binary that scans a single AWS account on demand, and an optional self-hosted Kubernetes worker that reruns the same scans on a schedule and alerts on drift. Everything operates against the cloud management/config plane through read-only APIs — no agents on workloads, no data-plane reads, and no block-storage access of any kind.

**Decisions in this document**

- AWS-only for v1.0; Azure at v1.1, GCP at v1.2 — provider additions, not architecture changes.
- CSPM via Prowler subprocess; container + IaC scanning via Trivy subprocess; IAM graph and privilege-escalation analysis are native Go.
- Toxic-combination detection is a deterministic rule engine first (≥15 built-in YAML rules); the LLM layer ([docs/03](03-ai-llm-strategy.md)) sits on top.
- Remediation is always a PR, never an auto-apply.
- The K8s worker is read-only, alert-only, with a fixed high-risk CloudTrail event list.
- Snapshot scanning is permanently out of scope; the value-coverage matrix in §3 states honestly what that costs us.

## §1 Desktop/CLI v1.0 — AWS only

**Decision: AWS first.** Prowler/Trivy coverage is deepest on AWS, and the SMB/consultant market skews AWS. Azure lands in v1.1 and GCP in v1.2 — each is a new Prowler provider flag plus a new native IAM-graph collector (Entra role assignments / GCP IAM policy bindings respectively), with no architecture change.

### In scope (v1.0)

| Feature | How |
|---|---|
| Read-only onboarding | `osprey onboard` renders a CloudFormation template and an equivalent Terraform snippet creating an audit role with AWS-managed `SecurityAudit` + `ViewOnlyAccess` and an external-ID-gated trust policy, plus the `~/.aws/config` profile that assumes it. The external id is generated locally. Nothing is applied — the artifact goes to stdout, the runbook to stderr. The default SDK credential chain still works for solo users |
| CSPM scan | Prowler as a version-pinned subprocess (`--with-prowler`), OCSF JSON output, mapped to CIS AWS Foundations Benchmark v3.0 + AWS Foundational Security Best Practices. Prowler is PyPI-distributed, so the user installs it and osprey verifies the version — see [docs/02 §2](02-architecture.md#2-scanner-integration-contract) |
| IAM graph | Native collector: `iam:GetAccountAuthorizationDetails` + S3/KMS/Lambda/SQS/SNS resource policies + role trust policies → property graph in SQLite (nodes: principals, policies, resources; edges: `can-assume`, `grants`, `trusts`, `exposes`) |
| Privilege-escalation paths | Native Go graph queries implementing published technique classes: `iam:PassRole`+`ec2:RunInstances`, `iam:PassRole`+`lambda:CreateFunction`, `iam:CreatePolicyVersion`/`iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`, and `sts` assume-role chains. Implemented from public writeups, NOT from PMapper source (PMapper is AGPL-3.0 — see [docs/04 §2](04-legal-guardrails.md#2-license-policy--verified-matrix)) |
| Network exposure | Config-plane only: security groups, NACLs, ALB/NLB listeners, CloudFront, API Gateway, S3 public-access-block → boolean `internet-exposed` edge per resource |
| Container scan | Trivy subprocess against the ECR images the collectors discovered (`--with-trivy`); registry API pull, no runtime agent. Only ECR and ECR Public are scanned — any other registry would be a network destination outside the §4 egress allowlist |
| IaC scan | `trivy config` on local Terraform directories (`--terraform DIR`) — one tool covers images + IaC; a Checkov adapter is a documented follow-up, not v1.0 |
| Toxic-combination engine | Deterministic rule engine first: graph queries joining CSPM findings × IAM edges × exposure edges (e.g. "public EC2 + instance profile with `iam:PassRole *` + CRITICAL CVE in its ECR image"). Ships ≥15 built-in combos as YAML rule files; the LLM layer ([docs/03](03-ai-llm-strategy.md)) explains/prioritizes and hypothesizes novel combos on top |
| 1-click remediation PR | Rule-ID → Terraform fix template → validated → PR via GitHub REST API (`POST /repos/{o}/{r}/pulls`); never auto-apply |
| Reports | HTML (self-contained single file) + JSON (OCSF-aligned) export |

### Out of scope (v1.0)

| Excluded | Why |
|---|---|
| DSPM / data classification | Needs data-plane reads — conflicts with the privacy posture |
| Runtime / eBPF sensor | Contradicts the agentless promise; the worker stays API-plane |
| SaaS backend | Never — the business model is no vendor infrastructure |
| Block-storage snapshot scanning | Never — see §3 and [docs/04 §1](04-legal-guardrails.md#1-collection-boundary) |
| Auto-apply of fixes | Blast-radius risk; a PR keeps a human in the loop |

## §2 K8s worker v1.0

Helm chart at [`deploy/helm/osprey-worker`](../deploy/helm/osprey-worker): a Deployment running the CloudTrail poll and a CronJob running the rescan, both `osprey worker`, with a read-only ServiceAccount (`get`/`list`/`watch` on the `core`, `apps`, and `rbac` API groups). The two are separate workloads on purpose — a rescan takes minutes and a poll takes seconds, so sharing a process would mean one delays the other and one crash takes out both. The CronJob owns the persistent claim; the poller keeps no history and runs on an emptyDir, which also keeps a single writer on the SQLite file.

Capabilities:

- **Scheduled full rescan** (default every 6h, `osprey worker --once`) → finding diff vs the last recorded scan → alert only on NEW/RESOLVED to Slack/Teams incoming webhooks. The first pass on an empty history records a baseline and alerts on nothing. Alerts are capped at ten findings per message with the remainder counted, because a chat message with hundreds of lines is not read.
- **Kubernetes misconfig scan** via `trivy k8s` (`--with-k8s`), folded into the same correlation and the same diff as the account's findings.
- **CloudTrail poll** every 5 min (`cloudtrail:LookupEvents`, one lookup per watched name), filtered to a fixed high-risk event list, each mapped to an alert template. Denied calls are skipped — they changed nothing — and events are de-duplicated by id across overlapping windows:

| CloudTrail event | Alert template |
|---|---|
| `PutUserPolicy` | Inline policy attached to user `{user}` by `{actor}` — review for privilege escalation |
| `PutRolePolicy` | Inline policy attached to role `{role}` by `{actor}` — review for privilege escalation |
| `AttachUserPolicy` | Managed policy `{policy}` attached to user `{user}` by `{actor}` |
| `AttachRolePolicy` | Managed policy `{policy}` attached to role `{role}` by `{actor}` |
| `CreateAccessKey` | New access key created for `{user}` by `{actor}` — verify this was intended |
| `UpdateAssumeRolePolicy` | Trust policy of role `{role}` changed by `{actor}` — verify new principals |
| `AuthorizeSecurityGroupIngress` | Ingress rule added to `{sg}` by `{actor}` — check for `0.0.0.0/0` |
| `PutBucketPolicy` | Bucket policy on `{bucket}` changed by `{actor}` — check for public grants |
| `DeleteBucketPolicy` | Bucket policy on `{bucket}` deleted by `{actor}` — access controls may have loosened |
| `PutBucketAcl` | ACL on `{bucket}` changed by `{actor}` — check for public grants |
| `StopLogging` | CloudTrail logging stopped on trail `{trail}` by `{actor}` — possible defense evasion |
| `DeleteTrail` | CloudTrail trail `{trail}` deleted by `{actor}` — possible defense evasion |
| `DisableKey` | KMS key `{key}` disabled by `{actor}` — dependent data may become unreadable |
| `ScheduleKeyDeletion` | KMS key `{key}` scheduled for deletion by `{actor}` — destructive, verify immediately |
| `ModifyDBInstance` | RDS instance `{db}` modified by `{actor}` — check public accessibility and encryption settings |

Explicitly NOT in the worker: eBPF, admission control, image runtime profiling, any writable verb.

## §3 Snapshot avoidance — value-coverage matrix

What snapshot-scanning vendors get, the osprey API-plane equivalent, and the honest gaps:

| Snapshot capability | osprey equivalent | Gap |
|---|---|---|
| OS package inventory on VMs | Optional opt-in SSM Inventory read; ECR image scan covers containerized workloads | Non-SSM, non-containerized VMs uncovered — we say so |
| Vulnerable binaries in containers | Trivy vs ECR registry | Images not pushed to a registry |
| Lambda code inspection | `lambda:GetFunction` code download + local Trivy fs scan | None |
| Secrets on disk | Not covered in v1 | Honest gap; roadmap: SSM-based check |
| Malware on block storage | Not covered, out of scope permanently | Positioned as a CSPM+identity tool, not EDR |

**Design rule** (binding, repeated from [docs/04 §1](04-legal-guardrails.md#1-collection-boundary)): the product must never clone, mount, or reconstruct block-storage snapshots.
