# 04 — Collection and Licensing Rules

Two sets of binding rules: what osprey is allowed to read, and which licenses its dependencies may carry. Osprey itself is licensed under [Apache-2.0](../LICENSE).

**Decisions in this document**

- Osprey never touches block-storage snapshots — a hard product rule with a PR-review gate, not a preference.
- Linked/vendored code: permissive licenses only (Apache-2.0/MIT/BSD/ISC; MPL-2.0 file-level, flagged). GPL/AGPL/SSPL/BUSL/Elastic are prohibited in linked code but fine exec-only.
- Scanner binaries are never redistributed — download-on-first-run ([docs/02 §2](02-architecture.md#2-scanner-integration-contract)).
- Privilege-escalation techniques are re-implemented from public writeups, never ported from PMapper (AGPL-3.0).

## §1 Collection boundary

- MUST NOT create, copy, mount, or parse block-storage snapshots (EBS or equivalents).
- MUST NOT reconstruct a workload's filesystem or runtime state from storage artifacts.
- All collection is management/config-plane API reads, registry image pulls, and documented opt-in agents the user already runs (SSM).
- PR-review checklist item: "does this change read block storage? → reject".

What that costs in coverage is listed in [docs/01 §3](01-mvp-scope.md#3-snapshot-avoidance--value-coverage-matrix).

## §2 License policy + verified matrix

**Policy.** Linked/vendored code MUST be Apache-2.0, MIT, BSD, or ISC (MPL-2.0 acceptable at file-level, flagged in review). PROHIBITED in linked code: GPL, AGPL, SSPL, BUSL, Elastic License. Tools under any license MAY be integrated exec-only (subprocess + JSON contract), and their binaries are never redistributed — download-on-first-run per [docs/02 §2](02-architecture.md#2-scanner-integration-contract).

**Verified matrix.** These SPDX IDs were verified against each repo's LICENSE file via the GitHub license API on 2026-08-28:

| Project | SPDX | Owner | Allowed integration |
|---|---|---|---|
| aquasecurity/trivy | Apache-2.0 | Aqua Security | subprocess (linking allowed but not chosen) |
| prowler-cloud/prowler | Apache-2.0 | Prowler (Toni de la Fuente) | subprocess (Python; exec-only anyway) |
| bridgecrewio/checkov | Apache-2.0 | Palo Alto Networks | subprocess, deferred adapter |
| kubescape/kubescape | Apache-2.0 | Kubescape/CNCF | optional alternative to trivy k8s |
| cartography-cncf/cartography | Apache-2.0 | Linux Foundation | not used (needs Neo4j); safe to study |
| turbot/steampipe | AGPL-3.0 | Turbot | DO NOT link or vendor; exec-only if ever, never redistribute |
| nccgroup/ScoutSuite | GPL-2.0 | NCC Group | DO NOT link or vendor |
| nccgroup/PMapper | AGPL-3.0 | NCC Group | DO NOT port code; re-implement techniques from public writeups only |

Third-party names are used only to say what osprey runs or compares with; no upstream logo appears in its branding.
