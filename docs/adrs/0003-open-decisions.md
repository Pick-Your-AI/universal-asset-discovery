# ADR 0003 — Decisions to resolve before implementation or distribution

Status: Proposed for maintainer acceptance (updated 2026-12-06; awaiting owner confirmation on `1A–6A` and runtime floor)

## Proposed program triage decisions (`1A–6A`, awaiting maintainer acceptance)

- **1A — Alpha environment ([#1471](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1471)).** Proposed: run the first alpha in a local lab with synthetic data only (`dev/compose.yaml`, loopback-only services, zero production data or operational approval).
- **2A — First device pilot cohort ([#498](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/498)).** Proposed: stay synthetic through Alpha; restrict the first real-device pilot to opt-in, organization-managed test devices only (no BYOD in initial cohorts).
- **3A — Raw payload storage ([#1025](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1025)).** Proposed: store append-only encrypted raw envelopes in PostgreSQL (`user_data`) with a strict payload size cap. Enforce "approved fields only" at collector intake before digest sealing so byte-roundtrip and digest tamper checks remain valid, and abstract raw storage behind a narrow interface so future object-storage offloading (`3B`) remains reversible once measured workloads justify it.
- **4A — Retention schedules ([#1081](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1081)).** Proposed: maintain separate retention schedules for raw observations, projected history, audit logs, and backups, with legal hold precedence. Backups remain on a single platform schedule using restore-time deletion tombstones rather than per-tenant backup schedules.
- **5A — Initial catalog seed ([#599](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/599), [#731](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/731)).** Proposed: seed the hardware and software catalogs with a small, human-verified rights-cleared CPU/GPU and software dataset (with explicit source URL, SPDX license, and retrieval date per row); quarantine rows with unknown redistribution rights and retain synthetic fixtures in CI for deterministic negative tests.
- **6A — Production release approval ([#1473](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1473)).** Proposed: require one accountable release owner plus independent human operational and privacy/security/licensing sign-offs (separate approvers, no self-approval, automated checks are advisory only) bound to the exact artifact digest.

## Open review gates

- **Outbound license.** Resolved for original project code: the repository `LICENSE` records MIT. Each upstream dependency and redistribution boundary (BOINC, Folding@home Bastet, CBang, Fleet, osquery) retains its own per-build compliance review before integration or packaging.
- **Runtime and SDK language (Proposed Python 3.12 floor; M2+ daemon open).** Propose locking a **Python 3.12+** floor for the M0–M1 control plane, ingestion, API, and reference contract SDK (matching `dev/compose.yaml` and CI). Leave the M2+ endpoint collector daemon language explicitly open behind a decision trigger: decide at M2 kickoff once a Go spike passes the shared Python contract suite on macOS, Linux, and Windows with signed reproducible builds (keeping Rust as an alternative only if measured endpoint memory or native OS/MDM FFI bindings require it).
- **Control-plane deployment.** Compare deployment options after Alpha using threat model, database residency, operational support, queue reliability, cost, and measured workloads.
- **Service levels.** Establish scale, supported latency, retention windows, RPO, and RTO with user and operational evidence before assigning numeric production targets.
