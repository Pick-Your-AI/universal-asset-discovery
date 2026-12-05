# ADR 0003 — Decisions to resolve before implementation or distribution

Status: Proposed review gates

- **Outbound license.** Compare prospective permissive and reciprocal terms against organizational policy, contribution expectations and each integration boundary. Obtain an explicit license decision before publishing under specific terms or incorporating upstream code.
- **Runtime and SDK language.** Compare cross-platform packaging, permission and signature tooling, typed schema evolution, service interoperability, and release overhead. Use a passive adapter spike and reproducible builds as evidence.
- **Raw payload storage.** Compare encrypted PostgreSQL storage with encrypted object storage behind user-data service authorization. Demonstrate replay, tenant isolation, deletion, restore and retention.
- **Control-plane deployment.** Compare deployment options using threat model, database residency, operational support, queue reliability, cost and measured workloads.
- **Service levels.** Establish scale, supported latency, retention, RPO and RTO with user and operational evidence before assigning numeric targets.
