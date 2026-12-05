# ADR 0003 — Decisions to resolve before implementation or distribution

Status: Proposed review gates

- **Outbound license.** The project owner selected MIT for original project code. The repository LICENSE records the decision. Each upstream dependency and redistribution boundary retains its own review before integration or packaging.
- **Runtime and SDK language.** Compare cross-platform packaging, permission and signature tooling, typed schema evolution, service interoperability, and release overhead. Use a passive adapter spike and reproducible builds as evidence.
- **Raw payload storage.** Compare encrypted PostgreSQL storage with encrypted object storage behind user-data service authorization. Demonstrate replay, tenant isolation, deletion, restore and retention.
- **Control-plane deployment.** Compare deployment options using threat model, database residency, operational support, queue reliability, cost and measured workloads.
- **Service levels.** Establish scale, supported latency, retention, RPO and RTO with user and operational evidence before assigning numeric targets.
