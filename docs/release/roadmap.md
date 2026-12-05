# Delivery roadmap

| Milestone | Release gate | Parallel work |
| --- | --- | --- |
| M0 Foundation and Architecture | The three-schema model, identity, observation envelope, and privacy and licensing decisions are reviewable. | Research upstream source contracts and compile platform permission evidence while architecture contracts take shape. |
| M1 BOINC and Folding@home Discovery | Both passive adapters produce validated CPU, GPU, and host records. The integration suite demonstrates source preservation, deterministic conflict handling, and zero workload starts. | Implement independent adapters against the versioned envelope and validate catalog matching against synthetic revisions. |
| M2 Fleet and osquery Integration | Enrolled hosts produce enriched hardware and software observations, and versions and privileges are evidenced per platform. | Verify signed query policy, source mapping, and endpoint enrollment independently of dashboard design. |
| M3 Unified Repository and Three Collections | All adapters reach unified ingestion, catalog matching and historical reads. Cross-tenant requests fail and no user/device records enter universal schemas. | Finish schema migrations and replay constraints independently of API design once the canonical contracts are stable. |
| M4 Mobile and Extended Platform Coverage | The matrix records real enrollment modes, OS limits, and measured discovery for each claimed capability. | Android, Apple MDM, desktop variants, networking and virtual/cloud sources can each run scoped capability experiments. |
| M5 API, Dashboard and Analytics | Versioned APIs and accessible UI cover device, catalog, provenance, search, export and consent workflows. | Dashboard implementation can use versioned mock contracts; integration waits for API acceptance. |
| M6 Security, Reliability and Production Readiness | Security tests, deletion, restore drills, upgrade/rollback, monitoring and accepted operational ownership are evidenced. | Run regression, performance, accessibility and release documentation against the same release candidate. |

Beginning with BOINC and Folding@home does not block research into other sources. Successful acceptance of the compute discovery gate precedes the Fleet and osquery deployment gate. The unified release consumes both accepted integrations. Alpha exercises synthetic and explicitly enrolled nonproduction inventories. Beta tests upgrade and rollback with a controlled cohort. Production follows backup, restore, privacy and operational readiness evidence.

Schedule dates depend on accepted ownership, measurable performance targets, and licensing decisions. Treat GitHub issue assignees as the owner record and the native dependency edges as execution prerequisites.
