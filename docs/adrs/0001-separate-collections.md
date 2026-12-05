# ADR 0001 — PostgreSQL schemas and provenance

Status: Accepted project constraint

User and device observations, enrollment, relationships, consent, retention and audit belong to `user_data`. Hardware products and evidenced revisions belong to `hardware_catalog`. Software products, editions, versions, packages, dependencies, licenses and lifecycle records belong to `software_catalog`.

Use PostgreSQL initially, with schema-specific roles, constrained service-to-schema access, tenant isolation for user data, and explicit authorization when resolving catalog references. Permit user-side references to stable hardware and software IDs. Universal catalog writers must not receive physical unit serials, user/device IDs or raw observation payloads. Retention handles raw storage, derived values and backups through the user-data privacy model.

Preserve immutable source facts until authorized lifecycle actions remove or redact them. Maintain original source and record identifiers, observation and receipt times, schema and collector versions, and the evidence underlying normalization and matching. For a conflict, store both source observations and a separate versioned resolution.

Three independent physical databases would strengthen credential isolation but introduce distributed consistency and migration overhead. One mixed schema makes accidental public exposure and data rights harder to prevent. Separate PostgreSQL schemas allow role and boundary validation during initial delivery. Revisit physical separation if compliance requirements or operational measurements establish a concrete need.
