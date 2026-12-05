# ADR 0002 — Separate discovery from compute participation

Status: Accepted project constraint

Passive adapters read permitted inventory from local or authorized endpoint interfaces. Integration tests use fake clients that reject scheduling, attaching to projects, starting compute, changing resource ceilings and other write commands.

Volunteer workload participation, if implemented, uses a separately authorized action path. Require recorded informed consent, enforce a configurable resource ceiling, expose pause and immediate revocation controls, and fail closed when policy cannot be read. Keep historical benchmarks tagged with their methodology and collection time. Running a new benchmark is an explicit policy-controlled operation.

An all-in-one adapter would share code across controls but raises the chance that enrollment or polling triggers compute. Prefer separate entry points and credentials so passive discovery keeps its own auditable capability boundary.
