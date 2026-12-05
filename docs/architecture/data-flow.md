# Data flow and provenance

1. Collectors discover only fields permitted by their platform and enrollment context.
2. Adapters retain source-native identifiers and raw payloads.
3. Ingestion authenticates the collector and validates schema versions.
4. Idempotency keys prevent duplicate writes without dropping source observations.
5. Normalization records canonical values alongside raw values.
6. Catalog matching returns candidate, confidence, and evidence; uncertain matches remain unresolved.
7. Data is written to its owning collection.
8. Read APIs expose source attribution and observation history subject to authorization.

Minimum provenance: source ID, source record ID, device ID when applicable, observed/ingested timestamps, collector version, schema version, raw/normalized values, catalog ID, and match confidence.
