# Source provenance

Every observation captures source_id, source_record_id, device_id, observed_at, ingested_at, collector_version, schema_version, raw_value, normalized_value, catalog_id and match_confidence. Record schema version, source binding and quality with each write. Normalize observation time and ingestion time separately. Store unresolved values explicitly.

A repeated source record can be processed idempotently. Two sources that describe the same fact retain separate original records. Preserve conflict evidence and version the resolution. Normalized projections can reference raw object storage behind user-data authorization. Apply retention and deletion across both forms and any derived search or analytics copies.
