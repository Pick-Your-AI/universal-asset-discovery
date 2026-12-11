# E12-16 Synthetic Historical Replay Fixtures (`UAD-E12-WP16-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E12-WP16-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP16-T01-ST01.md) (#933), enforcing the contract in `docs/architecture/contracts/e12-16-replay-history.md` against `services/ingest/replay/history/replay_history.py`.

## Files

- `cases.json`: Synthetic pinned replay specification (`ReplaySpec`), 19 synthetic observation items (covering all 8 replay statuses, approved and unapproved sanitized records, canonical tie-breaking, duplicates, raw/normalized conflicts, and out-of-scope tenant/window exclusions), pinned `input_digest` and `output_digest`, and explicit expected cases for dry run, full isolated replay, input-order invariance, nonmatching schema, interrupted window stop/fault/restart, and duplicate replay.
- `negative-controls.json`: Synthetic fail-closed refusal controls (non-isolated `live` target, unpinned input, unsupported schema spec, unavailable normalizer, invalid windows, invalid batch sizes, checkpoint spec/approvals mismatch on resume, non-empty target without checkpoint, unapproved sanitized exclusion, blocked record exclusion) plus guard-mutation controls proving each safety guard changes behavior when removed.

All identifiers, tenants, sources, devices, approvals, timestamps, and payloads are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
