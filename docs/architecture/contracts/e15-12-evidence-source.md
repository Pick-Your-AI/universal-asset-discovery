# E15-12 - Dashboard Source Attribution and Evidence Panel Contract

Status: Accepted initial contract for `UAD-E15-WP12-T01` ([#1145](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1145))

Parent: `UAD-E15-WP12` ([#1129](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1129)) - native children: fixtures [#1163](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1163), contract verification [#1164](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1164). Builds on E15-01 (shell), E15-04 (device details), E13-08 (observations/raw separation), E13-16 (evidence attribution, [#975](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/975)), E14-12 (raw observations), and E14-14 (retention policy).

## 1. Purpose and scope

This contract defines the tenant-scoped, on-demand source attribution and evidence panel: showing source provenance, `observed_at` / `ingested_at` / `recorded_at` timestamps, confidence tiers, explicit uncertainty labels, and multi-source conflicts on demand, while **never** returning restricted raw payloads or raw excerpts and explicitly surfacing inaccessible retention tombstones.

Implementation: `apps/dashboard/evidence/source/e15_wp12_show_source_observation_ingest_timestamps_confid_model.py`. Fixture: `apps/dashboard/evidence/source/fixtures.json`. Tests: `apps/dashboard/evidence/source/test_e15_wp12_show_source_observation_ingest_timestamps_confid.py`.

The panel is passive and tenant-scoped (`user_data`): it never triggers collector execution, synchronous raw payload decryption, or compute workloads, and never copies unit-specific observations or raw payloads into `hardware_catalog` or `software_catalog` (ADR 0001, ADR 0002, three-collections invariant).

## 2. Private plane, tenant access, and URL-safe on-demand routing

- Route: `/devices/{selection_key}/evidence/source` on the **private user/device plane** (`private_user_device`), where `selection_key` is an opaque `dev_` + 32 lowercase hex character handle.
- Tenant context comes from the authenticated shell session, never from the URL. Membership status must be `active`, membership and device tenant IDs must equal the session tenant, `tenant:read` scope must be present when session scopes are supplied, and `device.selection_key` must match the route handle before any evidence data is constructed.
- Denials (`membership_revoked`, `membership_expired`, `membership_missing`, `missing_scope`, `tenant_mismatch`, `selection_mismatch`) return `content.panel = null`, `content.fields = []`, `content.sources = []`, an assertive ARIA alert, and zero stale identifiers or claims.
- Optional public URL query state is strictly limited to `field` (allowlisted field name), `panel` (`open` or `closed`, defaulting to `closed`), and `conflicts_only` (`true` or `false`). Private keys (`tenant_id`, `device_id`, `serial`, `raw_payload`, `raw_value`, `raw_excerpt`, `include_raw`, `decrypt`, `execute`, `cursor`), UUIDs, MACs, emails, traversal segments, and duplicate or unknown query keys are rejected fail-closed.

## 3. On-demand disclosure and supported fields

- By default (`panel=closed` and `on_demand=None`), the disclosure control (`button`, `aria_expanded=false`, `aria_controls=source-evidence-panel`) keeps `panel.details = null` while exposing non-sensitive field headers, conflict indicators, and uncertainty badges.
- When opened on demand (`panel=open` or `on_demand=True`), `panel.details` expands with all attributed claims, source provenance, timestamps, confidence tiers, advisory conflict arbitration, raw-evidence disposition, and retention tombstone metadata.

<!-- BEGIN FIELD TABLE -->
| field | label | conflict and raw rule |
|---|---|---|
| `display_name` | Display name | keeps all claims without coercion; raw payloads withheld |
| `platform` | Platform | keeps all claims without coercion; raw payloads withheld |
| `os_version` | OS version | keeps all claims without coercion; raw payloads withheld |
| `model` | Model | keeps all claims without coercion; raw payloads withheld |
| `board.model` | Board model | keeps all claims without coercion; raw payloads withheld |
| `board.revision` | Board revision | keeps all claims without coercion; raw payloads withheld |
| `cpu.brand` | CPU brand | keeps all claims without coercion; raw payloads withheld |
| `cpu.cores` | CPU cores | keeps all claims without coercion; raw payloads withheld |
| `memory.bytes` | Memory capacity | keeps all claims without coercion; raw payloads withheld |
| `disk.bytes` | Disk capacity | keeps all claims without coercion; raw payloads withheld |
| `gpu.model` | GPU model | keeps all claims without coercion; raw payloads withheld |
| `last_seen_at` | Last seen | keeps all claims without coercion; raw payloads withheld |
<!-- END FIELD TABLE -->

## 4. Source, observation, and ingest timestamps

- Every claim preserves `observed_at` (nullable), `ingested_at` (required), `recorded_at` (optional), `ingest_lag_seconds`, and `late_arrival`.
- All explicit-offset ISO-8601 timestamps (`Z` or `+hh:mm`) are normalized to UTC (`Z`); naive timestamps or invalid instants fail closed (`EvidenceContractError`).
- When `observed_at` is `null`, `observed_time_status` stays `"unknown"` and is **never** synthesized from `ingested_at`.
- Claims are ordered deterministically: `observed_at ASC NULLS LAST, ingested_at ASC, source_id ASC, source_record_id ASC, claim_id ASC`.

## 5. Confidence, uncertainty labels, and multi-source conflicts

- Confidence uses `uad_confidence.TIERS` (`unknown`, `evidence_backed`, `public_spec`, `verified`), `verification_state` (`unknown`, `unverified`, `verified`), `calibration_owner`, and `precision` (`exact`, `rounded`, `unknown`).
- **Authorized uncertainty invariant:** An authorized evidence panel **retains all explicit uncertainty labels** on both field summaries and individual claims and never upgrades `evidence_backed` or `public_spec` claims to `verified`.
- **Multi-source conflicts:** Disagreeing non-null values across claims set `conflict.has_conflict = true`, `conflict.status = "conflicting"`, `conflict.coerced = false`, and `display_value = null`, preserving every competing claim and source timestamp. Advisory `policy_decision` from `uad_conflict_resolution.arbitrate` (`uad.conflict-policy@1.0.0`) is recorded alongside the conflict without overwriting `display_value`.

<!-- BEGIN UNCERTAINTY TABLE -->
| uncertainty label | meaning |
|---|---|
| `unverified_claim` | Claim lacks independent specification and confirmation |
| `unknown_confidence` | No confidence evidence is recorded |
| `unknown_observed_time` | Observation time is null and never synthesized from ingest time |
| `imprecise_value` | Reported value precision is rounded or unknown |
| `source_conflict` | Multiple sources disagree; values kept without silent coercion |
| `policy_tie` | Deterministic conflict policy ended in a tie across sources |
| `inaccessible_tombstone` | Retention tombstone blocks access while preserving lineage |
| `expired_raw_evidence` | Raw reference expired and its identifier is withheld |
| `unresolved_catalog_match` | Catalog match is unresolved or unmatched |
| `unknown_revision` | Hardware revision is unknown and never guessed |
| `degraded_source` | Reporting source is stale, partial, denied, or in error |
| `unsupported_attribute` | Reporting source marks this attribute as unsupported |
<!-- END UNCERTAINTY TABLE -->

## 6. Restricted raw payloads, expired evidence, and retention tombstones

- **Never returns restricted raw payloads:** Any forbidden raw or unit-identity field (`raw_excerpt`, `raw_payload`, `raw_value`, `raw_blob`, `ciphertext`, `payload_bytes`, `serial_number`, `unit_serial`, `serial`, `uuid`, `device_id`, `mac_addr`, `ip_addr`, `hostname`, `username`, `account_id`, `email`, etc.) present in claims or evidence inputs is stripped before rendering, listed in `withheld_fields`, and replaced with `raw_returned: false`, `raw_excerpt_hidden: true`, and `raw_evidence.disposition` (`"redacted"` / `"expired"` / `"tombstoned"` / `"absent"`). Raw access remains strictly asynchronous (`raw_export_allowed: false`).
- **Expired raw references:** When `expires_at <= now`, `raw_ref_status` becomes `"expired"`, `raw_ref_id` is `null` (withheld), `expired` is `true`, and uncertainty `expired_raw_evidence` plus caveat `expired_evidence:<claim_id>` are emitted while `collector_version`, `schema_version`, and `payload_sha256` lineage remain intact.
- **Inaccessible retention tombstones (E14-14):** When `retention_tombstone` (`record_class`: `raw_data` | `projected_history` | `platform_backups`; `reason`: `expired_ttl` | `expired_consent`; `accessible: false`) is present, `raw_ref_status` is `"tombstoned"`, `raw_ref_id` is `null`, `evidence.inaccessible` is `true`, and `tombstone` metadata is surfaced alongside `inaccessible_tombstone` uncertainty and caveat `retention_tombstone:<claim_id>`. When `record_class == "projected_history"`, the claim's projected `value` is also withheld (`value: null`, `value_accessible: false`).

## 7. Boundary states, WCAG 2.2 AA semantics, and passive-only boundary

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, item_count=2 | ready | polite | False |
| `empty` | http_status=200, item_count=0 | empty | polite | False |
| `denied-403` | http_status=403, code=UAD_AUTH_FORBIDDEN | denied | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
| `error-404` | http_status=404, code=UAD_RESOURCE_NOT_FOUND | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- Headings: one `h1` (`Source attribution and evidence`, id `source-evidence-heading`) and `h2` sections for `On-demand evidence panel`, `Field attribution and conflicts`, `Sources and timestamps`, `Raw evidence and retention`, and `Caveats` (authorized only).
- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), live regions (`status-region` polite, `alert-region` assertive), disclosure button (`aria_expanded`, `aria_controls`), keyboard set (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, and non-color-only uncertainty/status labels follow E15-01.
- Passive-only boundary: `capabilities` is `{"read_only": true, "passive_only": true, "compute_opt_in_required": true, "raw_export_allowed": false, "actions": []}`.

## 8. Input contract and fixture cases

<!-- BEGIN CASE TABLE -->
| case | access | state | expected highlights |
|---|---|---|---|
| `on-demand-closed-by-default` | authorized | ready | panel collapsed until demanded; raw excerpt never returned |
| `hidden-raw-excerpt` | authorized | ready | strips raw_excerpt/raw_payload/serial_number and marks raw_returned=false |
| `multi-source-conflict` | authorized | ready | multiple disagreeing sources retain all claims, timestamps, and uncertainty without coercion |
| `multi-source-agreed` | authorized | ready | agreeing verified sources report agreed status and both source timestamps |
| `inaccessible-retention-tombstone-raw` | authorized | ready | raw_data retention tombstone hides raw_ref_id and raw excerpt while keeping lineage |
| `inaccessible-retention-tombstone-projected` | authorized | ready | projected_history tombstone withholds both raw reference and projected value |
| `expired-raw-evidence` | authorized | ready | expired raw_ref_id withheld while collector/schema/digest lineage remains |
| `unverified-and-unknown-confidence` | authorized | ready | authorized panel retains unverified_claim and unknown_confidence uncertainty labels |
| `unknown-observed-time-and-timezone` | authorized | ready | null observed_at never synthesized; explicit +02:00 offset normalized to UTC Z |
| `unresolved-catalog-and-unknown-revision` | authorized | ready | unresolved catalog match and unknown revision_label stay explicit and null |
| `empty-evidence` | authorized | empty | zero claims renders empty state with polite announcement |
| `revoked-membership` | denied | denied | revoked membership denies before any evidence or tombstone renders |
| `expired-membership` | denied | denied | expired membership denies before rendering |
| `missing-membership` | denied | denied | missing membership denies before rendering |
| `missing-scope` | denied | denied | missing tenant:read scope denies before rendering |
| `tenant-mismatch` | denied | denied | cross-tenant device denied with assertive alert and zero bleed |
| `selection-mismatch` | denied | denied | mismatched selection handle denied |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/evidence/source/
```

## 10. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls: the view consumes recorded synthetic payloads.
- Native children [#1163](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1163) and [#1164](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1164) own the planned `tests/fixtures/uad/e15/evidence/source/` and `tests/contracts/uad/e15/evidence/source/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-04 device details: `docs/architecture/contracts/e15-04-devices-details.md`
- E13-08 observations/receipts: `docs/architecture/contracts/e13-08-observations-resources.md`
- E13-16 evidence attribution: `docs/architecture/contracts/e13-16-evidence-attribution.md`
- E14-12 raw observations: `docs/architecture/contracts/e14-12-raw-observations.md`
- E14-14 retention policy: `docs/architecture/contracts/e14-14-retention-policy.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
