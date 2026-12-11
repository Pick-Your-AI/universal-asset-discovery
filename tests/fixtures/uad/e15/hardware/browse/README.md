# E15-05 Synthetic Hardware Catalog Browser Fixtures (`UAD-E15-WP05-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E15-WP05-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP05-T01-ST01.md) (#1117), enforcing `docs/architecture/contracts/e15-05-hardware-browse.md` against `apps/dashboard/hardware/browse/hardware_browse_model.py` and `apps/dashboard/hardware/browse/hardware_browse_routes.py`.

## Files

- `fixtures.json`: Synthetic E15-05 browse fixture conforming strictly to `hardware_browse_model.load_fixture()` (`FIXTURE_FIELDS`) and referencing the E13-09 synthetic catalog fixture (`services/api/catalog/hardware/fixtures.json`).
- `cases.json`: Self-contained synthetic E13-09 catalog dataset and E15-05 browse scenarios with explicit expected outputs covering:
  - **Synthetic two revisions**: two evidenced revisions (`A0`, `B1`) alongside an explicit `unresolved` revision (`label: null`, `resolved: false`, explicit caveat, `revision_summary.ambiguous: true`) while keeping product-level and revision-level specifications strictly separated;
  - **Partial catalog attribution**: published, measured, recorded unknown (`present: true, value_status: "unknown", value: null` with evidence), and projected unknown (`present: false, value_status: "unknown", value: null, evidence: []`) specifications with traceable evidence edges (`cleared` with `terms`, or `synthetic`), plus an all-unknown product card;
  - **Keyboard navigation & WCAG 2.2 AA semantics**: document-order `tab_order` across evidenced and unresolved revisions, `list`/`listitem` semantics, heading hierarchy (`h1` -> `h2` -> `h3`), skip link (`#main-content`, `first_focusable: true`), landmarks, polite/assertive live regions, 44 px targets, 640/1024 px breakpoints, and full keyboard set (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`);
  - **URL-safe routing & shared-plane boundary**: opaque `prd_`/`rev_` SHA-256 handles, public `category` query canonicalization, shell-memory pagination (`pagination.in_url: false`), boundary states (`loading`, `slow`, `ready`, `empty`, `denied`, `error`), and zero unit or personal device data.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed rejection of private URL values and malformed routes, shared-plane tenant context and private/unknown query parameters, unit/serial/tenant leaks and private keys/values in cards, guessed unresolved revision labels, missing evidence, unsafe announcement messages, and invalid fixture payloads.

All vendors, products, revisions, identifiers, specifications, UUIDs, and synthetic tokens are strictly synthetic placeholders (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
