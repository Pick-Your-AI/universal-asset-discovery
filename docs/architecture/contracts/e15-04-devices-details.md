# E15-04 - Dashboard Device Details Contract

Status: Accepted initial contract for `UAD-E15-WP04-T01` ([#1089](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1089))

Parent: `UAD-E15-WP04` ([#1073](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1073)) - native children: fixtures #1115, contract verification #1116. Builds on E15-01 (shell) and E15-02 (home overview).

## 1. Purpose and scope

This contract defines the device details view: selected device facts with source-by-field provenance, explicit revision/unknown/unverified/unsupported states, inventory caveats, tenant-scoped access that never renders stale details after a denial, WCAG 2.2 AA semantics and URL-safe selection.

Implementation: `apps/dashboard/devices/details/device_details_access.py` and `device_details_model.py`. Fixture: `apps/dashboard/devices/details/fixtures.json`. Tests: `apps/dashboard/devices/details/test_dashboard_device_details.py`.

Selection is passive: the view reads recorded facts and exposes no device-control action (ADR 0002).

## 2. Tenant-scoped access

Access is decided **before** any detail is rendered:

- the active tenant is the shell session tenant;
- membership status must be `active` (revoked, expired and missing are denied);
- the membership tenant and the device tenant must both equal the active tenant;
- the opaque selection handle in the route must equal the payload's handle.

Any failure produces a denial with a safe message ("Access to this device was revoked." / "Device details are unavailable for this session." / "The selected device could not be matched safely.") and an assertive alert. The denial document contains no device object, no facts, no sources and no tenant or device identifiers - stale details are structurally impossible to render.

## 3. URL-safe routing

The route is `/devices/{selection_key}` where `selection_key` is an opaque, server-issued handle (`dev_` + 32 lowercase hex characters). It is never derived from a tenant UUID, device UUID, serial, MAC or email. Any query state is rejected; a query carrying a private key (`tenant_id`, `device_id`, `serial`, ...) raises a security error. UUID-, MAC- or email-shaped selection keys are rejected as private URL values.

## 4. Selected facts and source-by-field provenance

<!-- BEGIN FACT TABLE -->
| field | label | missing / unknown rule |
|---|---|---|
| `display_name` | Display name | explicit `unknown`, never omitted or guessed |
| `platform` | Platform | explicit `unknown`, never omitted or guessed |
| `os_version` | OS version | explicit `unknown`, never omitted or guessed |
| `model` | Model | explicit `unknown`, never omitted or guessed |
| `cpu_brand` | CPU | explicit `unknown`, never omitted or guessed |
| `memory_bytes` | Memory | explicit `unknown`, never omitted or guessed |
| `disk_bytes` | Disk | explicit `unknown`, never omitted or guessed |
| `last_seen_at` | Last seen | explicit `unknown`, never omitted or guessed |
<!-- END FACT TABLE -->

Each fact keeps **every** source value with `source`, `observed_at`, `status` (`verified`, `unverified`, `unsupported`) and an optional `reason`:

- one distinct non-null value from verified sources -> `verified`;
- one distinct value but any `unverified` source -> `unverified` (value shown, flagged);
- more than one distinct non-null value -> `conflicting`, display value `null`, all attributed values kept, no coercion to first/newest;
- no value and an `unsupported` source -> `unsupported`;
- no value -> `unknown`, with a caveat distinguishing "no source reported" from "the source returned unknown".

## 5. Revision and inventory caveats

`device.revision` is explicit: `evidenced` with a label, `unresolved` with `label: null`, or `unknown` when no revision evidence exists. A label is never guessed.

Caveat codes: `missing_revision`, `unknown_revision`, `conflicting_sources:<field>`, `unverified_field:<field>`, `unsupported_field:<field>`, `unknown_field:<field>`, `stale_source:<source>`, `unknown_refresh:<source>`, `partial_source:<source>`, `denied_source:<source>`, and the access denial code.

Source summaries keep `status`, `refreshed_at`, `expected`, `freshness` (`fresh`/`stale`/`unknown`) and `age_seconds`. The summary reports fact counts by status and always sets `implied_full_inventory: false`.

## 6. WCAG 2.2 AA semantics

- One `h1` ("Device details") and, when authorized, `h2` sections for Facts, Sources, Caveats and Revision.
- Live regions: `status-region` (`role=status`, polite) and `alert-region` (`role=alert`, assertive). Denials announce assertively; authorized loads announce politely; the access announcement is `aria-atomic`.
- Status is conveyed in words, not color alone. Keyboard, focus visibility, target size and contrast follow the E15-01 shell contract.

## 7. Passive-only boundary

`capabilities` is exactly `{"read_only": true, "actions": []}`. No command, execute, install, remove, lock or wipe key exists anywhere in the document.

## 8. Input contract and fixture

```json
{
  "membership": {"status": "active", "tenant_id": "<active tenant>"},
  "device": {
    "selection_key": "dev_0123456789abcdef0123456789abcdef",
    "tenant_id": "<active tenant>",
    "revision": {"status": "unresolved", "label": null, "product_id": "uad-hw-prod:..."},
    "facts": {"os_version": [{"source": "fleet", "value": "26.0", "observed_at": "<iso>", "status": "verified", "reason": null}]},
    "sources": {"fleet": {"status": "ok", "refreshed_at": "<iso>", "expected": true}}
  }
}
```

The fixture holds one `base` payload and cases that patch it (`[path..., value]`, `__delete__` removes a key). Unknown fields, undeclared sources, non-scalar values, unsupported statuses, an unsupported value that is not null, malformed timestamps, an evidenced revision without a label and an empty source map fail closed with a `DeviceDetailsContractError`.

<!-- BEGIN CASE TABLE -->
| case | access | rendered | caveats |
|---|---|---|---|
| `authorized-missing-revision` | authorized | yes | missing_revision |
| `conflicting-sources` | authorized | yes | conflicting_sources:os_version |
| `unverified-source` | authorized | yes | unverified_field:model |
| `unsupported-field` | authorized | yes | unsupported_field:disk_bytes |
| `missing-field` | authorized | yes | unknown_field:memory_bytes |
| `revoked-membership` | denied | no | membership_revoked |
| `tenant-mismatch` | denied | no | tenant_mismatch |
| `missing-membership` | denied | no | membership_missing |
| `expired-membership` | denied | no | membership_expired |
| `stale-source` | authorized | yes | stale_source:osquery |
| `unknown-refresh` | authorized | yes | unknown_refresh:fleet |
| `partial-source` | authorized | yes | partial_source:osquery |
| `denied-source` | authorized | yes | denied_source:osquery |
| `selection-mismatch` | denied | no | selection_mismatch |
| `unknown-revision` | authorized | yes | unknown_revision |
<!-- END CASE TABLE -->

## 9. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/devices/details/
```

The suite replays every case and adds direct checks for the access matrix, URL rejection, revision explicitness, conflict non-coercion, unknown/unverified/unsupported explanation, unit-identifier absence, privacy of denial documents, passive-only output, live-region semantics, malformed payloads, patch semantics and document/fixture sync.

## 10. Deferred

- No browser, DOM or CSS rendering; contrast is measured on real components later.
- No live API wiring: the view consumes a recorded payload shape.
- Software inventory on the device page is a separate work item.
- Native children #1115/#1116 own the planned `tests/fixtures/uad/e15/...` and `tests/contracts/uad/e15/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 11. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-02 home overview: `docs/architecture/contracts/e15-02-home-overview.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
