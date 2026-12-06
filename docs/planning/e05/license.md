# Epic E05 — Folding@home (Bastet & CBang) License and Dependency Audit

Status: Active compliance contract (`UAD-E05-WP02-T01` / `#382`)

Pinned upstream references:
- `FoldingAtHome/fah-client-bastet` @ `7c4363ae7981ece320047e26200fc244442a91bf` ([LICENSE](https://github.com/FoldingAtHome/fah-client-bastet/blob/7c4363ae7981ece320047e26200fc244442a91bf/LICENSE), [SConstruct](https://github.com/FoldingAtHome/fah-client-bastet/blob/7c4363ae7981ece320047e26200fc244442a91bf/SConstruct))
- `CauldronDevelopmentLLC/cbang` @ `8c9468c1ed451bfc6d55499879646ac34090a711` ([LICENSE](https://github.com/CauldronDevelopmentLLC/cbang/blob/8c9468c1ed451bfc6d55499879646ac34090a711/LICENSE), [SConstruct](https://github.com/CauldronDevelopmentLLC/cbang/blob/8c9468c1ed451bfc6d55499879646ac34090a711/SConstruct))

Related notices: [Upstream integration and licensing review](../../../third-party/notices/upstream-review.md) · [ADR 0003](../../adrs/0003-open-decisions.md)

## 1. Reference/API usage vs. redistribution boundary

| Boundary | UAD Phase 1 Design | License / Legal Effect |
| --- | --- | --- |
| **Reference / Passive API Usage** | Independently authored MIT-licensed UAD collector (`collectors/foldingathome/`) reads the local Bastet read-only status/API surface. No Bastet, web-client, or CBang source/binary is copied, linked, or redistributed. | UAD adapter stays **MIT** ([ADR 0003](../../adrs/0003-open-decisions.md)). |
| **Redistribution / Binary or Code Reuse** | Bundling `fah-client-bastet`, reusing web client assets, or linking `cbang` (static default or shared library). | **Blocked by unresolved owner gates** until exact release tags, transitive dependency closure, header verification, notices, relinking/corresponding-source provisions, and owner sign-offs are recorded. |

## 2. Component and transitive package SPDX inventory

| Component | Exact Ref / Manifest Evidence | Observed SPDX / Terms | Usage Mode | Notice & Compliance Obligations | Unresolved Owner Gate |
| --- | --- | --- | --- | --- | --- |
| `uad-fah-passive-adapter` | Local monorepo adapter (original code) | `MIT` | `api_reference_only` | Retain UAD MIT notice | Approved for API reference (`owner: license_compliance_owner`) |
| `fah-client-bastet` | `FoldingAtHome/fah-client-bastet@7c4363ae7981ece320047e26200fc244442a91bf` | `GPL-3.0-only` | `api_reference_only` (not bundled) | If redistributed or modified: retain GPLv3 license text, modification notices, and corresponding source | `gate_e05_bastet_redistribution` (`unresolved_blocked`) |
| `fah-web-client` | Official web client surface referenced in guides | `NOASSERTION` (not pinned/bundled in Phase 1) | `api_reference_only` (not bundled) | Pin exact release tag, inspect package manifest and asset licenses before reuse | `gate_e05_web_client_inventory` (`unresolved_blocked`) |
| `cbang` | `CauldronDevelopmentLLC/cbang@8c9468c1ed451bfc6d55499879646ac34090a711` | `LGPL-2.1-only` | `not_linked` (external build dependency of Bastet only) | Any linking/bundling requires LGPLv2.1 notice, modification markers, and relinking/object-file rights | `gate_e05_cbang_link_and_headers` (`unresolved_blocked`) |
| `cbang-transitive-closure` (`OpenSSL`, `Boost`, `SQLite`, `libevent`, compression libs) | Optional/selected dependencies in CBang `SConstruct` | `NOASSERTION` (option- and version-dependent) | `not_bundled` | Inventory exact system vs. bundled versions, per-file headers, and GPLv3/LGPLv2.1 compatibility | `gate_e05_cbang_transitive_closure` (`unresolved_blocked`) |

## 3. Compatibility separation and archive/file mismatch gate

1. **GPLv3 vs. GPL-2.0-only isolation**: `fah-client-bastet` (`GPL-3.0-only`) is incompatible with `GPL-2.0-only` components (e.g., an `osquery` `GPL-2.0-only` build). Combined redistribution is blocked.
2. **CBang static vs. shared boundary**: CBang `SConstruct` defaults to static linking; any reuse inside a non-GPLv3/non-LGPLv2.1 artifact requires dynamic-link relinking support or object-file distribution plus full header verification.
3. **Archive header vs. file-level mismatch gate**: whenever an archive's top-level `LICENSE` header disagrees with a member source file's license header (e.g. archive `LGPL-2.1-only` while a file carries `GPL-3.0-only`), **reuse is blocked immediately until reviewed by the license compliance owner** (`block_reuse_until_reviewed`).

## 4. Evaluator

[`collectors/foldingathome/license-and-dependency-audit/fah_license_audit.py`](../../../collectors/foldingathome/license-and-dependency-audit/fah_license_audit.py)
evaluates an audit manifest and returns `FahAuditResult(status, decision,
blocking_reasons, component_count)`:

- `api_reference_only` manifest with approved gates → `allowed` /
  `allow_api_reference_only`.
- archive header/file mismatch, unresolved owner gate on reuse, unknown SPDX,
  missing notice obligations, or GPL-3.0 + GPL-2.0-only combination →
  `blocked` / `block_reuse_until_reviewed`.

The synthetic fixture [`tests/fixtures/planning/e05/fah-license-audit.json`](../../../tests/fixtures/planning/e05/fah-license-audit.json)
and tests [`test_fah_license_audit.py`](../../../collectors/foldingathome/license-and-dependency-audit/test_fah_license_audit.py)
verify the positive and the three negative cases.

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/license-and-dependency-audit/
```
