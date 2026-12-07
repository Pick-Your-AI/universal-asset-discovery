# E01 Platform Compatibility Matrix: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#221](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/221) (`UAD-E01-WP13-T01`), parent [`UAD-E01-WP13`](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/70)
- **Opens:** E01 platform compatibility definition (synthetic evidence fixture tracked separately in [`UAD-E01-WP13-T02`](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/222))
- **Upstream contracts:** [BOINC research](boinc-research.md) (#190), [Folding@home research](fah-research.md) (#192), [Fleet research](fleet-research.md) (#215), [osquery research](osquery-research.md) (#217), [Mobile research](mobile-research.md) (#219), [Fleet architecture assessment](../fleet-osquery/fleet-architecture-assessment.md), [Upstream review](../../../third-party/notices/upstream-review.md)
- **Grounding:** [Three collections](../../architecture/three-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md), [ADR 0003](../../adrs/0003-open-decisions.md), [Platform matrix](../../../project/platform-matrix.yaml)
- **Test suite:** `docs/planning/e01/test_e01_specify_platform_compatibility_matrix_inputs_exp.py`
- **Boundary:** synthetic inputs and pinned upstream contracts only. No live network or endpoint calls, no real user or device telemetry, and no tokens or secrets committed. Passive read-only discovery only.

## 1. Purpose

Specify the inputs, expected outputs, and owner gates for combining discovery evidence per **version**, **OS/arch**, and **collection context**, and publish the E01 capability matrix with **independent `support`, `access`, and `license` columns**.

- Every claimed `supported` (or `partial`) cell links directly to a pinned upstream contract or synthetic fixture in this repository; **no inherited parity** is permitted across versions, CPU architectures, OS editions, client families, or enrollment modes.
- Untested combinations are recorded explicitly with a named **owner** and open gate status — never left as empty cells or silently omitted.
- Live end-to-end platform verification remains governed by [project/platform-matrix.yaml](../../../project/platform-matrix.yaml) (`not-yet-verified`); this document defines the E01 planning compatibility contract backed by synthetic fixtures and pinned upstream specifications.

## 2. Inputs

Every compatibility evaluation takes a structured input tuple keyed by `(source, version, os_arch, collection_context)`:

<!-- BEGIN inputs -->
| Input field | Type / allowed values | Required rule |
| --- | --- | --- |
| `source` | non-empty identifier (`osquery`, `fleet`, `boinc`, `fah-client-bastet`, `fah-client-legacy`, `fah-web-control`, `android`, `ios`) | identifies the passive collector or source family |
| `version` | pinned version, schema revision, or range (e.g. `5.18.1`, `fleet-v4.62.0`, `6.10+`, `v8.x`) | must match the pinned contract or fixture; never generalized across major/minor pins |
| `os_arch` | explicit `<os>/<arch>` (e.g. `linux/x86-64`, `linux/arm64`, `darwin/arm64`, `windows/x86-64`, `android/arm64`, `ios/arm64`) | `x86-64` never implies `arm64`; `darwin/x86-64` never implies `darwin/arm64` |
| `collection_context` | explicit discovery context (`local_user_passive`, `local_admin_passive`, `local_root_passive`, `remote_observer_api_free`, `remote_observer_api_premium`, `local_rpc_password_read`, `local_websocket_read`, `local_legacy_http_telnet`, `browser_local_ui`, `mobile_scoped_user`, `mobile_mdm_managed`) | passive read-only context only; compute/mutation contexts are refused |
| `evidence_ref` | relative path to a pinned contract or synthetic fixture, or `none` when `untested` | mandatory non-empty link for `supported` and `partial` claims |
| `evidence_scope` | `{source, version, os_arch, collection_context}` covered by `evidence_ref` | must match the claimed row tuple; mismatches fail as `inherited_parity_forbidden` |
| `owner` | responsible team (`platform-collectors`, `mobile-platform`, `legal-licensing`, `security-privacy`, `product-management`) | mandatory non-empty owner on every row, especially `untested` cells |
<!-- END inputs -->

## 3. Expected outputs

Evaluating an input produces an explicit, non-empty compatibility decision record with three independent capability dimensions (`support`, `access`, `license`):

<!-- BEGIN outputs -->
| Disposition / field | Meaning | Refusal / gate behavior |
| --- | --- | --- |
| `support` | `supported`, `partial`, `untested`, `unsupported` | `supported` or `partial` without pinned/fixture evidence refuses (`missing_evidence_for_supported_claim`); mismatched evidence scope refuses (`inherited_parity_forbidden`) |
| `access` | `read_only_user`, `requires_admin`, `requires_root`, `requires_observer_token`, `edition_gated`, `requires_consent_rpc_auth`, `permission_gated`, `sandbox_only`, `requires_mdm`, `denied_or_excluded` | independent from `support` and `license`; privilege/MDM/permission requirements never collapse into `unsupported` |
| `license` | `cleared_api_boundary`, `review_required`, `platform_sdk_terms_review`, `unknown` | independent from `support` and `access`; `unknown` is explicit and never treated as an error or silent clearance |
| `gate_status` | `evidence_pinned`, `open_owner_gate`, `closed_unsupported` | `untested` rows and rows awaiting `legal-licensing` or `security-privacy` sign-off remain `open_owner_gate` |
| `collection_target` | `user_data` | unit-specific observations stay in `user_data`; catalog schemas never receive unit identifiers |
<!-- END outputs -->

Validation refusals are explicit and deterministic:

- **Empty cell or missing owner** (`empty_cell_forbidden`, `untested_requires_owner`): any blank cell or any `untested` row lacking an explicit `owner` is refused.
- **Unpinned or missing evidence** (`missing_evidence_for_supported_claim`, `unpinned_or_missing_evidence_ref`): any `supported` or `partial` claim lacking a verifiable repository fixture or pinned upstream contract is refused.
- **Inherited parity** (`inherited_parity_forbidden`): citing evidence from a different version, OS, architecture, edition, client family, or enrollment mode to claim `supported` is refused.
- **Collapsed columns** (`invalid_column_domain`): placing an `access` state or `license` state inside `support` (or vice versa) is refused.
- **Passive boundary violation** (`passive_boundary_violation`): requesting compute scheduling, benchmark launch, or endpoint mutation in a compatibility context is refused.
- **Unit identifier leak** (`unit_data_leak_forbidden`): `device_uuid`, `serial_number`, `account_id`, and `mac_address` are forbidden in compatibility matrix records.

## 4. Owner gates

No compatibility cell advances without clearing the applicable owner gates:

<!-- BEGIN gates -->
| Gate | Owner | Condition to pass |
| --- | --- | --- |
| Evidence & pin gate | `platform-collectors` / `mobile-platform` | Exact `(source, version, os_arch, collection_context)` tuple backed by a pinned upstream contract or synthetic fixture; zero inherited parity |
| Untested-cell ownership gate | `product-management` | Every `untested` combination is recorded as a row with an explicit `owner` and `gate_status: open_owner_gate`, never an empty cell |
| Access & least-privilege gate | `security-privacy` | Independent `access` column documents least-privilege passive read posture, separate per-source consent, and zero compute/mutation verbs per [ADR 0002](../../adrs/0002-passive-source-contract.md) |
| Redistribution & dependency license gate | `legal-licensing` | Independent `license` column matches [upstream-review.md](../../../third-party/notices/upstream-review.md); API-boundary consumption (`cleared_api_boundary`) and binary bundling (`review_required`) stay distinct |
<!-- END gates -->

## 5. Published capability matrix

Each row records an exact `(source, version, os_arch, collection_context)` combination with independent `Support`, `Access`, and `License` columns, an explicit `Evidence Ref` (or `none` reason for `untested`), a non-empty `Owner`, and `Gate Status`:

<!-- BEGIN matrix -->
| Row ID | Source | Version | OS/Arch | Collection Context | Support | Access | License | Evidence Ref | Owner | Gate Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| COMPAT-OSQ-01 | osquery | 5.18.1 | linux/x86-64 | local_user_passive | supported | read_only_user | cleared_api_boundary (Apache-2.0/GPL-2.0-only) | [osquery-research.md](osquery-research.md), [osquery-research.json](../../../tests/fixtures/planning/e01/osquery-research.json) | platform-collectors | evidence_pinned |
| COMPAT-OSQ-02 | osquery | 5.18.1 | linux/x86-64 | local_root_passive | supported | requires_root | review_required (Apache-2.0/GPL-2.0-only) | [osquery-research.md](osquery-research.md), [osquery-research.json](../../../tests/fixtures/planning/e01/osquery-research.json) | security-privacy | open_owner_gate |
| COMPAT-OSQ-03 | osquery | 5.18.1 | darwin/x86-64 | local_user_passive | supported | read_only_user | cleared_api_boundary (Apache-2.0/GPL-2.0-only) | [osquery-research.md](osquery-research.md), [osquery-research.json](../../../tests/fixtures/planning/e01/osquery-research.json) | platform-collectors | evidence_pinned |
| COMPAT-OSQ-04 | osquery | 5.18.1 | windows/x86-64 | local_user_passive | supported | read_only_user | cleared_api_boundary (Apache-2.0/GPL-2.0-only) | [osquery-research.md](osquery-research.md), [osquery-research.json](../../../tests/fixtures/planning/e01/osquery-research.json) | platform-collectors | evidence_pinned |
| COMPAT-OSQ-05 | osquery | 5.18.1 | windows/x86-64 | local_admin_passive | supported | requires_admin | cleared_api_boundary (Apache-2.0/GPL-2.0-only) | [osquery-research.md](osquery-research.md), [osquery-research.json](../../../tests/fixtures/planning/e01/osquery-research.json) | security-privacy | open_owner_gate |
| COMPAT-OSQ-06 | osquery | 5.18.1 | linux/arm64 | local_user_passive | untested | read_only_user | review_required (Apache-2.0/GPL-2.0-only) | none (untested; no x86-64 parity) | platform-collectors | open_owner_gate |
| COMPAT-OSQ-07 | osquery | 5.18.1 | darwin/arm64 | local_user_passive | untested | read_only_user | review_required (Apache-2.0/GPL-2.0-only) | none (untested; no Intel parity) | platform-collectors | open_owner_gate |
| COMPAT-OSQ-08 | osquery | 5.18.1 | windows/arm64 | local_user_passive | untested | read_only_user | review_required (Apache-2.0/GPL-2.0-only) | none (untested; no x86-64 parity) | platform-collectors | open_owner_gate |
| COMPAT-OSQ-09 | osquery | 5.18.1 | freebsd/x86-64 | local_user_passive | unsupported | denied_or_excluded | review_required (Apache-2.0/GPL-2.0-only) | [osquery-research.md](osquery-research.md) | platform-collectors | closed_unsupported |
| COMPAT-OSQ-10 | osquery | 5.14.1 | linux/x86-64 | local_user_passive | partial | read_only_user | review_required (Apache-2.0/GPL-2.0-only) | [fleet-architecture-assessment.md](../fleet-osquery/fleet-architecture-assessment.md) | platform-collectors | open_owner_gate |
| COMPAT-FLT-01 | fleet | fleet-v4.62.0 | linux/x86-64 | remote_observer_api_free | supported | requires_observer_token | cleared_api_boundary (MIT/CC-BY-SA-4.0) | [fleet-research.md](fleet-research.md), [fleet-research.json](../../../tests/fixtures/planning/e01/fleet-research.json) | platform-collectors | evidence_pinned |
| COMPAT-FLT-02 | fleet | fleet-v4.62.0 | linux/x86-64 | remote_observer_api_premium | supported | edition_gated | review_required (MIT/ee separate terms) | [fleet-research.md](fleet-research.md), [fleet-research.json](../../../tests/fixtures/planning/e01/fleet-research.json) | legal-licensing | open_owner_gate |
| COMPAT-FLT-03 | fleet | fleet-v4.62.0 | darwin/x86-64 | remote_observer_api_free | supported | requires_observer_token | cleared_api_boundary (MIT/CC-BY-SA-4.0) | [fleet-research.md](fleet-research.md), [fleet-research.json](../../../tests/fixtures/planning/e01/fleet-research.json) | platform-collectors | evidence_pinned |
| COMPAT-FLT-04 | fleet | fleet-v4.62.0 | windows/x86-64 | remote_observer_api_free | supported | requires_observer_token | cleared_api_boundary (MIT/CC-BY-SA-4.0) | [fleet-research.md](fleet-research.md), [fleet-research.json](../../../tests/fixtures/planning/e01/fleet-research.json) | platform-collectors | evidence_pinned |
| COMPAT-FLT-05 | fleet | fleet-v4.62.0 | linux/arm64 | remote_observer_api_free | untested | requires_observer_token | cleared_api_boundary (MIT/CC-BY-SA-4.0) | none (untested; no x86-64 parity) | platform-collectors | open_owner_gate |
| COMPAT-FLT-06 | fleet | fleet-v4.62.0 | chromeos/x86-64 | remote_observer_api_free | untested | requires_observer_token | unknown | none (untested; managed scope open) | platform-collectors | open_owner_gate |
| COMPAT-BNC-01 | boinc | 6.10+ | linux/x86-64 | local_rpc_password_read | supported | requires_consent_rpc_auth | review_required (GPLv3/LGPLv3) | [boinc-research.md](boinc-research.md), [boinc-research.json](../../../tests/fixtures/planning/e01/boinc-research.json) | legal-licensing | open_owner_gate |
| COMPAT-BNC-02 | boinc | 6.0-6.9 | linux/x86-64 | local_rpc_password_read | partial | requires_consent_rpc_auth | review_required (GPLv3/LGPLv3) | [boinc-research.md](boinc-research.md), [boinc-research.json](../../../tests/fixtures/planning/e01/boinc-research.json) | platform-collectors | evidence_pinned |
| COMPAT-BNC-03 | boinc | 6.10+ | darwin/arm64 | local_rpc_password_read | untested | requires_consent_rpc_auth | review_required (GPLv3/LGPLv3) | none (untested; no Linux parity) | platform-collectors | open_owner_gate |
| COMPAT-BNC-04 | boinc | 6.10+ | windows/x86-64 | local_rpc_password_read | untested | requires_consent_rpc_auth | review_required (GPLv3/LGPLv3) | none (untested; no Linux parity) | platform-collectors | open_owner_gate |
| COMPAT-FAH-01 | fah-client-bastet | v8.x | linux/x86-64 | local_websocket_read | supported | read_only_user | review_required (GPLv3+CBang-LGPL-2.1) | [fah-research.md](fah-research.md), [upstream-review.md](../../../third-party/notices/upstream-review.md) | legal-licensing | open_owner_gate |
| COMPAT-FAH-02 | fah-client-bastet | v8.x | darwin/arm64 | local_websocket_read | untested | read_only_user | review_required (GPLv3+CBang-LGPL-2.1) | none (untested; packaging drift unverified) | platform-collectors | open_owner_gate |
| COMPAT-FAH-03 | fah-client-legacy | v7.6.x | linux/x86-64 | local_legacy_http_telnet | untested | read_only_user | unknown | [fah-research.md](fah-research.md) | platform-collectors | open_owner_gate |
| COMPAT-FAH-04 | fah-web-control | v7-era | linux/x86-64 | browser_local_ui | unsupported | denied_or_excluded | unknown | [fah-research.md](fah-research.md) | product-management | closed_unsupported |
| COMPAT-MOB-01 | android | 14 | android/arm64 | mobile_scoped_user | supported | permission_gated | platform_sdk_terms_review | [mobile-research.md](mobile-research.md), [mobile-research.json](../../../tests/fixtures/planning/e01/mobile-research.json) | mobile-platform | evidence_pinned |
| COMPAT-MOB-02 | android | 14 | android/x86-64 | mobile_scoped_user | untested | permission_gated | platform_sdk_terms_review | none (untested; no ARM64 parity) | mobile-platform | open_owner_gate |
| COMPAT-MOB-03 | android | 2 | android/arm64 | mobile_scoped_user | unsupported | denied_or_excluded | unknown | [mobile-research.md](mobile-research.md), [mobile-research.json](../../../tests/fixtures/planning/e01/mobile-research.json) | mobile-platform | closed_unsupported |
| COMPAT-MOB-04 | ios | 17 | ios/arm64 | mobile_scoped_user | partial | sandbox_only | platform_sdk_terms_review | [mobile-research.md](mobile-research.md), [mobile-research.json](../../../tests/fixtures/planning/e01/mobile-research.json) | mobile-platform | evidence_pinned |
| COMPAT-MOB-05 | ios | 17 | ios/arm64 | mobile_mdm_managed | supported | requires_mdm | platform_sdk_terms_review | [mobile-research.md](mobile-research.md), [mobile-research.json](../../../tests/fixtures/planning/e01/mobile-research.json) | mobile-platform | evidence_pinned |
<!-- END matrix -->

## 6. Relation to the three collections

Per the [three collections](../../architecture/three-collections.md) contract, PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog`:

- Unit-specific discovery observations and device collection outcomes remain strictly inside `user_data` with full source payload lineage and explicit unverified fields.
- Compatibility claims never embed unit identifiers (`device_uuid`, `serial_number`, `account_id`, `mac_address`) and never leak unit records into `hardware_catalog` or `software_catalog`.
- Passive discovery records compatibility posture only; compute participation requires a separate, explicit opt-in path per [ADR 0002](../../adrs/0002-passive-source-contract.md).

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py . main
```
