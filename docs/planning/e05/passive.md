# Folding@home Discovery-Only Operation (`UAD-E05-WP11-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/foldingathome/discovery-only-operation/`](../../../collectors/foldingathome/discovery-only-operation/).

## 1. Purpose

Enforce the strict discovery-only boundary for the Folding@home v8.5 (Bastet)
adapter: **no launch, registration, start/resume, configuration, network
fallback, or workload/benchmark execution** during discovery. The gate is a
static allowlist — every read is allowlisted, every write/control operation is
refused fail-closed, and any unverified read route is reported `unsupported`.

## 2. Static allowlist gate

`gate_operation(operation)` classifies a requested operation:

| Operation | Policy |
| --- | --- |
| `receive_initial_snapshot`, `read_info`, `read_gpus`, `read_groups`, `read_config_non_secret`, `read_units_consented` | `ALLOW_READ` |
| `launch`, `register`, `start`, `resume`, `pause`, `fold`, `finish`, `config`, `slot`, `set_slot`, `network_fallback`, `run_benchmarks`, `workload` | `DENY_WRITE` |
| anything else (unverified read route) | `UNSUPPORTED` |

## 3. Write/control refusal (fail-closed)

`assert_discovery_only(operation)` raises `DiscoveryGateError` for any
`DENY_WRITE` operation. `FORBIDDEN_OPERATIONS` records the per-operation
refusal reason. A mock transport captures only `ALLOW_READ` operations and
records every refused or unsupported attempt — an unverified read route can
never silently succeed.

## 4. Explicit opt-in boundary

Workload participation (`fold`) is refused during discovery with the reason
"compute start requires explicit opt-in outside discovery". Starting, pausing,
finishing, configuring, or mutating slots is never reachable from the passive
path; compute participation is a separately authorized action path per ADR 0002.

## 5. Default runtime behavior across source versions

The gate is version-independent: it denies by default and only admits the
allowlisted receive-only surface, so an unsupported Bastet source version or an
unverified read route yields `UNSUPPORTED` rather than a permissive fallback
(e.g. legacy v7 TCP `36330`).

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e05/passive.json`](../../../tests/fixtures/planning/e05/passive.json)
records the allowlist, forbidden operations, unverified read routes, and the
opt-in boundary, verified by
[`collectors/foldingathome/discovery-only-operation/test_fah_discovery_only.py`](../../../collectors/foldingathome/discovery-only-operation/test_fah_discovery_only.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/discovery-only-operation/
```

## 7. Dependencies

- **#380 (Folding@home upstream review)** — pinned Bastet/CBang revisions and the
  read-only snapshot surface.
- **#384 (Folding@home client architecture assessment)** — the discovery state
  machine this operation gate constrains.
