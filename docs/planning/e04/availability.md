# BOINC Resource Availability (`UAD-E04-WP10-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/resource-availability/`](../../../collectors/boinc/resource-availability/).

## 1. Purpose

Treat the read-only BOINC activity/policy snapshot (`<cc_status>` plus disk
quota) as **observed availability** — never as authorization and never as a
capacity promise. Client preferences are never mutated and no execution is
triggered.

## 2. Availability claims

`collect_availability()` maps the reported fields into a scoped
[`ResourceAvailability`](../../../collectors/boinc/resource-availability/boinc_availability.py):

| Claim | Source | Type |
| --- | --- | --- |
| `task_mode` / `gpu_mode` / `network_mode` | `<cc_status>` | `always` / `auto` / `never` / null |
| `suspend_state` + `suspend_reason` | `task_suspend_reason` | see §3 |
| `disk_available_bytes` / `disk_total_bytes` | `d_free` / `d_total` | int \| null (unit: `bytes`) |
| `observed_at` | injected epoch reference | float |
| `unknown_fields` | absent/unparseable fields | tuple |

## 3. Suspend classification

`classify_suspend()` maps the integer suspend reason:

| Reason | State |
| --- | --- |
| `0` | `none` |
| `1`, `16384`, `32768` | `battery` |
| `4` | `suspended` (user request) |
| other parseable bit (`2`, `64`, `2048`, …) | `paused` (idle-throttle / quota) |
| unparseable | `ambiguous` |
| absent | `unknown` |

## 4. Scoped status, observed time, and unknown reasons

The result is **scoped**: project/task details are omitted entirely. Every
status carries an `observed_at` reference and lists any field that could not
be resolved in `unknown_fields`.

## 5. Passive and privacy boundaries

- **No transition requests:** `transition_requested` is always `False`;
  `FORBIDDEN_RPCS` (`set_run_mode`, `set_gpu_mode`, `set_network_mode`,
  `set_global_prefs_override`, `run_benchmarks`) are never issued.
- **Unverified provenance:** `unverified` is always `True`.
- **Zero identifier leakage:** `host_cpid`, serials, tenant/device IDs, and
  UUIDs never enter the availability status.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e04/availability.json`](../../../tests/fixtures/planning/e04/availability.json)
covers running, paused (idle-throttle), battery, suspended, and ambiguous
states, verified by
[`collectors/boinc/resource-availability/test_boinc_availability.py`](../../../collectors/boinc/resource-availability/test_boinc_availability.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/resource-availability/
```

## 7. Dependencies

- **#348 (BOINC upstream review)** — supplies the allowlisted `<cc_status>`
  fields and the forbidden write RPCs this adapter never invokes.
