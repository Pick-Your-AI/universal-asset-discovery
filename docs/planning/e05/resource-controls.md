# E05-WP13: Folding@home Resource Limitations

Contract for `UAD-E05-WP13-T01` ([#430](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/430)). Specifies future bounded CPU/GPU/time and energy constraints, current platform enforceability limits, owner ceilings, unresolved approval gates and emergency-stop intent — as a **mock-only policy evaluation** that enables no compute and accepts zero workload commands. Implementation: `collectors/foldingathome/resource-limitations/fah_resource_controls.py` (Python 3.12+ stdlib only). Test suite: `collectors/foldingathome/resource-limitations/test_fah_resource_controls.py`. Fixtures: `tests/fixtures/planning/e05/fah-resource-controls.json`.

## 1. Policy model

`evaluate_policy(*, ceilings, consent, request, now)` returns a `PolicyDecision` (`decision`, `reason`, `unresolved_approvals`, `command_accepted` — always `False`). Evaluation is a pure function: it never mutates inputs, never emits a command, and never starts compute.

- `ceilings`: owner-set `OwnerCeiling` records (`kind`, `limit`, `approved`) for `cpu_threads`, `gpu_slots`, `memory_mb`, `vram_mb`, `time_hours_per_day`, `energy_wh_per_day`.
- `consent`: the #428 workload-consent shape (`state`, `expires_at`), read inline.
- `request`: a `ResourceRequest` or a plain object of claimed resource values, plus optional `emergency_stop` intent.
- `now`: the evaluation reference time (ISO-8601 UTC) — deterministic, never the wall clock implicitly.

## 2. Published platform enforceability limits (mock-only)

| Kind | Platform limit |
| --- | --- |
| `cpu_threads` | 128 |
| `gpu_slots` | 8 |
| `memory_mb` | 1 048 576 |
| `vram_mb` | 131 072 |
| `time_hours_per_day` | 24 |
| `energy_wh_per_day` | 10 000 |

An owner ceiling above the platform limit is not enforceable and is denied (`ceiling_above_platform_limit:<kind>`).

## 3. Fail-closed rules (in evaluation order)

1. **Workload commands**: any command key (`cmd`, `run`, `start`, `pause_slot`, `set_power`, …) in the request → `refuse_command`; the adapter accepts zero workload commands, and command refusal wins over everything else.
2. **Emergency stop**: `emergency_stop` intent → `deny` (`emergency_stop_requested`); the intent is recorded in the decision only.
3. **Consent**: state other than `active` → `deny` (`consent_not_active:<state>`); missing expiry → `consent_missing_expiry`; expiry at or before `now` → `deny` (`consent_expired`).
4. **Missing ceilings**: a claimed resource kind without an owner ceiling → `deny` (`missing_ceiling:<kind>`).
5. **Unresolved approval gates**: a ceiling with `approved: false` for a claimed kind → `deny` (`approval_unresolved:<kind>`); the unresolved kinds are published in `unresolved_approvals`.
6. **Ceiling exceeded**: claim above the owner ceiling → `deny` (`ceiling_exceeded:<kind>`).
7. Otherwise → `allow` (no reason, no unresolved gates).

## 4. Fixture cases (`tests/fixtures/planning/e05/fah-resource-controls.json`)

| Case | Asserts |
| --- | --- |
| `rc-01-allow-within-ceilings` | all ceilings approved + active consent + claims within ceilings → `allow`, `command_accepted: false` |
| `rc-02-missing-ceiling` | energy claim without an energy ceiling → `deny` `missing_ceiling:energy_wh_per_day` |
| `rc-03-expired-consent` | expiry before `now` → `deny` `consent_expired` |
| `rc-04-non-active-consent` | `revoked` consent → `deny` `consent_not_active:revoked` |
| `rc-05-ceiling-exceeded` | 64 threads vs 32 ceiling → `deny` `ceiling_exceeded:cpu_threads` |
| `rc-06-unresolved-approval` | unapproved GPU ceiling → `deny` `approval_unresolved:gpu_slots`, published in `unresolved_approvals` |
| `rc-07-workload-command-refused` | `{"cmd": "start"}` → `refuse_command`, zero commands accepted |
| `rc-08-emergency-stop` | `emergency_stop` → `deny` `emergency_stop_requested` |
| `rc-09-ceiling-above-platform` | ceiling 999 vs platform 128 → `deny` `ceiling_above_platform_limit:cpu_threads` |

## 5. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/foldingathome/resource-limitations/
```

Runs the full table-driven suite offline: synthetic ceilings, consent and requests only; no network, no Bastet connection, no workload submission.
