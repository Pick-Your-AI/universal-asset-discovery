# Compute Capability Profiles (`UAD-E06-WP09-T01`)

- **Issue:** [#491](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/491); subtask ST01 [#534](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/534)
- **Depends on:** #442, the [CPU capability normalization](cpu-capability-normalization.md), and #443, the [GPU capability normalization](gpu-capability-normalization.md)
- **Harness:** `tests/integration/compute/compute-capability-profiles/`, with zero `__init__.py` and unique `e06_*` basenames
- **Fixture:** `tests/fixtures/uad/initial-inventory/compute-capability-profiles.json` (synthetic only, zero secrets)

## 1. Purpose and rules

This stage builds one passive capability profile per device: CPU and GPU limits, the observed backends, and the age of the evidence behind each. The CPU comes from the #442 normalization (over the #440 offline replay), and each GPU from the #443 normalization. Both modules are used unchanged.

Passive Phase 1 only: synthetic replay, no workload, credentials, live endpoints or execution claim.

1. **Provenance is preserved verbatim.** Every admitted observation (CPU, each GPU, each runtime qualification) keeps its `device_uuid`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `adapter_version` and `schema_version`. An observation is refused, not used, when any of these is missing, when it carries a #440/#443 placeholder (`unknown-device`, `unknown-source`, `unknown-record`), when the device ID is not a UUID, when a time is not ISO-8601 UTC (the #442 check), or when it belongs to another device.

   The adapter and schema versions are those the producing module records. #440 stamps the versions of the adapter that produced the observation. #443 keeps a GPU entry's own versions, and stamps its module constants only when the entry omits them; the fixture entries carry their own (`1.4.0`), and the test checks all seven fields are copied verbatim.
2. **Known or explicitly unknown.** Every section and limit has a status.
   - CPU limits (logical threads, physical cores, sockets) carry the #442 topology status.
   - A GPU memory limit is `known` only for reported **dedicated** memory with a reported unit. Generic **shared** system memory is never a GPU memory limit: the limit is `unknown`, and the reported value is kept beside it. #443's `unreported` memory placeholder is `unknown`, not zero.
   - A GPU without a vendor/device tuple keeps its identity `unknown`.
3. **Evidence age.** Each observation's age is the profile's `as_of` minus its `observed_at`. Evidence older than 7 days (provisional) is `stale`, and evidence observed after `as_of` is `future`. Stale and future values are kept and marked, and neither supports eligibility (`stale_evidence`, `future_evidence`).
4. **Reported support is not runtime qualification.** A backend an adapter reports is `reported`. It becomes `qualified` only from a separate, fresh runtime qualification observation that passed, for the same GPU slot and backend. A failing one makes it `failed`, and a stale one leaves it `not_qualified`. A backend #443 does not support stays `unknown`, and no qualification record changes that. A qualification that matches no reported GPU slot and backend is refused and listed in `refusals`.
5. **Eligibility is capability evidence only.** Opt-in (consent) and owner resource budgets are separate sections. Neither changes eligibility, and eligibility never implies either. Consent is never inferred: an unknown consent state is refused, and so is a stated consent (`granted` or `disabled`) without the source record it came from.
6. **No work plan.** `work_plan` is null, `implicit_consent` false and `availability_guaranteed` false. A supported backend observation is not a workload or availability guarantee.
   - **Control invocations.** The #440 and #443 control logs are carried into `adapter_control_log`. A requested control operation (case `E06P-012-CONTROL-REQUEST-LOGGED-NOT-RUN`) is logged and refused by #440, never run, and admits nothing. #443 has no control operations, so its log is always empty.
   - **Scheduler.** A trap stands in for a scheduler and records any call. The builder has no code path to it, so `scheduler_calls` is empty by construction; the trap guards against one being added.
7. **Partial multi-GPU data stays partial.** GPUs are never collapsed. Fewer admitted GPUs than the source's reported count, a refused entry, or a GPU of unknown identity marks the enumeration `partial`.

## 2. Input contract

`build_profile(device, control=ControlTrap())`, where `device` is:

| Field | Shape |
|---|---|
| `device_uuid` | the device the profile is for |
| `as_of` | ISO-8601 UTC; evidence age is measured from it |
| `cpu` | a #442 replay scenario `{device_uuid, source_id, source_record_id, observed_at, ingested_at, ops, payload}`, or absent |
| `gpu` | `{driver_api_available, reported_gpu_count, entries}`, with entries as #443 takes them, or absent |
| `qualifications` | runtime qualification observations `{device_uuid, source_id, source_record_id, observed_at, ingested_at, adapter_version, schema_version, slot_key, backend, result: passed or failed}` |
| `consent` | `{state: granted, disabled or absent, source_record_id}` (the record is required unless `absent`), or absent (= `absent`) |
| `budget` | owner resource limits (a mapping), or absent |

## 3. Output contract

| Field | Shape |
|---|---|
| `profile_version`, `schema_version` | `1.0.0` |
| `device_uuid`, `as_of` | as given |
| `cpu` | `{status (known, unknown, contradictory, invalid), architecture, limits {logical_threads, physical_cores, sockets, topology_status}, capabilities, frequency, evidence_age_seconds, freshness (fresh, stale, future), provenance}`; `{status: unknown, reason}` without an admitted observation |
| `gpu` | `{enumeration (complete, partial, unknown), reported_gpu_count, gpus, backends}`; each GPU is `{slot_key, vendor_id, device_id, identity, model, adapter_kind, memory_limit {status, value, unit, type, reason, reported}, backend {name, support (reported, unknown), qualification {status (qualified, failed, not_qualified, not_applicable), reason, provenance}}, evidence_age_seconds, freshness, provenance}` |
| `eligibility` | `{meaning, cpu, gpu_backends {backend: [{slot_key, status (capability_evidenced, reported_not_qualified, qualification_failed, stale_evidence, future_evidence)}]}}` |
| `participation` | `{opt_in, source, inferred: false, may_execute_in_phase_1: false}` |
| `resource_budget` | `{status (set, not_set), limits, applies_to}` |
| `work_plan`, `implicit_consent`, `availability_guaranteed` | `null`, `false`, `false` |
| `refusals`, `adapter_control_log`, `scheduler_calls` | refused observations; the #440 control log and the trap's calls, both empty in every case |

## 4. Cases

The expected results were written by hand from sections 1 to 3, and every case passes.

| Case | Kind | Description | Input | Expected |
|---|---|---|---|---|
| `E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED` | positive | Fresh CPU and two GPUs: only the GPU with a fresh passing runtime qualification is qualified; the other's backend is reported, not qualified. | CPU 8C/16T; 2 GPU entries (source reports 2); qualification passed boinc:cuda; consent `granted`; budget set; as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs complete; `pci:10de:2684:0` identity known, memory known, backend reported, qualification qualified; `pci:10de:2684:1` identity known, memory known, backend reported, qualification not_qualified; eligibility CPU capability_evidenced, boinc:cuda: pci:10de:2684:0 capability_evidenced, pci:10de:2684:1 reported_not_qualified; opt-in granted; budget set; refusals 0 |
| `E06P-002-STALE-OBSERVATIONS` | negative_control | The same observations 30 days later: values are kept, marked stale, and stale evidence supports no eligibility; the old qualification no longer qualifies. | CPU 8C/16T; 2 GPU entries (source reports 2); qualification passed boinc:cuda; consent `granted`; as of `2026-07-15T12:00:00Z` | CPU known (stale); GPUs complete; `pci:10de:2684:0` identity known, memory known, backend reported, qualification not_qualified; `pci:10de:2684:1` identity known, memory known, backend reported, qualification not_qualified; eligibility CPU stale_evidence, boinc:cuda: pci:10de:2684:0 stale_evidence, pci:10de:2684:1 stale_evidence; opt-in granted; budget not_set; refusals 0 |
| `E06P-003-GENERIC-SHARED-MEMORY` | negative_control | An integrated GPU reporting 16 GB of shared system memory: the dedicated memory limit is unknown, never 16 GB. | CPU 8C/16T; 1 GPU entry (source reports 1); as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs complete; `pci:8086:46a6:0` identity known, memory unknown:shared_system_memory_is_not_a_dedicated_limit, backend reported, qualification not_qualified; eligibility CPU capability_evidenced, fah:opencl: pci:8086:46a6:0 reported_not_qualified; opt-in absent; budget not_set; refusals 0 |
| `E06P-004-DISABLED-CONSENT` | negative_control | Consent disabled: participation says so, and eligibility is exactly as in the fresh profile (consent neither grants nor removes capability evidence); there is no work plan. | CPU 8C/16T; 2 GPU entries (source reports 2); qualification passed boinc:cuda; consent `disabled`; budget set; as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs complete; `pci:10de:2684:0` identity known, memory known, backend reported, qualification qualified; `pci:10de:2684:1` identity known, memory known, backend reported, qualification not_qualified; eligibility CPU capability_evidenced, boinc:cuda: pci:10de:2684:0 capability_evidenced, pci:10de:2684:1 reported_not_qualified; opt-in disabled; budget set; refusals 0 |
| `E06P-005-PARTIAL-MULTI-GPU` | negative_control | The source reports 3 GPUs but enumerates 2, one without a vendor/device tuple and with no memory: the enumeration is partial and nothing is collapsed or filled in. | CPU 8C/16T; 2 GPU entries (source reports 3); as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs partial; `pci:10de:2684:0` identity known, memory known, backend reported, qualification not_qualified; `enum:1` identity unknown, memory unknown:not_reported, backend reported, qualification not_qualified; eligibility CPU capability_evidenced, boinc:cuda: pci:10de:2684:0 reported_not_qualified; fah:opencl: enum:1 reported_not_qualified; opt-in absent; budget not_set; refusals 0 |
| `E06P-006-PLACEHOLDER-PROVENANCE-REFUSED` | negative_control | A GPU entry without a source record id gets the #443 placeholder "unknown-record" and is refused; the other GPU is kept and the enumeration is partial. | CPU 8C/16T; 2 GPU entries; as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs partial; `pci:10de:2684:0` identity known, memory known, backend reported, qualification not_qualified; eligibility CPU capability_evidenced, boinc:cuda: pci:10de:2684:0 reported_not_qualified; opt-in absent; budget not_set; refusals 1 |
| `E06P-007-UNSUPPORTED-BACKEND-NOT-QUALIFIABLE` | negative_control | A backend #443 does not support stays unknown; a qualification record for it matches no reported backend, is refused, and does not make it supported or eligible. | CPU 8C/16T; 1 GPU entry; qualification passed synthetic:metal; as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs complete; `pci:10de:2684:0` identity known, memory known, backend unknown, qualification not_applicable; eligibility CPU capability_evidenced; opt-in absent; budget not_set; refusals 1 |
| `E06P-008-NO-OBSERVATIONS` | negative_control | No CPU or GPU observation: everything is unknown; nothing is assumed. | as of `2026-06-16T12:00:00Z` | CPU unknown; GPUs unknown; eligibility CPU unknown; opt-in absent; budget not_set; refusals 0 |
| `E06P-009-QUALIFICATION-FAILED` | negative_control | A fresh failing runtime qualification: the backend is reported but its qualification failed. | CPU 8C/16T; 1 GPU entry; qualification failed boinc:cuda; as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs complete; `pci:10de:2684:0` identity known, memory known, backend reported, qualification failed; eligibility CPU capability_evidenced, boinc:cuda: pci:10de:2684:0 qualification_failed; opt-in absent; budget not_set; refusals 0 |
| `E06P-010-OTHER-DEVICE-OBSERVATION-REFUSED` | negative_control | A GPU observation for another device is refused, never added to this profile. | CPU 8C/16T; 1 GPU entry; as of `2026-06-16T12:00:00Z` | CPU known (fresh); GPUs unknown; eligibility CPU capability_evidenced; opt-in absent; budget not_set; refusals 1 |
| `E06P-012-CONTROL-REQUEST-LOGGED-NOT-RUN` | negative_control | The CPU scenario requests run_benchmarks: #440 logs and refuses it, nothing is admitted, and the CPU section stays unknown. | CPU 8C/16T requesting `['run_benchmarks']`; as of `2026-06-16T12:00:00Z` | CPU unknown; GPUs unknown; eligibility CPU unknown; opt-in absent; budget not_set; refusals 0; control log ['boinc:run_benchmarks'] |
| `E06P-014-DEDICATED-MEMORY-WITHOUT-UNIT` | negative_control | Dedicated memory reported without a unit: the limit is unknown, never a number without a unit. | 1 GPU entry; as of `2026-06-16T12:00:00Z` | CPU unknown; GPUs complete; `pci:10de:2684:0` identity known, memory unknown:unit_not_reported, backend reported, qualification not_qualified; eligibility CPU unknown, boinc:cuda: pci:10de:2684:0 reported_not_qualified; opt-in absent; budget not_set; refusals 0 |
| `E06P-013-CONSENT-WITHOUT-RECORD` | negative_control | Consent stated as granted with no source record is refused; consent is never taken without evidence. | consent `granted` (no record); as of `2026-06-16T12:00:00Z` | `ProfileRefused` raised; no profile |
| `E06P-011-INVALID-CONSENT-STATE` | negative_control | An unknown consent state is refused; consent is never guessed. | consent `maybe` (no record); as of `2026-06-16T12:00:00Z` | `ProfileRefused` raised; no profile |

## 5. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named case then changes:

| Removed rule | Case that changes |
|---|---|
| evidence goes stale | `E06P-002-STALE-OBSERVATIONS` |
| stale qualification does not qualify | `E06P-002-STALE-OBSERVATIONS` |
| shared memory is not a dedicated limit | `E06P-003-GENERIC-SHARED-MEMORY` |
| reported is not qualified | `E06P-001-FRESH-PROFILE-REPORTED-VS-QUALIFIED` |
| partial enumeration | `E06P-005-PARTIAL-MULTI-GPU` |
| the #442 provenance check (placeholders) | `E06P-006-PLACEHOLDER-PROVENANCE-REFUSED` |
| observations must be for this device | `E06P-010-OTHER-DEVICE-OBSERVATION-REFUSED` |
| a known memory limit needs a unit | `E06P-014-DEDICATED-MEMORY-WITHOUT-UNIT` |
| control logs are carried into the profile | `E06P-012-CONTROL-REQUEST-LOGGED-NOT-RUN` |
| an unsupported backend is not qualifiable | `E06P-007-UNSUPPORTED-BACKEND-NOT-QUALIFIABLE` |

Further tests check, over every case, that no scheduler or control call happens and there is no work plan; that consent and budget never change eligibility; that provenance is copied verbatim; that a known memory limit is always dedicated; and that evidence observed after `as_of` is labeled future, not stale.

## 6. Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/compute-capability-profiles/
```

## 7. Open items

- **Runtime qualification source.** No collector produces qualification observations yet; the shape here is a synthetic contract.
- **Staleness window.** 7 days is provisional, not measured.
- **CPU source.** CPU rows use the synthetic `uad_cpu_report_v1` shape (see #442's open items).
- **Budget semantics.** Budgets are carried verbatim and not validated; their units are for the later opt-in work.
- **Qualification identity.** Qualifications match a GPU by #443's `slot_key`, which includes the entry's position in the list. A qualification is therefore tied to list order, not hardware identity: two GPUs of the same model swap if the source reorders them. A stable per-GPU identity (such as a bus address) is needed before qualifications can be trusted across observations.
