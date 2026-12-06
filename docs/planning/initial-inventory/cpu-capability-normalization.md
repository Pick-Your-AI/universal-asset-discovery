# CPU Capability Normalization (`UAD-E06-WP03-T01`)

- **Issue:** [#442](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/442); subtask ST01 [#465](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/465)
- **Depends on:** #440, the [BOINC and Folding@home adapter integration](boinc-and-folding-home-adapter-integration.md)
- **Harness:** `tests/integration/compute/cpu-capability-normalization/`, with zero `__init__.py` and unique `e06_*` basenames
- **Fixture:** `tests/fixtures/uad/initial-inventory/cpu-capability-normalization.json` (synthetic only, zero secrets)

## 1. Purpose and rules

This stage normalizes the CPU fields of observations admitted by the #440 offline replay into typed units: architecture, sockets, physical cores, logical threads, reported instruction flags, and advertised and observed frequency.

Passive Phase 1 only: synthetic replay, no workload, credentials, live endpoints or execution claim. The #440 control traps stay empty (tested).

1. **Provenance is preserved verbatim.** Every admitted observation keeps its `device_uuid`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `adapter_version` and `schema_version`. An observation is refused, not normalized, when any of these is missing, or when it carries:
   - a placeholder that #440 writes for a missing field (`unknown-device`, `unknown-source`, `unknown-record`);
   - a device ID that is not a UUID;
   - a time that is not ISO-8601 UTC.

   Values are copied verbatim, never repaired.
2. **Topology is positive and bounded, or explicitly not.** Each count is a positive integer within its bound (sockets 64, physical cores 4096, logical threads 8192; provisional), or `unknown` (not reported), or `invalid` (zero, negative, not an integer, above the bound; the reported value is kept).
   - **Contradictory topology** keeps every reported value and lists the contradictions:
     - more cores than threads;
     - more than 8 threads per core;
     - more sockets than cores;
     - sockets × cores per socket ≠ cores.
   - **Topology status:** `complete`, `partial`, `unknown`, `contradictory` or `invalid`.
3. **Capabilities are `reported` or `unknown`.**
   - A capability is reported only when the source's flag list contains one of its spellings (for example NEON as `neon` or `asimd`).
   - Absence from a list, or from a partial list (`flags_partial`), leaves it `unknown`, never absent.
   - **Nothing is inferred from the model name or the architecture alone:** not SSE2 from x86_64, not NEON from aarch64, not AVX-512 from a model string.
   - **Flag-list status:** `listed`, `partial`, `not_reported` or `invalid`.
4. **Advertised and observed frequency are separate.** Each is an integer in Hz converted from an explicit unit (Hz, kHz, MHz, GHz), or `unknown`.
   - A value without a unit, with an unsupported unit, or outside 1 MHz to 10 GHz is `invalid`; the unit is never guessed.
   - One frequency is never copied into the other.
5. **Architecture comes only from an architecture field:** for example `amd64` → `x86_64`, `arm64` → `aarch64`. It is never taken from a vendor or model string, and an unrecognized value is `unknown`, with the raw value kept.
6. **Vendor and model** are carried verbatim and never used to decide anything.

## 2. Input contract

A #440 replay scenario `{device_uuid, source_id, source_record_id, observed_at, ingested_at, ops, payload}`:
- the scenario is replayed through the real #440 `IntegratedReplay`;
- every admitted (`status: ok`) observation is normalized with `normalize_observation(observation, payload_format)`.

**The payload format comes from the source, not the caller.** It is set by the adapter and read operation that produced the observation, in a declared table:
- `boinc` + `get_host_info` → `boinc_host_info`;
- `foldingathome` + `read_info` → `uad_cpu_report_v1`.

Any other pair is refused. A scenario's optional `payload_format` must equal the table's value, or the observation is refused.

| `payload_format` | Payload fields |
|---|---|
| `uad_cpu_report_v1` (synthetic shape until the F@H read surface is verified) | `architecture`, `vendor`, `model`, `sockets`, `physical_cores`, `cores_per_socket`, `logical_threads`, `flags` (a list or a space-separated string), `flags_partial`, `advertised_frequency {value, unit}`, `observed_frequency {value, unit}` |
| `boinc_host_info` | `p_vendor`, `p_model`, `p_ncpus`, `p_features` (a space-separated flag list). `p_ncpus` is mapped to logical threads **as the client reports it**; it is not asserted to be the hardware thread count (see Open items). BOINC host info states no architecture, sockets, physical cores or clocks, so those stay `unknown` |

## 3. Output contract

`replay_and_normalize(scenario)` returns `{records, refusals, outbound_log, control_log}`. Each record has these fields:

| Field | Shape |
|---|---|
| `normalizer_version`, `schema_version` | `1.0.0` |
| `provenance` | the seven #440 provenance fields, verbatim |
| `payload_format` | as given |
| `architecture` | `{status (reported, unknown), value, reported}` |
| `vendor`, `model` | verbatim |
| `topology` | `{status, sockets, physical_cores, logical_threads, cores_per_socket, contradictions}`; each count is `{status (reported, unknown, invalid), value, reason, reported}` |
| `instructions` | `{status, reported_flags, capabilities {sse2, sse4_2, avx, avx2, avx512f, fma, aes, neon, sve, sve2: reported or unknown}, unparsed_flags}` |
| `frequency` | `{advertised, observed}`, each `{status (reported, unknown, invalid), hz, reason, reported}` |

## 4. Cases

The expected results were written by hand from sections 1 to 3, and every case passes. In the table, topology is shown as sockets/cores/threads, `None` means not reported or not valid, and the capabilities shown are sse2, avx2, avx512f and neon.

| Case | Kind | Description | Input | Expected |
|---|---|---|---|---|
| `E06-CPU-001-INTEL-8C16T-FULL` | positive | Intel x86_64, 1 socket, 8 cores, 16 threads, a full flag list, advertised 3.6 GHz and observed frequency given in kHz. | architecture `x86_64`; vendor `GenuineIntel`; sockets `1`; cores_per_socket `8`; physical_cores `8`; logical_threads `16`; flags `fpu sse sse2 sse4_2 avx avx2 fma aes`; advertised `3.6 GHz`; observed `4200000 kHz` | arch `x86_64`; topology **complete** (1/8/16); flags listed, reported ['sse2', 'avx2']; advertised `3600000000`; observed `4200000000` |
| `E06-CPU-002-AMD-8C16T-PARTIAL-FLAGS` | positive | AMD amd64 (normalized to x86_64), 8 cores, 16 threads, a partial flag list: unlisted flags stay unknown, never absent. | architecture `amd64`; vendor `AuthenticAMD`; sockets `1`; physical_cores `8`; logical_threads `16`; flags `sse2 avx2` (partial); advertised `3800 MHz` | arch `x86_64`; topology **complete** (1/8/16); flags partial, reported ['sse2', 'avx2']; advertised `3800000000`; observed `None` |
| `E06-CPU-003-ARM-8C8T-ASIMD-KHZ` | positive | ARM aarch64, 8 cores, 8 threads; 'asimd' reports NEON; observed frequency in kHz; no advertised frequency (unknown). | architecture `aarch64`; vendor `Synthetic ARM Ltd`; sockets `1`; physical_cores `8`; logical_threads `8`; flags `fp asimd aes`; observed `2000000 kHz` | arch `aarch64`; topology **complete** (1/8/8); flags listed, reported ['neon']; advertised `None`; observed `2000000000` |
| `E06-CPU-004-ARM-NO-FLAGS-NOTHING-INFERRED` | negative_control | aarch64 with no flag list: NEON stays unknown (not inferred from the architecture). | architecture `arm64`; sockets `1`; physical_cores `4`; logical_threads `4` | arch `aarch64`; topology **complete** (1/4/4); flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-005-X86-NO-FLAGS-NOTHING-INFERRED` | negative_control | x86_64 with a model string naming AVX-512 and no flag list: no capability is reported (not even SSE2). | architecture `x86_64`; physical_cores `8`; logical_threads `16` | arch `x86_64`; topology **partial** (None/8/16); flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-006-CONTRADICTORY-CORES-THREADS` | negative_control | AMD row with 16 cores but 8 threads: the topology is contradictory and every reported value is kept. | architecture `x86_64`; vendor `AuthenticAMD`; sockets `1`; physical_cores `16`; logical_threads `8` | arch `x86_64`; topology **contradictory** (1/16/8) ['more_cores_than_threads']; flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-007-CONTRADICTORY-SOCKETS` | negative_control | Intel row with 2 sockets x 4 cores per socket but 16 cores: contradictory. | architecture `x86_64`; vendor `GenuineIntel`; sockets `2`; cores_per_socket `4`; physical_cores `16`; logical_threads `32` | arch `x86_64`; topology **contradictory** (2/16/32) ['sockets_times_cores_per_socket_not_cores']; flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-008-INVALID-TOPOLOGY` | negative_control | Zero cores and a non-integer thread count: the topology is invalid, never coerced. | architecture `x86_64`; sockets `1`; physical_cores `0`; logical_threads `16` | arch `x86_64`; topology **invalid** (1/None/None); flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-009-UNBOUNDED-TOPOLOGY` | negative_control | A thread count above the bound is invalid. | architecture `x86_64`; sockets `1`; physical_cores `8`; logical_threads `100000` | arch `x86_64`; topology **invalid** (1/8/None); flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-010-FREQUENCY-UNIT-REQUIRED` | negative_control | A frequency without a unit, or out of range, is invalid; the unit is never guessed. | architecture `x86_64`; physical_cores `8`; logical_threads `16`; advertised `3600 (no unit)`; observed `3600 Hz` | arch `x86_64`; topology **partial** (None/8/16); flags not_reported, reported none; advertised `invalid:unit_required`; observed `invalid:out_of_range` |
| `E06-CPU-011-BOINC-HOST-INFO` | positive | BOINC host info via the #440 replay: logical CPUs and features are reported; architecture, sockets, cores and clocks are unknown (not inferred from the model). | p_vendor `GenuineIntel`; p_ncpus `16`; p_features `fpu sse2 avx2`; ops `['get_host_info']` | arch `None`; topology **partial** (None/None/16); flags listed, reported ['sse2', 'avx2']; advertised `None`; observed `None` |
| `E06-CPU-012-UNKNOWN-ARCHITECTURE` | negative_control | An unrecognized architecture string stays unknown with the raw value kept. | architecture `synthetic-isa-9`; physical_cores `2`; logical_threads `2` | arch `None`; topology **partial** (None/2/2); flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-014-ARM-CONTRADICTORY-THREADS-PER-CORE` | negative_control | ARM row with 8 cores but 128 threads (more than 8 per core): contradictory. | architecture `aarch64`; vendor `Synthetic ARM Ltd`; sockets `1`; physical_cores `8`; logical_threads `128` | arch `aarch64`; topology **contradictory** (1/8/128) ['more_than_8_threads_per_core']; flags not_reported, reported none; advertised `None`; observed `None` |
| `E06-CPU-015-MISSING-DEVICE-UUID-REFUSED` | negative_control | No device UUID: #440 admits the observation with a placeholder, and normalization refuses it. | architecture `x86_64`; physical_cores `8`; logical_threads `16`; no `device_uuid` | no record; 1 refusal(s) |
| `E06-CPU-016-MISSING-SOURCE-RECORD-REFUSED` | negative_control | No source record id: refused, never normalized under the #440 placeholder. | architecture `x86_64`; physical_cores `8`; logical_threads `16`; no `source_record_id` | no record; 1 refusal(s) |
| `E06-CPU-017-FORMAT-NOT-FOR-SOURCE-REFUSED` | negative_control | A BOINC host-info observation declared as the report shape: the format comes from the source, so it is refused. | p_ncpus `16`; p_features `sse2`; ops `['get_host_info']`; declared format `uad_cpu_report_v1` | no record; 1 refusal(s) |
| `E06-CPU-018-MALFORMED-DEVICE-UUID-REFUSED` | negative_control | A device id that is not a UUID is refused; it is never normalized or repaired. | architecture `x86_64`; physical_cores `8`; logical_threads `16`; device_uuid `synthetic-device-18` | no record; 1 refusal(s) |
| `E06-CPU-013-NOT-ADMITTED-NOT-NORMALIZED` | negative_control | A control trap requested instead of a read admits nothing, so nothing is normalized and the control log records the trap. | architecture `x86_64`; ops `['run_benchmarks']` | no record; 0 refusal(s); control log ['boinc:run_benchmarks'] |

## 5. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named case then changes:

| Removed rule | Case that changes |
|---|---|
| cores ≤ threads | `E06-CPU-006-CONTRADICTORY-CORES-THREADS` |
| sockets × cores per socket = cores | `E06-CPU-007-CONTRADICTORY-SOCKETS` |
| positive counts | `E06-CPU-008-INVALID-TOPOLOGY` |
| the topology bound | `E06-CPU-009-UNBOUNDED-TOPOLOGY` |
| a unit is required (guessing MHz instead) | `E06-CPU-010-FREQUENCY-UNIT-REQUIRED` |
| `asimd` as a NEON spelling | `E06-CPU-003-ARM-8C8T-ASIMD-KHZ` |
| no inference without a flag list | `E06-CPU-004-ARM-NO-FLAGS-NOTHING-INFERRED` |
| the kHz factor | `E06-CPU-001-INTEL-8C16T-FULL` |
| the device UUID check | `E06-CPU-018-MALFORMED-DEVICE-UUID-REFUSED` |
| refusing #440 placeholders | `E06-CPU-016-MISSING-SOURCE-RECORD-REFUSED` |
| the format coming from the source | `E06-CPU-017-FORMAT-NOT-FOR-SOURCE-REFUSED` |

## 6. Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/cpu-capability-normalization/
```

## 7. Open items

- **Other sources.** Map Folding@home `info` fields and other collectors to `uad_cpu_report_v1` once their read surfaces are verified. Here, F@H rows carry the report shape as a synthetic payload.
- **Heterogeneous cores.** Performance and efficiency core counts are not separate fields. Their total threads still fall within the bounds above.
- **Measured bounds.** The topology and frequency bounds are provisional.
- **`p_ncpus` semantics.** A BOINC client-side CPU-count setting may affect what it reports. That was not verified against the pinned BOINC source here, so the value is recorded as reported.
- **Model-string frequencies.** Frequencies written inside model strings (such as "@ 3.60GHz") are deliberately not parsed; a model string never decides a field.
