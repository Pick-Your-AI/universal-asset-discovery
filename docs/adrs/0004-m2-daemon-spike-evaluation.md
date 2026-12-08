# ADR 0004 — M2+ Endpoint Collector Daemon Spike Evaluation

Status: Proposed spike evaluation (pending F3 native host qualification and maintainer 1A-6A sign-offs)

- **Grounding:** [ADR 0001](0001-separate-collections.md), [ADR 0002](0002-passive-source-contract.md), [ADR 0003](0003-open-decisions.md), [Alpha release gate](../release/alpha.md), [Reproducible SBOM specification](../security/sbom.md)
- **Implementation:** `daemon/` (`go.mod` `go 1.22` standard library only), `daemon/scripts/repro_build_and_sbom.py`, `tests/contracts/test_m2_daemon_spike_conformance.py`, `.github/workflows/daemon-spike.yml`

## 1. Context

[ADR 0003](0003-open-decisions.md) locked Python `3.12+` for the M0–M1 control plane, ingestion service, API, and reference contract SDK (`packages/uad_runtime`), while leaving the M2+ endpoint collector daemon runtime language (`Go` vs `Rust`) explicitly open behind a measurable decision trigger:

1. Implement a passive-only Go prototype honoring `packages/uad_runtime` manifest, permission guard, output envelope v1, and bounded batch ingestion contracts.
2. Prove conformance against the shared Python contract vectors across a compiled daemon binary.
3. Verify deterministic cross-builds (`linux/amd64`, `darwin/arm64`, `windows/amd64`) with a pinned SPDX 2.3 SBOM (`uad-sbom-spdx-2.3-v1`).
4. Keep Rust as a conditional escalation path only if measured runtime footprint or native OS/MDM FFI requirements fail acceptance thresholds.

## 2. Spike Architecture & Measured Contract Boundaries

The Phase D PR 1 Go spike (`daemon/cmd/uad-collector` + `daemon/internal/runtime`) uses pure Go `1.22` standard library only with zero external `require` dependencies in `daemon/go.mod`:

- **Manifest & Isolation (`manifest.go`, `validate-manifest`):** Enforces `adapter_kind == "passive_discovery"`, `target_collections == ["user_data"]`, `network_egress in {"local_loopback_only", "deny_except_control_plane"}`, `declared_unknowns == true`, and resource budget ceilings (`max_cpu_percent <= 25`, `max_memory_mb <= 512`, `max_execution_seconds <= 120`, `max_payload_bytes in [1024, 10485760]`), rejecting forbidden permissions and path traversal.
- **Deny-by-Default Action Guard (`guard.go`, `authorize-action`):** Enforces `PASSIVE_ACTION_PERMISSIONS`, blocks mutating/workload operations (`fold`, `pause`, `finish`, `run_benchmarks`, `project_attach`, `workload_started`), enforces loopback egress when `local_loopback_only` is configured, and permanently rejects legacy Folding@home v7 TCP port `36330`.
- **Three-Collection & Envelope v1 Validation (`validator.go`, `validate-output`):** Enforces `target_collection == "user_data"`, `compute_opt_in == false`, strict v1 envelope fields, and recursive scanning against forbidden control keys.
- **Bounded Batch Gate (`batch.go`, `check-batch`):** Enforces `MAX_BATCH_BYTES = 1_048_576`, `MAX_RECORDS = 500`, `batch_version == "1.0.0"`, `compute_opt_in == false`, and zero forbidden control keys (`workload_started`, `project_attach`, `attach_project`, `benchmark`, `run_benchmarks`, `workload_control`, `control`).
- **500-Observation Burst Benchmark (`benchmark.go`, `benchmark --count 500`):** Exercises manifest validation, action guarding, 500-observation normalization/validation, and batch checking, asserting `cpu_percent <= 25.0`, `peak_rss_mb <= 512.0`, and `elapsed_seconds <= 120.0`.
- **Deterministic Cross-Build & SPDX 2.3 SBOM (`daemon/scripts/repro_build_and_sbom.py`):** Produces `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `SOURCE_DATE_EPOCH`-pinned builds across `linux/amd64`, `darwin/arm64`, and `windows/amd64`, asserts Build 1 SHA-256 == Build 2 SHA-256 per target, and emits a canonical `uad-sbom-spdx-2.3-v1` SBOM with zero `user_data` identifiers.

## 3. Acceptance Thresholds & Conditional Rust Escalation Criteria

| Criterion | Acceptance Threshold (Go Spike) | Rust Escalation Trigger |
| --- | --- | --- |
| Conformance parity | 100% pass on shared Python/Go positive + negative vectors | Any unresolvable semantic divergence |
| Burst CPU utilization | `cpu_percent <= 25.0` over 500-observation burst | Measured `cpu_percent > 25.0` under F3 endpoint polling |
| Peak memory footprint | `peak_rss_mb <= 512.0` (target steady-state well under ceiling) | Measured RSS exceeds `512 MB` or fails constrained embedded targets |
| Burst execution window | `elapsed_seconds <= 120.0` | Execution latency breaches 120s window |
| Reproducible builds & SBOM | Dual-build byte-identity across all 3 targets + valid SPDX 2.3 SBOM | Non-reproducible toolchain behavior blocking signed release |
| Native OS / MDM FFI | Pure-Go / subprocess read-only adapters succeed in F3 | macOS TCC/EndpointSecurity or Windows WMI/COM bindings fail without native FFI |

Rust will be prototyped **only** if one or more Rust escalation triggers above occur during F3 isolated host qualification.

## 4. Open Blockers & Approval State

This ADR remains in **Proposed** status until the following gates are resolved with recorded human evidence:

- **`BLK-ALPHA-02`:** Native F3 isolated host qualification deferred (`linux-x86_64`, `macos-apple-silicon`, `windows-x86_64` host receipts remain `missing` / `not_run` until isolated F3 hardware runs execute).
- **`BLK-ALPHA-04`:** M2+ endpoint collector runtime decision and signed compiled binary SBOM promotion across all release platforms remain open pending maintainer review of CI + F3 evidence.
- **`BLK-ALPHA-05`:** Per-build upstream redistribution compliance review remains open for BOINC (`GPLv3`/`LGPLv3`), Folding@home Bastet (`GPLv3`), CBang (`LGPLv2.1`), Fleet (`MIT`/`CC-BY-SA-4.0`/`ee/`), and osquery (`Apache-2.0 or GPL-2.0-only`) prior to any external binary distribution.
- **Maintainer Sign-Offs & Operational Gate:** Maintainer `1A–6A` confirmations in [ADR 0003](0003-open-decisions.md) remain pending, and `operational_approval_granted: false` remains enforced across Alpha and this spike.
