# Computational Capability Requirements (UAD-E01-WP06-T01, #186)

Distinguish advertised ISA/backend support, OS/driver visibility, operational capacity and active benchmarking; no launch happens in discovery. This document is machine-checked by `test_e01_compute_requirements.py`.

<!-- compute-manifest
isa-support|advertised instruction set and backend support|positive, negative, unknown|source listing of supported architectures and backends|valid when the source lists the flag explicitly
os-driver-visibility|operating system and driver visibility of compute units|positive, unknown|driver version, state and evidence timestamp|valid only with fresh evidence; stale driver state is unknown
operational-capacity|measured or stated capacity (cores, memory, clocks)|positive, negative, unknown|capacity evidence reference|valid when the metric and unit are recorded
active-benchmarking|benchmarks launched by discovery|negative|no benchmark evidence exists|not applicable; discovery never launches benchmarks
-->

## Capability vocabulary

| Capability | Definition | Allowed states | Evidence reference | Metric validity |
| --- | --- | --- | --- | --- |
| isa-support | advertised instruction set and backend support | positive, negative, unknown | source listing of supported architectures and backends | valid when the source lists the flag explicitly |
| os-driver-visibility | operating system and driver visibility of compute units | positive, unknown | driver version, state and evidence timestamp | valid only with fresh evidence; stale driver state is unknown |
| operational-capacity | measured or stated capacity (cores, memory, clocks) | positive, negative, unknown | capacity evidence reference | valid when the metric and unit are recorded |
| active-benchmarking | benchmarks launched by discovery | negative | no benchmark evidence exists | not applicable; discovery never launches benchmarks |

## Gates

1. Each capability carries a state from positive, negative and unknown, an evidence reference and a metric validity.
2. A stale driver state (driver version behind the visible latest, or evidence older than the freshness window) classifies as unknown, never positive.
3. CPU flags absent from the referenced source classify as flags-absent-from-source (unknown), never positive.
4. An unsupported backend classifies as unsupported-backend (negative for that backend), distinct from no capability.
5. Discovery never launches benchmarks: active-benchmarking stays negative and launch operations refuse.
