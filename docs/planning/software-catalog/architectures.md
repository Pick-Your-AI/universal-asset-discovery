# Software Architectures Specification (`UAD-E10-WP07-T01`)

- **Issue**: `#716` (`UAD-E10-WP07-T01`), Parent `#695` (`UAD-E10-WP07`), Subtask `#737` (`UAD-E10-WP07-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/software-catalog/architectures/schema.v1.json`](../../../schemas/software-catalog/architectures/schema.v1.json)
- **Taxonomy & Normalizer**: [`schemas/software-catalog/architectures/arch_catalog.py`](../../../schemas/software-catalog/architectures/arch_catalog.py)
- **Validator Implementation**: [`schemas/software-catalog/architectures/arch_validator.py`](../../../schemas/software-catalog/architectures/arch_validator.py)
- **Fixture**: [`tests/fixtures/uad/software-catalog/architectures.json`](../../../tests/fixtures/uad/software-catalog/architectures.json)

## Core Invariants

1. **Collection Boundary (`software_catalog` only)**: stores canonical architecture identities, alias sets, ABI notes and licensing/provenance claims. Device installations (`installed_at`, `installation_id`), `device_id`/`device_uuid`, `tenant_id`, `user_id`, host/MAC keys and raw observation payloads are rejected with `forbidden_installation_or_tenant_data`; any key whose name contains `serial` or `install` is refused at any depth.
2. **Conservative Alias Resolution**: aliases resolve only through the pinned table, per stated ecosystem. `amd64` resolves to `x86_64` (deb label `amd64`, rpm label `x86_64`); `aarch64` and `arm64ec` resolve to `arm64`; `armv7l`/`armv7h`/`armhf` resolve to `armhf`. arm64 and armhf stay distinct in identity and compatibility — 64-bit ARM never collapses into 32-bit armhf.
3. **Null Is Not Universal**: absent, empty or non-string input normalizes to `unknown`. Only explicit `universal`/`universal2`/`fat`/`multiarch` labels, or a build with several distinct member architectures, resolve to `universal`.
4. **Multi-Arch Builds vs Unknown**: `normalize_build_architectures` takes a member list (e.g. multi-arch OCI metadata). Zero members -> `unknown`; one distinct canonical id -> that architecture; several distinct ids -> `universal` with normalized `member_archs`. Alias duplicates (e.g. `amd64` + `x86_64`) collapse to one canonical id and never fabricate a universal build.
5. **Opaque Without Coercion**: unmapped labels (`mipsel`, custom ABIs) stay `opaque` with the raw string preserved; compatibility against an opaque label reports `opaque` instead of guessing. Opaque labels cannot register as canonical catalog entries (`non_canonical_architecture`).
6. **Decision 5A Rights-Cleared Provenance**: registered entries require evidence items (`kind`, `source`, `rights`, `terms`, `retrieved_at`) with `rights` `cleared` (explicit terms) or `synthetic`; `not_cleared` and `unknown` are rejected.
7. **Epistemic Claim Separation**: claims keep explicit `claim_origin` (`submitted`, `observed`, `inferred`) with `source_id` and `recorded_at`.

## Taxonomy

| canonical_id | family | bits | aliases (conservative) |
| --- | --- | --- | --- |
| `x86_64` | x86 | 64 | `amd64`, `x86-64`, `x64` |
| `x86_32` | x86 | 32 | `i386`, `i686`, `i586`, `x86`, `ia32` |
| `arm64` | arm | 64 | `aarch64`, `arm64ec` (ABI note: windows_arm_emulation_compatible) |
| `armhf` | arm | 32 | `armv7l`, `armv7h`, `armhf`, `arm32`, `arm` |
| `riscv64` | riscv | 64 | `riscv64gc`, `rv64gc` |
| `ppc64le` | powerpc | 64 | `powerpc64le` |
| `s390x` | s390x | 64 | — |
| `universal` | — | — | `universal2`, `fat`, `multiarch`, `multi-arch` |
| `noarch` | — | — | `any`, `all`, `none` |
| `unknown` | — | — | absent / empty input (explicit state) |
| `opaque` | — | — | any unmapped label (raw preserved) |

Ecosystem-native labels are recorded separately (`ecosystem_label`), e.g. deb `amd64`, rpm `i686`/`aarch64`/`armv7hl`, OCI `amd64`/`arm64`.

## Input Contract

`ArchitectureCatalogStore.apply(operation)` accepts operations targeting `target_collection: "software_catalog"`:

- `normalize_architecture`: `{architecture, ecosystem?}` — one raw label to a canonical resolution.
- `normalize_build_architectures`: `{members[], ecosystem?}` — a build member list to a canonical build resolution.
- `compare_architectures`: `{left, right}` — compatibility through canonical ids.
- `register_architecture`: `{architecture, ecosystem?, evidence[], claims[]}` — store a canonical entry with provenance.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "software_catalog", record: ...}` carrying `architecture_resolution`, `build_architectures`, `compatibility` or `architecture` (conforms to `schema.v1.json`).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `ARC-001` / `ARC-002` | `amd64` under deb / `x86_64` under rpm | `accepted` / `ok` | Ecosystem-aware alias resolution with native labels. |
| `ARC-003` / `ARC-004` | `aarch64` / `arm64` | `accepted` / `ok` | arm64 exact and alias. |
| `ARC-005` / `ARC-006` | `armv7l` / `armv7h` | `accepted` / `ok` | armhf 32-bit distinct from arm64. |
| `ARC-007-WINDOWS-ARM-EMULATION` | `arm64ec` | `accepted` / `ok` | Windows ARM emulation report maps to arm64 with ABI note. |
| `ARC-008` / `ARC-009` | `universal2` / `fat` | `accepted` / `ok` | Universal/fat binaries explicit. |
| `ARC-010` / `ARC-011` | `any` / `all` (deb) | `accepted` / `ok` | noarch/any explicit. |
| `ARC-012` / `ARC-013` | `riscv64` / `riscv64gc` | `accepted` / `ok` | riscv64 exact and alias. |
| `ARC-014-UNMAPPED-LABEL-OPAQUE` | `mipsel` | `accepted` / `ok` | Opaque, raw preserved, no coercion. |
| `ARC-015-NULL-NOT-UNIVERSAL` | empty input | `accepted` / `ok` | Unknown, never universal. |
| `ARC-016-MULTIARCH-OCI` | `["amd64","arm64"]` | `accepted` / `ok` | Multi-arch OCI metadata -> universal with members. |
| `ARC-017` / `ARC-018` | single member / alias duplicates | `accepted` / `ok` | One canonical id never fabricates universal. |
| `ARC-019`..`ARC-025` | compatibility pairs | `accepted` / `ok` | identical/alias/universal_contains/noarch/distinct/opaque relations. |
| `ARC-026`..`ARC-028` | register x86_64 / arm64 alias / armhf | `accepted` / `ok` | Stable canonical entries; armhf distinct from arm64. |
| `ARC-029-REGISTER-OPAQUE-REFUSED` | register `mipsel` | `refused` / `non_canonical_architecture` | Opaque never becomes canonical. |
| `ARC-030` / `ARC-031` | tenant/install/serial keys, nested `installed_count` | `refused` / `forbidden_installation_or_tenant_data` | Negative controls at any depth. |
| `ARC-032` / `ARC-033` | `not_cleared` / cleared without terms | `refused` | Decision 5A rights gate. |
| `ARC-034-CLAIMS-ORIGINS` | submitted + observed claims | `accepted` / `ok` | Epistemic claim separation. |
