# Software Dependencies (`UAD-E10-WP11-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/software-catalog/dependencies/`](../../../schemas/software-catalog/dependencies/).

Issue [#720](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/720). Depends on versions ([#714](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/714), forbidden-key rule) and package identifiers ([#718](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/718), package URL parser). The integrated catalog consumes the approved identity and ingest contracts in Phase 3; this contract does not link graphs across builds.

## 1. Purpose

Capture dependency edges per release build with kind, optionality, platform
condition, source and substitution semantics, without fetching or executing
dependency packages. software_catalog stores package and release claims, never
device installations.

## 2. Input contract

`SoftwareDependenciesStore.apply(operation)`:

| Operation | Fields |
| --- | --- |
| `record_dependencies` | `build_id` (UUID), `claim_origin` (`submitted` \| `observed` \| `inferred`), `source {source_id, source_type, recorded_at}`, and either `lockfile_format` + `lockfile` (supported: `npm-package-lock-v3`) or `edges[]` |
| `traverse` | `build_id`, `max_depth` (1..64), `max_nodes` (1..10 000), `kinds` (default `["runtime"]`), optional `platform {os, cpu}`, optional `claim_origins` |

An edge draft: `from_node` (`root` or a node of the same graph), `target` (`{purl}` without version, qualifiers or subpath, validated by #718; or `{service}` for `kind: service`), `version_constraint`, `resolved_version`, `kind`, `optional`, `platform_condition {os, cpu}` (npm-style, `!` excludes), `substitution`, `locator`.

## 3. Output shape

Stored record (`software-dependencies.schema.json`): `{contract_version, collection, edge}` with `edge_id` (UUIDv5 over build, from node, target node, kind, claim origin and source id), `build_id`, `from_node`, `target_node`, `target`, `version_constraint`, `resolved_version`, `version_evidence` (`present` \| `missing`), `kind`, `optional`, `platform_condition {os_include, os_exclude, cpu_include, cpu_exclude}` or null, `substitution`, `claim_origin`, `source {source_id, source_type, lockfile_format, recorded_at, locator}`.

`record_dependencies` returns `{disposition, reason, edge_ids, missing_version_evidence}`. `traverse` returns `{disposition, reason, claim_origin: "inferred", required, conditional, optional, excluded_by_platform, unresolved, cycles, truncated}`. Refusals return `{disposition: "refused", reason}`.

## 4. Semantics

- **Kinds and optionality:** `optional: true`, `peer` and `service` edges never make a node required; their targets appear under `optional`. Kinds outside `kinds` are not followed (peer and service are always reported as optional).
- **Platform condition:** without a `platform`, nodes reached only through conditioned edges are `conditional`; with one, non-matching edges are not followed and their targets are listed in `excluded_by_platform`.
- **Version evidence:** a version comes only from a lockfile entry or a submission. A missing one gives `version_evidence: "missing"`, an unversioned node key and an entry in `unresolved`; nothing is inferred from the constraint.
- **Substitution:** npm `npm:` aliases → `alias` (target is the real package, `declared_name` kept); npm `overrides` → `override` (`declared_constraint` kept); submitted `replace` names the `replaced_purl` (Go-style).
- **Claim origins:** the same edge from two origins is two records; they are never merged or upgraded. Traversal can be limited to origins.
- **Bounded traversal:** breadth-first per class with `max_depth` and `max_nodes`; truncation is reported (`max_depth`, `max_nodes`). Cycles are strongly connected components (iterative Tarjan), including self-loops.
- **No fetching or execution:** lockfiles are read as data; `resolved` URLs and integrity strings are never read or followed.
- **Fail closed:** forbidden keys at any depth (#714 rule), another collection, invalid build id, claim origin, source, kind, target, platform condition or substitution, an unsupported lockfile format, a duplicate edge and an unknown build are refused. A submission is atomic: one invalid edge stores nothing.

## 5. Fixture cases (`tests/fixtures/uad/software-catalog/dependencies.json`)

| Case | Evidence or disposition |
| --- | --- |
| `lockfile_cycle_optional_platform_missing_version` | 10 edges from a synthetic npm lockfile v3; cycle `alpha ↔ beta`; `darwin-watcher` optional (and excluded on linux); `linux-probe` conditional, required on linux, excluded on darwin; optional peer `peer-ui` and `delta` without version evidence → `unresolved`; alias and override recorded; dev dependency only with `kinds: [runtime, dev]` |
| `bounded_traversal` | `max_depth: 1` truncates; `max_depth: 3` reaches all; `max_nodes: 2` truncates; 0, 65 and `true` refused |
| `claim_origins_distinct_service_and_replace` | submitted and observed claims of one edge kept as two records; `service:postgresql` optional and unresolved, never required; `replace` substitution; build kind only when asked |
| `refusals_fail_closed` | `installed_on`, `tenant_id`, `unit_serial` and npm `hasInstallScript` refused; wrong collection; versioned or invalid target; service kind mismatch; unsupported lockfile; partly invalid submission stores nothing; duplicate; unknown build |

## 6. Decisions for review

1. The shared #714 rule refuses any key containing `install`, so npm lockfiles with `hasInstallScript` are refused. Allowing that one key needs a change to the shared rule.
2. One lockfile format (npm v3) is supported; others are refused until specified.
3. Graphs are per build; linking a target node to a catalogued build is Phase 3.

All verification is synthetic. These tests do not show policy or legal compliance.
