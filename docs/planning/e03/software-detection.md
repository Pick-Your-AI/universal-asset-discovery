# E03-WP06: Software Capability Detection

Contract for `UAD-E03-WP06-T01` ([#302](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/302)). A passive source adapter fixture for package, platform and installation occurrences. The adapter reads only authorized app/package inventory and scope, collapses duplicate entries, reports side-by-side versions with their public install roots, and never lists private user paths. The absent API returns an empty result instead of an error, and inaccessible sources and aliases are never confused with removal.

> **Path note:** the deliverable path `packages/agent-runtime/software-capability-detection/` holds a pointer README only — hyphenated directories under `packages/` must not contain Python modules. The real stdlib package is `packages/uad_software_capability_detection/` (`software_capability_detection.py`, `tests/`, `README.md`).

## 1. Input contract

`Occurrence{package, version, platform, source_namespace, install_root, architecture}` — `install_root` may be absent. `ingest` fails closed on empty fields, unauthorized `source_namespace` (`unauthorized_source:<ns>`), and non-string roots.

## 2. Adapter semantics

- **Authorized reads only**: `AUTHORIZED_SOURCES` is the published allowlist; aliases registered via `add_alias(alias, canonical)` resolve to a canonical authorized source (canonical must be authorized). Alias sightings are never removal.
- **Private path redaction**: `is_private_user_path` covers `/Users/`, `/home/`, `~/`, `/private/`, `C:\Users\`, `\Users\`; matching roots are redacted to `None` on ingest and never appear in results or documents.
- **`detect(package, platform)`** returns `DetectionResult`: sorted unique `installed_versions` (duplicates collapsed), `side_by_side` pairs `(version, public root)` only when multiple distinct pairs exist, raw `occurrence_count` including duplicates, contributing `source_namespaces` and `sources_inaccessible`.
- **Absent API**: detecting an unknown package returns an empty result — not an error, and no removal is inferred.
- **Inaccessible sources**: `mark_source_inaccessible` / `source_status` keep occurrences intact; absence from an inaccessible source never implies removal.

## 3. Fixture cases (`tests/fixtures/planning/e03/software-detection.json`)

| Case | Disposition |
| --- | --- |
| `sd-01-basic-package` | one occurrence → one version, count 1, no side-by-side |
| `sd-02-duplicate-entries` | three identical entries → one version, count 3 |
| `sd-03-side-by-side-versions` | 1.0.0 + 2.0.0 with distinct public roots → both versions, two side-by-side pairs |
| `sd-04-absent-api` | unknown package → empty result, no error |
| `sd-05-private-user-paths-redacted` | `/Users/alice/...` redacted to null in side-by-side; document contains no private path |
| `sd-06-unauthorized-source` | `rogue-scanner` refused |
| `sd-07-inaccessible-source-not-removal` | source marked inaccessible; occurrences persist; status `inaccessible` |
| `sd-08-alias-resolves-to-canonical` | `legacy-scanner` alias → `synthetic-app-inventory`, counted under canonical |

## 4. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_software_capability_detection/
```

Runs the full table-driven suite offline on synthetic data only.
