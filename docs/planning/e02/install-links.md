# E02 planning: software installation relationships (#249, UAD-E02-WP09-T01)

Dependencies: [#237](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/237) (user data model), [#241](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/241) (software catalog model), [#243](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/243) (device identity); all merged on `main`. Uses #278 (catalog identity resolution), also merged. Deliverable: [`docs/data-model/software-installation-relationships/`](../../data-model/software-installation-relationships/README.md).

## Scope

Multiple install instances per device linked to software catalog entries, preserving source match, platform and dates, with evidence-driven lifecycle. Out of scope: tables (the per-sighting `software_installations` table already exists), cross-source deduplication of instances, license compliance.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Unknown package identity | scenario `unknown-package-identity-kept-as-claim` (source-local key, catalog id `null`; missing identity and invented catalog ids refused) |
| Uninstall evidence | scenarios `explicit-uninstall-then-reinstall` (`uninstall_event`), `inaccessible-source-is-not-uninstall` (`absent_from_full_inventory`) |
| Evidence-aware lifecycle transitions | README "Lifecycle by evidence"; scenarios `stale-report-does-not-move-state-back`, `partial-inventory-never-uninstalls`, `inaccessible-source-is-not-uninstall` |
| The contract passes the named fixture cases | `install-links.json`, 8 scenarios; `test_all_scenarios_pass_and_catalog_is_unchanged` |
| Testing requirement: two versions on one device, stale report, explicit uninstall, inaccessible source | `test_two_versions_stale_report_explicit_uninstall_inaccessible_source` |

## Decisions for review

1. Instances are per source; the same package from two sources is two instances.
2. An inaccessible source makes instances `unverified`, never `uninstalled`.
3. Only a full inventory from an accessible source, or an explicit event, ends an instance.
4. Reinstalls create a new instance linked by `reinstall_of`.

## Follow-up

- Instance table (or view over `software_installations`) in `user_data`.
- Cross-source projection of instances for dashboards.
