# E03-WP17: Capability Registration

Contract for `UAD-E03-WP17-T01` ([#346](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/346)). Registers platform, plugin version, permissions and observable source features by an explicit manifest plus consent, before scheduling. Validation is fail-closed: unapproved collectors, version-incompatible plugins, unsigned descriptors, read denials, missing or revoked consent, unapproved capabilities and unknown versions produce no registration and never a false supported capability. Workload capabilities are never registered by implication.

> **Path note:** the deliverable path `packages/agent-runtime/capability-registration/` holds a pointer README only — hyphenated directories under `packages/` must not contain Python modules. The real stdlib package is `packages/uad_capability_registration/` (`capability_registration.py`, `tests/`, `README.md`).

## 1. Manifest

`CapabilityManifest{collector_name, collector_version, platform, capabilities, consent_event_id, source_contract_version, permissions, signed, signature_ref, unverified}` — static (collector name/version/platform, source contract version, signature) and runtime (consent, permissions) facts in one descriptor. Version parsing is strict `x.y.z`; unknown tokens fail closed.

## 2. Fail-closed registration (in order)

1. incomplete manifest / no declared capabilities / missing consent → `incomplete_manifest` / `no_capabilities_declared` / `consent_missing`
2. unknown plugin version → `version_unknown`
3. collector not in `APPROVED_COLLECTORS` → `unapproved_collector`
4. version outside the approved window → `version_incompatible`
5. unsigned descriptor → `unsigned_descriptor`
6. consent not `active` → `consent_not_active:<state>`
7. required read permissions missing → `permission_denied:<perms>`
8. capability not approved, or workload-prefixed (`workload.`/`compute.`) → `capability_not_approved:<cap>`

Any denial yields zero granted capabilities — read denial, unsigned descriptors and opt-outs create no false supported capability.

## 3. Static+runtime states and update rules

- `capability_states(collector)` reports per approved capability: `supported` (granted), `unsupported` (registered versions exist but never granted it), `unknown` (no registration at all).
- **Update rules**: re-registering the same plugin version replaces that version's granted set; different versions register separately; `granted_capabilities` is the union across versions.
- `revoke_consent(event_id)` marks the consent revoked and drops every grant tied to that event; later registrations with it fail closed.

## 4. Fixture cases (`tests/fixtures/planning/e03/capability-registration.json`)

| Case | Disposition |
| --- | --- |
| `cr-01-register-approved` | bastet 2.0.0, signed, active consent, read permission → granted `passive.cpu`; cpu supported, gpu/health unsupported |
| `cr-02-read-denial` | missing `read:passive` → `permission_denied:read:passive`; all states `unknown` |
| `cr-03-unsigned-descriptor` | `signed: false` → `unsigned_descriptor`; all states `unknown` |
| `cr-04-consent-opt-out` | revoked consent → `consent_not_active:revoked`; all states `unknown` |
| `cr-05-unapproved-collector` | `rogue-collector` → `unapproved_collector` |
| `cr-06-version-incompatible` | 0.9.0 below the 1.0.0 window → `version_incompatible` |
| `cr-07-capability-not-approved` | `passive.sensors.power` → `capability_not_approved:...` |
| `cr-08-workload-by-implication` | `compute.folding` refused — workload never by implication |
| `cr-09-unknown-version` | `unknown` → `version_unknown` |

## 5. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_capability_registration/
```

Runs the full table-driven suite offline on synthetic data only.
