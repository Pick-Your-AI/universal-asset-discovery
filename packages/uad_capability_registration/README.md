# uad_capability_registration

Capability registration for the UAD agent runtime (E03-WP17, issue #346): registers platform, plugin version, permissions and observable source features by an explicit manifest plus consent, before scheduling. Validation is fail-closed; workload capabilities are never registered by implication.

## Usage

```python
from uad_capability_registration import CapabilityManifest, CapabilityRegistry

registry = CapabilityRegistry(consent_states={"consent-1": "active"})
outcome = registry.register(
    CapabilityManifest(
        collector_name="bastet-collector",
        collector_version="2.0.0",
        platform="darwin",
        capabilities=("passive.cpu",),
        consent_event_id="consent-1",
        source_contract_version="1.0.0",
        permissions=frozenset({"read:passive"}),
        signed=True,
        signature_ref="sig-bastet-2",
    )
)
assert outcome.registered
print(registry.capability_states("bastet-collector"))
```

## Fail-closed rules (in order)

1. incomplete manifest / no declared capabilities / missing consent → `incomplete_manifest` / `no_capabilities_declared` / `consent_missing`
2. unknown plugin version → `version_unknown`
3. collector not in `APPROVED_COLLECTORS` → `unapproved_collector`
4. version outside the approved window → `version_incompatible`
5. unsigned descriptor → `unsigned_descriptor`
6. consent not `active` → `consent_not_active:<state>`
7. required read permissions missing → `permission_denied:<perms>`
8. capability not approved or workload-prefixed → `capability_not_approved:<cap>`

Read denial, unsigned descriptors and opt-outs therefore create **no false supported capability**: `capability_states` reports `unknown` until a registration succeeds, `supported` only for granted capabilities, and `unsupported` for approved-but-ungranted ones. Update rules: re-registering the same plugin version replaces that version's granted set; different versions register separately. `revoke_consent` drops every grant tied to the revoked event.
