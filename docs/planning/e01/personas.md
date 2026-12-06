# User Personas and Use Cases (UAD-E01-WP02-T01, #178)

Journeys for device owner, enrolled fleet admin, catalog curator and auditor with distinct visibility and permission scope. Non-members hold no visibility. This document is machine-checked by `test_e01_personas.py`.

<!-- personas-manifest
device-owner|own devices only; own observations|no fleet scope; consent over own devices|no other user's observations
fleet-admin|enrolled devices in own tenant|tenant observation reads for enrolled devices|no cross-tenant reads
catalog-curator|catalog records only|curate software_catalog and hardware_catalog|no tenant observations
auditor|tenant-scoped audit trail|read-only audit events|no mutation
non-member|nothing|no permissions|no tenant observations
-->

<!-- personas-scenarios
device-owner|success|owner views own device observation and revokes consent
device-owner|failure|owner requests another user's device observation and is refused
fleet-admin|success|admin reads enrolled device observations in own tenant
fleet-admin|failure|admin attempts cross-tenant observation read and is refused
catalog-curator|success|curator updates a catalog record
catalog-curator|failure|curator requests tenant observation view and is refused
auditor|success|auditor reads tenant-scoped audit trail
auditor|failure|auditor attempts mutation of an observation and is refused
-->

## Personas

| Persona | Visibility | Permission scope | Constraints |
| --- | --- | --- | --- |
| device owner | own devices only; own observations | no fleet scope; consent over own devices | no other user's observations |
| enrolled fleet admin | enrolled devices in own tenant | tenant observation reads for enrolled devices | no cross-tenant reads |
| catalog curator | catalog records only | curate software_catalog and hardware_catalog | no tenant observations |
| auditor | tenant-scoped audit trail | read-only audit events | no mutation |
| non-member | nothing | no permissions | no tenant observations |

## Gates

1. Each persona's visibility and permission scope are distinct. Non-members hold no visibility.
2. Curators and non-members cannot view tenant observations; the visibility gate refuses them with `tenant_observation_denied`.
3. A device owner sees own observations only; a fleet admin sees own-tenant enrolled observations only; an auditor reads audit events and never mutates.
