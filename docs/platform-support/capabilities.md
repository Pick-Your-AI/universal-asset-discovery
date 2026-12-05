# Platform discovery capability verification

Use `project/platform-matrix.yaml` to record OS release, architecture, enrollment, collector version, permitted observed fields, missing states and reproducible evidence. Track fully supported, partially supported, OS permission limits, MDM, enterprise enrollment, additional collector, unsupported and unverified individually. Mark a row verified when the linked fixture or enrolled hardware evidence establishes the exact claim.

Android inventory is scoped by package visibility, current user or work profile, API level and declared management. Apple mobile inventory varies by enrollment and supervision; use native device-management APIs to verify scope. Check desktop OS, network device and virtualized variants independently. Validate SNMP on authorized equipment or replay fixtures and prefer bounded provisioning and read permissions.
