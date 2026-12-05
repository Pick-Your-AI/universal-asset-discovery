# Security architecture

Authenticate collectors with revocable scoped device credentials. Require encrypted transport and validate the enrolled device UUID and tenant policy on every submission. Validate versioned payloads, bound resource use and redact logs. Restrict outbound discovery and use only authorized local or management API surfaces.

Database roles separate user_data, hardware_catalog and software_catalog. Tenant context applies to private reads, writes and replay. Catalog admission rejects serials, tenant information and raw observations. Signed or authenticated updates, key rotation, dependency scanning, SBOMs and authorized defensive checks belong in the release gate. Track consent, revocation and audit without logging private payloads.
