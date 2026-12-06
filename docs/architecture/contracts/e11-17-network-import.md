# E11-17: Owner-Provided Network Equipment Inventory Import

Contract for `UAD-E11-WP17-T01` ([#788](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/788)). Defines the import boundary for explicit, owner-provided network equipment inventory: a signed export file is validated against a bounded source allowlist, an SNMPv3 `authPriv` read-only boundary, and a strict OID allowlist — with zero active network activity. Implementation: `collectors/network/import/inventory_import.py` (Python 3.12+ standard library only). Unit suite: `tests/unit/test_network_inventory_import.py`.

## 1. Import model

The importer consumes an owner-provided export only. It performs no network I/O whatsoever: no scans, no ranges, no probes, no polling, no SNMP sessions. Discovery evidence comes exclusively from the signed export the owner supplied.

```json
{
  "schema_version": "1.0.0",
  "source_id": "network-owner-export",
  "protocol": {"name": "snmp", "version": 3, "security_level": "authPriv", "operation": "walk"},
  "exported_at": "ISO-8601 UTC",
  "signature": "hex HMAC-SHA256",
  "devices": [{"device_id": "uuid", "oid_values": [{"oid": "...", "value": "..."}]}]
}
```

`import_inventory(export, *, allowed_source_ids=None, signature_key=...)` returns `{valid, errors, source_id, exported_at, observations, catalog_records}`. `exported_at` is retained verbatim (never invented, never rewritten).

## 2. Bounded allowlisted sources

- `source_id` must be in the allowlist (default: `network-owner-export`); anything else → `out_of_allowlist_source`.
- Export `schema_version` must be `1.0.0`; otherwise → `unsupported_schema_version`.

## 3. Signature verification

- `signature` is HMAC-SHA256 over the canonical export (all fields except `signature`, sorted keys, compact separators).
- The key is supplied in-memory per import; it is **never stored, logged, or echoed** — invalid or missing signatures fail closed (`invalid_signature`).

## 4. SNMPv3 authPriv read-only boundary

| Header claim | Disposition |
| --- | --- |
| `protocol.name != "snmp"` | `invalid_value` |
| `protocol.version != 3` (v1/v2c community strings travel in cleartext) | `insecure_transport` |
| `protocol.security_level != "authPriv"` (`noAuthNoPriv` / `authNoPriv`) | `insecure_security_level` |
| `protocol.operation` in `set` / `inform` / `trap` | `non_read_only_operation` |
| `protocol.operation` in `walk` / `get` / `getnext` / `getbulk` | accepted |

Read-only means read-only: no SET, no INFORM, no traps, ever.

## 5. Strict OID allowlist (RFC provenance)

Only the bounded inventory surface is imported; unknown OIDs are reported (`unknown_oid`) and **never fetched or auto-extended**.

| OID | Name | RFC | Catalog scope |
| --- | --- | --- | --- |
| `1.3.6.1.2.1.1.1.0` | `sysDescr` | RFC 3418 | `catalog_safe` |
| `1.3.6.1.2.1.1.2.0` | `sysObjectID` | RFC 3418 | `catalog_safe` |
| `1.3.6.1.2.1.1.5.0` | `sysName` | RFC 3418 | `user_data_only` |
| `1.3.6.1.2.1.25.3.*` | `hrDeviceTable` | RFC 2790 | `catalog_safe` |
| `1.3.6.1.2.1.25.6.*` | `hrSWInstalledTable` | RFC 2790 | `catalog_safe` |
| `1.3.6.1.2.1.47.31.*` | `entPhysicalTable` | RFC 4133 | `catalog_safe` (except below) |
| `1.3.6.1.2.1.47.31.1.1.1.11` | `entPhysicalSerialNum` | RFC 4133 | `user_data_only` |
| `1.3.6.1.2.1.2.2.1.6` | `ifPhysAddress` | RFC 1213 | `user_data_only` |

Pinned references: RFC 1213, RFC 3410, RFC 3414, RFC 3415, RFC 3418, RFC 1905, RFC 2790, RFC 4133 (rfc-editor.org, checked 2026-12-06).

## 6. Passive-only: zero scanning and zero stored secrets

- Keys such as `scan_ranges`, `target_ranges`, `probe`, `discovery_scan`, `set_operations`, `workload` anywhere in the export → `active_probe_disallowed`.
- Keys such as `community`, `community_string`, USM passphrase fields, `credentials`, `private_key`, `password` anywhere in the export → `secret_present`; the value is rejected and **never stored, redacted into output, or logged**.
- The importer itself imports no networking modules; it cannot scan or probe.

## 7. Strict unknown and redaction handling

- Unknown fields at any level (export, protocol, device, OID value) → `unknown_extension` with the exact path; nothing is silently dropped or coerced.
- Unit serials and MACs (`entPhysicalSerialNum`, `ifPhysAddress`) are kept in the `user_data` observation `raw_value` and are **redacted from the catalog projection**: `catalog_records[].redacted` names them and the values never appear in `catalog_records`.
- `sysName` (hostname, PII) is likewise `user_data_only`.

## 8. Error codes

| Code | Trigger |
| --- | --- |
| `out_of_allowlist_source` | source outside the bounded allowlist |
| `unsupported_schema_version` | export schema version not `1.0.0` |
| `invalid_signature` | signature missing or does not verify |
| `insecure_transport` | SNMPv1/v2c (cleartext community) |
| `insecure_security_level` | v3 below `authPriv` |
| `non_read_only_operation` | SET/INFORM/TRAP |
| `active_probe_disallowed` | scan/probe/control keys present |
| `secret_present` | credential-bearing keys present |
| `unknown_oid` | OID outside the bounded allowlist |
| `unknown_extension` | unknown field anywhere |
| `invalid_uuid` / `invalid_timestamp` / `invalid_type` / `invalid_value` / `missing_field` | malformed input |

## 9. Enforcement

- Implementation: `collectors/network/import/inventory_import.py`.
- Unit suite: `tests/unit/test_network_inventory_import.py` — synthetic device export, invalid signatures, out-of-allowlist source, transport/security-level/operation refusals, secret/scan refusal with non-storage, unknown OID/field handling, redaction of serials/MACs from catalog projections, and a source-level assertion that the importer performs no network activity.

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/unit/test_network_inventory_import.py
```
