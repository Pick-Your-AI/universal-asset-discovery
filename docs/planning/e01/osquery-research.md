# E01 osquery Research: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#217](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/217) (`UAD-E01-WP11-T01`)
- **Opens:** E01 product foundation (parent `UAD-E01-WP11` #68)
- **Contract:** versioned osquery table/column map with platform and privilege constraints, allowlisted static queries, no scripts or endpoint shell
- **Test suite:** `docs/planning/e01/test_e01_osquery_research.py`
- **Source:** https://osquery.io/schema/ (reviewed revision pinned in the fixture)
- **Boundary:** synthetic inputs only. No live network or endpoint calls, no tokens or secrets committed. No script or shell execution of any kind.

## 1. Purpose

Map the approved osquery inventory tables to their supported platforms, privileges and constraints, with a versioned table/column map and a set of allowlisted static queries. Tables that are unavailable on a platform or under a privilege are recorded explicitly — unsupported is never an empty inventory entry.

## 2. Table/column map

<!-- BEGIN tables -->
| Table | Platforms | Privilege | Approved columns |
| --- | --- | --- | --- |
| system_info | darwin, linux, windows | user | hostname, cpu_brand, physical_memory |
| os_version | darwin, linux, windows | user | name, version |
| cpu_info | darwin, linux, windows | user | vendor, brand, physical_cores |
| memory_info | darwin, linux, windows | user | memory_total |
| pci_devices | linux | user | vendor_id, device_id |
| platform_info | darwin | user | osx_version |
| programs | windows | user | name, version |
| packages | darwin, linux | user | name, version |
| kernel_info | linux | user | version, arguments |
| filevault_status | darwin | user | encrypted |
| scheduled_tasks | windows | admin | name, action |
| process_memory_map | linux | root | pid, path |
<!-- END tables -->

The map is versioned: it pins the reviewed osquery schema revision (`5.18.1`) and records the schema version. Columns outside the approved list are never queried.

## 3. Privilege and platform rules

<!-- BEGIN rules -->
- A table queried on a platform it does not support resolves `unavailable_per_os` (explicit, non-empty).
- A table queried under a privilege below its requirement resolves `unavailable_per_privilege` (explicit, non-empty).
- A table outside the approved map resolves `unsupported` with an explicit record — never None, never an empty entry.
- Static queries execute only when they match an allowlisted query verbatim; anything else is refused (`query_not_allowlisted`).
- No scripts, no endpoint shell: script/shell/execution columns and statements are forbidden in the map.
<!-- END rules -->

## 4. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
