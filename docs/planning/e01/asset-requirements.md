# E01 Asset Discovery Requirements: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#180](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/180) (`UAD-E01-WP03-T01`)
- **Opens:** E01 product foundation (parent `UAD-E01-WP03` #59)
- **Contract:** local authorized sources with discovery states (present, absent, inaccessible, stale, unsupported); installed vs observable distinction; typed asset requirement matrix with scope and source freshness expectations
- **Test suite:** `docs/planning/e01/test_e01_asset_requirements.py`
- **Boundary:** synthetic inputs only. No live network or endpoint calls, no tokens or secrets committed. Passive read-only discovery only.

## 1. Purpose

Define the local authorized sources of asset evidence and the five discovery states. Accessibility is never collapsed into absence: an inaccessible or conflicting source is never reported as absent. Installed claims stay distinct from observed evidence.

## 2. Discovery states

<!-- BEGIN states -->
| State | Meaning |
| --- | --- |
| present | the source returned evidence of the asset |
| absent | an authoritative source confirmed no record exists |
| inaccessible | the source exists but refused (permission/denial); NEVER reported as absent |
| stale | the source worked, but its last success is older than the freshness expectation |
| unsupported | the source is not supported on this platform |
| present_conflicting | duplicate observations disagree; accessibility is preserved, never collapsed to absent |
<!-- END states -->

## 3. Installed vs observable

<!-- BEGIN types -->
| Type | Meaning |
| --- | --- |
| installed_declared | a package database or registry claims installation (submitted/declared) |
| observed | evidence was actually read during discovery |
Installed claims never count as observed evidence and observed evidence never proves installation by itself; both types are carried per asset.
<!-- END types -->

## 4. Requirement matrix

<!-- BEGIN matrix -->
| Source | Scope | Platforms | Freshness expectation |
| --- | --- | --- | --- |
| osquery (schema 5.18.1) | hardware, software | darwin, linux, windows | 1 hour |
| system_profiler | hardware | darwin | 1 hour |
| procfs (/proc, linux) | hardware | linux | 10 minutes |
| windows_registry (Windows registry, read) | software | windows | 1 hour |
| package_manager (dpkg/rpm/homebrew query) | software | darwin, linux | 1 hour |
| smbios (SMBIOS/DMI) | hardware | linux | 1 hour |
<!-- END matrix -->

Every matrix row carries its scope and its freshness expectation; a source older than its expectation reports `stale`, never `absent`.

## 5. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
