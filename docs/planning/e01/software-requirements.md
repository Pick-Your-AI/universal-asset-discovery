# E01 Software Discovery Requirements

- **Issue:** [#184](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/184) (`UAD-E01-WP05-T01`)
- **Opens:** E01 product definition (parent `UAD-E01-WP05` #61)
- **Contract:** product identity vs install evidence, offline-replayable
- **Test suite:** `docs/planning/e01/test_e01_software_requirements.py`
- **Boundary:** synthetic inputs only. No live network, no tokens or secrets.

## 1. Purpose

Define **product identity** and **install evidence** separately. Product
identity names a product; install evidence records a specific installation of
that product with versions, edition, platform and package-manager context. A
software license unknown is valid.

## 2. Product identity vs install evidence

| Concept | Fields | Lives in |
| --- | --- | --- |
| product identity | vendor, product_name, license | `software_catalog` |
| install evidence | vendor, product_name, version, edition, platform, package_manager, install_location | `user_data` |

The same product may have side-by-side editions and multiple installations
(including two installs of one product, for example two versions or two
locations); version tokens are not global identity.

## 3. Requirements

- **Version** — a property of install evidence, never of product identity.
- **Edition** — a property of install evidence; side-by-side editions of one
  product coexist.
- **Platform** — the OS/platform the install applies to.
- **Package-manager context** — the manager that recorded the install, or
  `null` for portable apps with an `install_location`.
- **Package aliases** — a product may be known by several package names; all
  aliases resolve to one product identity.
- **License unknown** — a missing or explicitly `unknown` license is valid, not
  an error.

## 4. Non-goals

- Version tokens are not global identity: a bare version string never
  identifies a product; identity always requires vendor + product name.
- No live user or device data; fixtures are synthetic.

## 5. Relation to the three collections

Install evidence stays in `user_data`; only the identity (vendor, product
name, license) is referenced by `software_catalog`. PostgreSQL separation of
`user_data`, `hardware_catalog` and `software_catalog` follows the
[three collections](../../architecture/three-collections.md) contract
unchanged.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
