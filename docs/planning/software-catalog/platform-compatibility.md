# Platform Compatibility (`UAD-E10-WP08-T01`)

- **Issue:** [#717](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/717)
- **Module:** `schemas/software-catalog/platform-compatibility/platform_compatibility.py` (zero `__init__.py`, unique basenames)
- **Schema:** `schemas/software-catalog/platform-compatibility/platform-compatibility.schema.json`
- **Fixture:** `tests/fixtures/uad/software-catalog/platform-compatibility.json` (synthetic only, zero secrets)
- **Depends on:** [builds](builds.md), [versions](versions.md)

## 1. Purpose

Track declared and tested platform/OS ranges separately with source, bound, release/build and architecture. Advertised claims are never promoted into observed outcomes; unknown minimum OS and untested platforms stay explicit; contradictory data is evidence-linked and qualified.

## 2. Outcomes

<!-- BEGIN outcomes -->
| Outcome | Meaning |
| --- | --- |
| observed_supported | a tested claim admits this OS version |
| declared_supported | only declared (advertised) claims exist; never promoted to observed |
| unsupported | below the minimum (or on an exclusive boundary) |
| unknown | untested platform or no claims |
| unknown_min_os | the minimum OS is unreported; explicit, never guessed |
| contradictory | conflicting tested claims; every source listed in evidence |
<!-- END outcomes -->

## 3. Rules

<!-- BEGIN rules -->
- The minimum inclusive boundary admits the boundary OS itself; an `exclusive` bound rejects it.
- A stale test (tested claim older than a newer declared claim) is reported with `stale_evidence: true` and never promoted.
- Submitted, observed and inferred claims stay distinct; the resolution reports the claim origin.
- Forbidden keys (tenant, device, installation, user, serial) are refused at any depth by the #714 scan.
<!-- END rules -->

## 4. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
