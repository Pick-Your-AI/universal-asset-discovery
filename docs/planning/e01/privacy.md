# E01 Privacy Requirements: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#229](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/229) (`UAD-E01-WP17-T01`)
- **Opens:** E01 product foundation (parent `UAD-E01-WP17` #74)
- **Contract:** data minimization, purpose limitation, separate per-source consent, explicit retention and export semantics, private/public field classification and the revoke/delete data flow
- **Test suite:** `docs/planning/e01/test_e01_privacy.py`
- **Boundary:** synthetic inputs only. No live network or endpoint calls, no tokens or secrets committed. Seeded account identifiers, secrets and serials never appear in catalog output or logs.

## 1. Purpose

Define the privacy controls for admitted asset evidence: minimize to allowlisted fields, limit each source's data to its declared purpose, gate every source behind its own consent, classify fields as private or public, retain data on explicit windows, and export only what the classification allows. Legal decisions are recorded as pending owner review, never silently decided here.

## 2. Field classification

<!-- BEGIN classification -->
| Class | Fields (synthetic examples) | Retention | Export |
| --- | --- | --- | --- |
| private | account_id, serial_number, device_uuid, mac_address | 90 days | excluded by default |
| public | cpu_model, os_name, gpu_model, memory_bytes | 365 days | included |
<!-- END classification -->

## 3. Controls

<!-- BEGIN controls -->
- Minimization: a field outside the allowlist is refused (`minimization_refusal`), never silently dropped.
- Purpose limitation: data admitted for one declared purpose cannot be used for another (`purpose_mismatch`).
- per-source consent: each source has its own consent; revoking one source never affects another.
- Retention: explicit windows per class; a decision awaiting legal input carries `legal_pending: owner_review`.
- Export: only public-classified fields export; private fields export only under an owner-reviewed legal decision.
- Revoke/delete flow: deletion removes the data, records a tombstone, and exports nothing of the deleted record.
<!-- END controls -->

## 4. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
