# BOINC License and Dependency Audit (`UAD-E04-WP02-T01`)

- **Issue:** [#350](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/350)
- **Implementation:** `collectors/boinc/license-and-dependency-audit/boinc_license_audit.py`
- **Test suite:** `collectors/boinc/license-and-dependency-audit/test_boinc_license_audit.py`
- **Fixture:** `tests/fixtures/planning/e04/boinc-license-audit.json` (synthetic only, zero secrets)
- **Grounding:** research brief W18 (`/tmp/uad-research-w18-boinc-fah-licenses.md`), upstream pinned at `2feb97963f86a2e483d399adbf627696b8b05b82`

## 1. Clean-room boundary

The adapter communicates strictly out-of-process: read-only GUI RPC over loopback (`127.0.0.1:31416`, XML-over-TCP) plus local file parsing. It copies no BOINC source, links no BOINC library, and bundles no BOINC binary. With this boundary declared and verified, BOINC's `GPL-3.0-only` (client) and `LGPL-3.0-only` (`libboinc*`) copyleft obligations do not attach to the MIT-licensed adapter.

<!-- BEGIN clean-room -->
| Field | Required value |
| --- | --- |
| adapter_license | MIT |
| copied_source | false |
| linked_libraries | empty |
| bundled_binaries | empty |
<!-- END clean-room -->

## 2. Rights classification

<!-- BEGIN rights -->
| Usage class | Rights granted | Obligation |
| --- | --- | --- |
| api_access | API access only | copyleft does not attach under the clean-room boundary |
| documentation | Documentation quoting/reference | attribution with notice |
| redistribution | Redistribution | copyleft: source + notice, pending owner gates; permissive: attribution |
| bundled_binary | Blocked pending owner gates | block_redistribution |
| linked | Blocked pending owner gates | block_redistribution |
<!-- END rights -->

## 3. Blocking rules

1. **Unknown notices hard-block redistribution.** `NOASSERTION`, `NONE`, or a missing license on any shipped component yields `block_redistribution`; the evidence assessment row is still produced.
2. **Contradictory notices hard-block redistribution.** `GPL-2.0-only` mixed with `GPL-3.0-only`/`GPL-3.0-or-later`/`LGPL-3.0-only`/`LGPL-3.0-or-later` in one shipped set blocks the verdict.
3. **Copyleft redistribution stays blocked pending owner gates** — `gate_e04_boinc_file_headers`, `gate_e04_boinc_link_boundary`, `gate_e04_static_tls_closure` must all be approved.
4. **Excluded components** (e.g. the MySQL server component) are skipped by the mixing and verdict rules.

## 4. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/boinc/license-and-dependency-audit/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
