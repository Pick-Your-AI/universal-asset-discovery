# CBang Dependency Assessment (`UAD-E05-WP04-T01`)

- **Issue:** [#412](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/412)
- **Test suite:** `docs/planning/e05/test_fah_cbang_assessment.py`
- **Fixture:** `tests/fixtures/planning/e05/fah-cbang.json` (synthetic only, zero secrets)
- **Depends on:** [F@H upstream review](upstream.md) (#380)
- **Grounding:** research brief W18 (`/tmp/uad-research-w18-boinc-fah-licenses.md`), Bastet pinned at `7c4363ae7981ece320047e26200fc244442a91bf`, CBang pinned at `8c9468c1ed451bfc6d55499879646ac34090a711`

## 1. Purpose

Assess CBang as the LGPL-2.1-only dependency of the F@H v8.5 Bastet client. The assessment records, for the selected build, the linked CBang components with version, ABI (soname), library provenance, and license uncertainty, and produces a reuse recommendation. The UAD adapter itself links no CBang: it talks only the documented local WebSocket boundary, so no CBang obligation attaches to the MIT adapter. Any future reuse must pass the matrix rules below.

## 2. Dependency/interface matrix

<!-- BEGIN matrix -->
| Component | Version | ABI | License | Link evidence | Usage |
| --- | --- | --- | --- | --- | --- |
| cbang-net | 1.8.0 | libcbang_net.so.1 | LGPL-2.1-only | resolved | linked |
| cbang-json | 1.8.0 | libcbang_json.so.1 | LGPL-2.1-only | resolved | linked |
| cbang-config | 1.8.0 | libcbang_config.so.1 | LGPL-2.1-only | resolved | linked |
| cbang-openssl | 1.8.0 | libcbang_openssl.so.1 | LGPL-2.1-only | unresolved | linked |
| cbang-event | 1.7.3 | libcbang_event.so.1 | LGPL-2.1-only | resolved | embedded |
| cbang-ws-interface | n/a (protocol boundary) | none | LGPL-2.1-only | n/a | api_only |
<!-- END matrix -->

## 3. Reuse rules

1. **Version consistency.** All linked CBang components in one selected build must share one version. Differing versions (e.g. `1.8.0` vs `1.7.3` in one build) yield recommendation `no_reuse` until the build is re-pinned.
2. **Unresolved dynamic link evidence.** A linked component whose soname/DT_NEEDED evidence is unresolved yields recommendation `no_reuse` — the assessment keeps its evidence row, but reuse stays blocked.
3. **License.** CBang is LGPL-2.1-only. Embedded use requires relinking/object-file rights (`reuse_with_relinking_obligations`); static embedding is never silent. API-only protocol use under the clean-room boundary attaches no obligation.
4. **No build required.** The assessment validates version and link evidence from recorded metadata only — it never compiles or links a client.

## 4. Clean-room boundary

The fixture declares `uad_boundary.linked_cbang: false`, `embedded_cbang: false`, `vendored_source: false`. If the boundary is violated (any flag true), the verdict becomes `block_reuse_until_reviewed` regardless of the matrix.

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e05/test_fah_cbang_assessment.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
