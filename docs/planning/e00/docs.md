# E00 Repository Documentation Foundation

- **Issue:** [#174](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/174) (`UAD-E00-WP13-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP13` #56)
- **Contract:** documentation index, offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_docs.py`
- **Boundary:** synthetic inputs only. No live network, no tokens or secrets. No live collectors are claimed to exist.

## 1. Purpose

Outline the documentation foundation — README, contribution, threat/privacy
overview, local fixtures, and release boundaries — and link the four delivery
phases, snippets, the support matrix, and the owner escalation path from a
single docs index. Everything is offline-replayable; no live collector is
claimed to exist.

## 2. Documentation index

| Document | Scope | Reference |
| --- | --- | --- |
| README | Project overview and quickstart | [`../../../README.md`](../../../README.md) |
| Contribution & ownership | One writer per path, reviews, signoff | [`ownership.md`](ownership.md) |
| Threat & privacy overview | Passive discovery, three-collection boundary | [`preflight.md`](preflight.md) |
| Local fixtures | Synthetic, sanitized, offline | [`../../architecture/three-collections.md`](../../architecture/three-collections.md) |
| Release boundaries | Phase gates and signoff | [`adr-process.md`](adr-process.md) |

## 3. Delivery phases

1. **Phase 1 — Passive discovery foundation** — BOINC and Folding@home
   collectors, read-only, no live hosts.
2. **Phase 2 — Fleet/osquery enrichment** — software, process, service and
   security discovery.
3. **Phase 3 — Catalog integration** — product/release/package identities and
   ingestion contracts.
4. **Phase 4 — Release and operations** — signoff gates, support matrix, and
   the owner escalation path.

## 4. Support matrix

| Platform | Passive discovery | Catalog matching | Notes |
| --- | --- | --- | --- |
| Linux | planned | planned | synthetic fixtures only |
| macOS | planned | planned | synthetic fixtures only |
| Windows | planned | planned | synthetic fixtures only |

No live collectors exist yet; every cell is a plan, not a claim.

## 5. Snippets

Quickstart from an empty configuration (read-only; no network writes, no
client execution):

```text
cp project/manifest.yaml.example project/manifest.yaml
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
```

## 6. Owner escalation path

Unresolved decisions follow [`adr-process.md`](adr-process.md); ownership,
review and release signoff follow [`ownership.md`](ownership.md). Escalate a
blocked scope to the recorded fallback actor for that scope (see the
responsibility map in [`ownership.md`](ownership.md)).

## 7. Quickstart (from empty config)

1. Copy the example manifest into place (a local file operation only).
2. Run the offline contract tests; nothing is fetched and no collector runs.
3. Run `validate_artifacts.py`; it reads local project files only.

## 8. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
