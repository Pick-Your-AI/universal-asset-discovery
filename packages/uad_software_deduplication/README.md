# uad_software_deduplication: software deduplication (UAD-E10-WP18-T01, #727)

Stages evidence-backed merges by stable product/package maps, retains
version/build identity, and provides redirects with undo history.

- Exact duplicate imports are idempotent; a fork, repack or unrelated edition
  is never collapsed by normalized name.
- A contradictory publisher is refused unless the evidence kind authorizes it.
- Redirects are cycle-checked; an undo reverts a merge and restores the source.
- tenant / device / installation / serial / user keys are refused at any depth.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_software_deduplication/
```
