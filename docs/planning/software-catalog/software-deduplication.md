# Software Deduplication (`UAD-E10-WP18-T01`)

Status: Versioned contract `1.0.0` — implementation in [`packages/uad_software_deduplication/`](../../../packages/uad_software_deduplication/).

## 1. Purpose

Stage evidence-backed merges by stable product and package maps with
version/build identity retained, and provide redirects with undo history.
software_catalog stores product/release/package and licensing claims — never
device installations.

## 2. Import rules

`import_record` stores a `ProductRecord` (product_id, name, publisher_id,
ecosystem, version_id, build_id, claim_origin):

- **Exact duplicate idempotent:** the same `product_id` + content returns
  `duplicate` without a new record.
- **No name collapse:** a fork, repack or unrelated edition is a distinct
  product and is never merged by normalized name.

## 3. Staged, evidence-backed merge

`stage_merge(source_id, target_id, evidence)`:

- Requires evidence of kind `publisher_acquisition`, `fork_of` or
  `duplicate_feed`.
- A **contradictory publisher** (different `publisher_id`) is refused unless
  the evidence kind is `publisher_acquisition` or `fork_of`.
- The merge is `staged` (never auto-applied) and retains the source's
  version/build identity in the merge record.

## 4. Redirects and undo

- `apply_redirect(source_id, target_id)` is cycle-checked and refuses a
  `redirect_cycle`.
- `undo(merge_id)` reverts a merge, restores the source product id, and
  appends an undo record — dependent observations keep their reference valid.

## 5. Claim origins and boundary

- `submitted`, `observed` and `inferred` claim origins stay distinct.
- `find_forbidden_keys` refuses tenant, device, installation, serial and user
  keys at any depth.

## 6. Synthetic verification

The fixture [`tests/fixtures/uad/software-catalog/software-deduplication.json`](../../../tests/fixtures/uad/software-catalog/software-deduplication.json)
covers duplicate-feed replay, contradictory publisher, cycle/redirect, reverse
merge with a dependent observation, and fork non-collapse, verified by
[`packages/uad_software_deduplication/tests/test_software_deduplication.py`](../../../packages/uad_software_deduplication/tests/test_software_deduplication.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_software_deduplication/
```

## 7. Dependencies

- **#725 (Software product matching)** — identity resolution upstream.
- **#726 (Software version matching)** — version/build identity.
