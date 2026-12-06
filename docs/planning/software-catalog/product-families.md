# Software Product Families (`UAD-E10-WP03-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/software-catalog/product-families/`](../../../schemas/software-catalog/product-families/).

## 1. Purpose

Represent a versioned grouping of related products, attributed to a
publisher/source. Family membership is **not** a dependency and never implies
interchangeability.

## 2. Family record

`register_family` produces a `software_catalog` family record:

| Field | Meaning |
| --- | --- |
| `family_id` | uuid5 over `publisher_id` + `family_slug` (never the name) |
| `family_slug` | Stable slug |
| `name` | Display name (mutable via rename) |
| `publisher_id` | Attribution |
| `claim_origin` | `submitted` / `observed` / `inferred` |
| `evidence` | Source lineage |
| `name_history` | Append-only name changes |

## 3. Rename and membership

- **Rename:** `rename_family` changes `name`, appends to `name_history`, and
  keeps `family_id` stable (where the rename is evidenced).
- **Membership:** `add_member` / `remove_member` are versioned and append-only;
  a membership change never mutates the product id.
- **Current vs historical:** `current_members` returns active members;
  `historical_members` returns every member ever added (removed members stay in
  history).

## 4. Boundary

tenant / device / installation / serial / user keys are refused at any depth.

## 5. Synthetic verification

The fixture [`tests/fixtures/uad/software-catalog/product-families.json`](../../../tests/fixtures/uad/software-catalog/product-families.json)
covers a renamed suite and a moved product, verified by
[`test_product_families.py`](../../../schemas/software-catalog/product-families/test_product_families.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/
```

## 6. Dependencies

- **#668 (Software product catalog)** — the product identities this contract
  groups.
