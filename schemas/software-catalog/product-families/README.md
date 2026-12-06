# Software Product Families (UAD-E10-WP03-T01, #669)

Versioned grouping of related products, attributed to a publisher/source.

- A family id is derived from `publisher_id` + `family_slug` (never the name),
  so a renamed family keeps a stable identity where the rename is evidenced.
- Membership is versioned and append-only; it is never a dependency or
  interchangeability, and membership changes never mutate the product id.
- Current vs historical membership lists are distinct.
- tenant / device / installation / serial / user keys are refused at any depth.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/product-families/
```
