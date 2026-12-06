# Software Dependencies (UAD-E10-WP11-T01, #720)

Dependency edges per build, with a bounded transitive traversal. Builds on
versions (#714, shared forbidden-key rule) and package identifiers (#718,
package URL parser, loaded by path under a unique module name).

- One dependency graph per `build_id`. Each edge carries `kind` (runtime,
  build, dev, test, peer, service), `optional`, an explicit
  `platform_condition`, `source` lineage (source id, lockfile format and the
  locator inside it) and `substitution` (none, alias, override, replace).
- A resolved version comes only from evidence; otherwise
  `version_evidence: "missing"` and no version is inferred.
- Submitted, observed and inferred claims stay distinct records; traversal
  results are labelled `inferred`.
- Lockfiles (npm lockfile v3) are read as data: nothing is fetched and
  nothing is executed.
- Traversal is bounded (`max_depth` ≤ 64, `max_nodes` ≤ 10 000), reports
  truncation and cycles, and never makes an optional, peer or service target
  required. No output says that anything is installed.
- Device, installation, tenant, user and serial keys are refused at any depth.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/dependencies/
```
