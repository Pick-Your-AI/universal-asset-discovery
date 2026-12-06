# Software Version Constraints (`UAD-E10-WP12-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/software-catalog/version-constraints/`](../../../schemas/software-catalog/version-constraints/).

## 1. Purpose

Validate and evaluate version constraints against the ecosystem comparators
(`package-identifiers/versions.py`), retaining the exact input syntax and
applicability. Parsing is pure — untrusted code is never executed.

## 2. Constraint evaluation

`VersionConstraintStore.evaluate({ecosystem, constraint, candidate_version})`
returns:

| Field | Meaning |
| --- | --- |
| `satisfies` | Whether every term is satisfied |
| `constraint` / `candidate` / `ecosystem` | Exact input, retained |
| `terms[]` | `{operator, version, satisfied, comparison_state}` — the pinned comparator/version |
| `prerelease` | Whether the candidate carries a prerelease marker |
| `unknown_operators[]` | Invalid/unknown operators, explicit (never dropped) |

## 3. Operators by ecosystem

- `semver` (npm): `^`, `~`, `>=`, `<=`, `>`, `<`, `=`, `==`, `*`, `x`, empty.
- `pep440` (PyPI): `==`, `!=`, `>=`, `<=`, `>`, `<`, `~=`, `===`, empty.
- `deb` / `rpm` / `msi`: `>=`, `<=`, `>`, `<`, `=`, `==`, empty (RPM epochs are part of the version).
- `brew` / `macos_bundle`: `=` / `==` (opaque equality).

An operator outside the ecosystem's set yields `unknown_operators` and
`satisfies: false` with reason `unknown_operator`.

## 4. Prerelease behavior

The candidate's prerelease status (`-rc`, `a`/`b`/`rc`/`dev`, RPM `~`) is
reported in `prerelease`; the comparator's ordering already places prereleases
before their release, so a caret/tilde upper bound excludes a prerelease of the
next major/minor.

## 5. Boundary

Unsupported ecosystems are refused (`unsupported_ecosystem`); tenant, device,
installation, serial and user keys are refused at any depth.

## 6. Synthetic verification

The fixture [`tests/fixtures/uad/software-catalog/version-constraints.json`](../../../tests/fixtures/uad/software-catalog/version-constraints.json)
covers npm caret, PyPI exclusion, RPM epoch, prerelease boundary and an
unsupported ecosystem, verified by
[`test_version_constraints.py`](../../../schemas/software-catalog/version-constraints/test_version_constraints.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/
```

## 7. Dependencies

- **#714 (Software versions)** — ecosystem comparators.
- **#720 (Software dependencies)** — constraint recording upstream.
