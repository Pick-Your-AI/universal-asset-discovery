# Package Identifiers Specification (`UAD-E10-WP09-T01`)

- **Issue**: `#718` (`UAD-E10-WP09-T01`), Parent `#697` (`UAD-E10-WP09`), Subtask `#739` (`UAD-E10-WP09-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/software-catalog/package-identifiers/schema.v1.json`](../../../schemas/software-catalog/package-identifiers/schema.v1.json)
- **PURL Parser**: [`schemas/software-catalog/package-identifiers/purl.py`](../../../schemas/software-catalog/package-identifiers/purl.py)
- **Version Comparators**: [`schemas/software-catalog/package-identifiers/versions.py`](../../../schemas/software-catalog/package-identifiers/versions.py)
- **Validator Implementation**: [`schemas/software-catalog/package-identifiers/validator.py`](../../../schemas/software-catalog/package-identifiers/validator.py)
- **Fixture**: [`tests/fixtures/uad/software-catalog/package-identifiers.json`](../../../tests/fixtures/uad/software-catalog/package-identifiers.json)
- **Primary evidence**: Package URL specification at https://github.com/package-url/purl-spec, file `purl-specification.md`, pinned commit `18fd3e395dda53c00bc8b11fe481666dc7b3807a`.

## Core Invariants

1. **Collection Boundary (`software_catalog` only)**: Stores canonical package identities, raw and canonical purls, ecosystem-qualified version states, and licensing/provenance claims. Device installations (`installed_at`, `installation_id`), `device_id` / `device_uuid`, `tenant_id`, unit serials, and raw observation payloads are rejected with `forbidden_unit_or_tenant_identifier`.
2. **Case Preservation and Round-Trip**: Parsing and canonicalization preserve case exactly where significant (name, namespace, version, qualifier values, subpath); the scheme and type are lowercase. Re-parsing the canonical string yields identical components. Invalid percent escapes are refused, never repaired.
3. **Missing Qualifiers Stay Unknown**: A package without qualifiers parses to an empty qualifier map. Qualifiers are never copied from another package and never defaulted.
4. **Ecosystem-Scoped Version Rules, No Global Coercion**: Each ecosystem keeps its own ordering rules. The raw release version is always preserved next to an explicit `comparable` / `opaque` / `unparseable` state. A deb-style version is never coerced to SemVer and an unparseable version is stored as such, never refused.
5. **Epistemic Claim Separation**: Every claim carries an explicit `claim_origin` (`submitted`, `observed`, or `inferred`) with `source_id` and `recorded_at`.

## Pinned per-ecosystem version rules

| Ecosystem | Identifier form | Version comparison rule | Primary reference |
| --- | --- | --- | --- |
| dpkg/APT | `pkg:deb/<distro>/<name>@<version>` | `[epoch:]upstream[-debian.revision]`, dpkg `--compare-versions` order (epoch numeric, then upstream, then revision; tilde sorts first) | https://www.debian.org/doc/debian-policy/ch-controlfields.html §5.6.12 |
| RPM/NEVRA | `pkg:rpm/<distro>/<name>@<version>` | EVR ordering via rpmvercmp (numeric segments numeric; tilde older; caret post-release) | https://rpm.org/ |
| Homebrew | `pkg:brew/<formula>@<version>` | Version strings as upstream publishes; opaque (equality only) | https://docs.brew.sh/ |
| WinGet / MSI | `pkg:winget/<Id>@<version>`; MSI `ProductVersion` | WinGet manifest version strings; MSI `x.y.z` with caps 255.255.65535 | https://learn.microsoft.com/windows/package-manager/winget/ |
| macOS bundles | `CFBundleIdentifier` + `CFBundleShortVersionString` | Info.plist keys, no package-manager scheme; opaque (equality only) | https://developer.apple.com/documentation/bundleresources/information-property-list/cfbundleshortversionstring |
| Python | `pkg:pypi/<name>@<version>` | PEP 440 ordering incl. epoch, dev/pre/post, local versions | https://peps.python.org/pep-0440/ |
| npm | `pkg:npm/[<scope>/]<name>@<version>` | SemVer 2.0.0 precedence incl. prerelease; build metadata ignored | https://semver.org/ |

## Input Contract

`PackageIdentifierStore.apply(operation)` accepts operations targeting `target_collection: "software_catalog"`:

- `validate_purl`: `{purl}` — strict parse with raw + decoded components and canonical round-trip.
- `compare_versions`: `{ecosystem, version_a, version_b}` — ecosystem-qualified comparison result.
- `store_package`: `{purl, ecosystem_qualifier?, raw_version, claims[]}` — ecosystem derives from the purl type when omitted (`deb`→deb, `rpm`→rpm, `pypi`→pep440, `npm`→semver, `brew`→brew, `winget`→msi); unmapped types without an explicit qualifier are refused.

Purl component rules: scheme `pkg:`; type `[a-zA-Z0-9][a-zA-Z0-9.+_-]*` (canonicalized lowercase); namespace segments and name percent-encoded with strict escape validation; version required for `deb` and `rpm`; raw `+` accepted unencoded in the version component only (SemVer build metadata practice); qualifier keys `[a-z0-9][a-z0-9._-]*` with percent-encoded values; subpath segments percent-encoded.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", collection: "software_catalog", record: <per operation>}`. `validate_purl` records purl components, `canonical_purl` and `round_trip`; `compare_versions` records `version_state` (`comparable` / `opaque` / `unparseable`) and `result` (-1/0/1/null); `store_package` records the package (conforms to `schema.v1.json`).
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `PKG-001-NPM-SCOPED-CANONICAL` | `pkg:npm/%40synthscope/cool-lib@1.2.3-beta.1+build.5` | `accepted` / `ok` | Scoped namespace, prerelease+build version, canonical round-trip. |
| `PKG-002-DEB-NAMESPACE-EPOCH` | `pkg:deb/debian/curl@2%3A1.2.3-1?arch=amd64` | `accepted` / `ok` | Distro namespace, percent-encoded epoch, arch qualifier. |
| `PKG-003-RPM-NAMESPACE` | `pkg:rpm/fedora/example-lib@1.2.3-4.fc38?arch=x86_64&dist=fc38` | `accepted` / `ok` | Distro namespace and arch/dist qualifiers. |
| `PKG-004-QUALIFIER-ORDER-CANONICALIZED` | `pkg:pypi/example-lib@1.0?b=2&a=1` | `accepted` / `ok` | Qualifiers reordered by key; components survive round trip. |
| `PKG-005-CASE-PRESERVED` | `pkg:deb/debian/LibFoo@1.0` | `accepted` / `ok` | Name case preserved verbatim (case significant). |
| `PKG-006-SUBPATH` | `pkg:golang/github.com/synth/xyz@v1.2.0#sub/pkg` | `accepted` / `ok` | Multi-segment namespace and subpath. |
| `PKG-007-MISSING-QUALIFIERS-STAY-UNKNOWN` | Qualifier-free purl parsed after a qualified one | `accepted` / `ok` | Empty qualifiers; nothing copied across packages. |
| `PKG-008` / `PKG-009` | Malformed percent escape in qualifier / name | `refused` / `invalid_purl_invalid_percent_escape_*` | Strict escape validation, never repaired. |
| `PKG-010` / `PKG-011` / `PKG-012` | Missing name / empty type / missing deb version | `refused` / `invalid_purl_*` | Required component enforcement per pinned type rules. |
| `VER-001..004` | dpkg tilde, epoch, revision, letter suffix | `accepted` / `comparable` | dpkg ordering semantics. |
| `VER-005..007` | rpm tilde, caret, numeric segments | `accepted` / `comparable` | rpmvercmp semantics (caret = post-release). |
| `VER-008..011` | PEP 440 dev/pre, post, local, epoch | `accepted` / `comparable` | PEP 440 ordering. |
| `VER-012..015` | SemVer prerelease chain, numeric vs alpha, build ignored, release > prerelease | `accepted` / `comparable` | SemVer 2.0.0 precedence. |
| `VER-016` / `VER-017` | MSI numeric compare; MSI field cap exceeded | `accepted` / `comparable` / `unparseable` | MSI caps explicit, no coercion. |
| `VER-018-NO-SEMVER-COERCION` | npm `1.0-1` | `accepted` / `unparseable` | No global SemVer coercion. |
| `VER-019` | deb double-dash revision | `accepted` / `unparseable` | Malformed versions stay explicit. |
| `VER-020..022` | brew / macOS bundle equality | `accepted` / `opaque` | No invented ordering for opaque ecosystems. |
| `VER-023` | Unknown ecosystem `aur` | `refused` / `unknown_ecosystem_qualifier` | Pinned ecosystem set enforced. |
| `PKG-013..016` | Store deb/rpm-deb/brew/pypi packages | `accepted` / `ok` | Explicit version states and derived ecosystem qualifier. |
| `PKG-017` | `pkg:generic/...` without qualifier | `refused` / `missing_ecosystem_qualifier` | Unmapped types need an explicit qualifier. |
| `PKG-018-STORE-SERIAL-TENANT-REFUSED` | Store carrying `device_id`, `tenant_id`, `installed_at`, `serial_number` | `refused` / `forbidden_unit_or_tenant_identifier` | Negative control: no device installs/serials/tenants in `software_catalog`. |
| `PKG-019` | Store with malformed purl escape | `refused` / `invalid_purl_invalid_percent_escape_in_name` | Purl validity enforced at storage. |

## Known limits

- PEP 440 dash-separated implicit post-releases (`1.0-1`) are not parsed; such strings are recorded `unparseable`.
- Per-type canonical lowercasing beyond the pinned rules above is not applied; case is preserved.
- This unit is a parallel contract; the integrated catalog consumes it in Phase 3.
