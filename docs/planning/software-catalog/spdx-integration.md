# SPDX Integration Specification (`UAD-E10-WP14-T01`)

- **Issue**: [#723](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/723) (`UAD-E10-WP14-T01`); depends on licensing metadata [#722](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/722) (`UAD-E10-WP13-T01`)
- **Implementation**: [`schemas/software-catalog/spdx-integration/`](../../../schemas/software-catalog/spdx-integration/README.md)
- **Fixture**: [`tests/fixtures/uad/software-catalog/spdx-integration.json`](../../../tests/fixtures/uad/software-catalog/spdx-integration.json)

## 1. Pinned primary sources

| Source | Pin | Use |
| --- | --- | --- |
| SPDX License List ([spdx.org/licenses](https://spdx.org/licenses/)), data from `spdx/license-list-data` | tag `v3.29.0`, commit `31ba1a50e5397e00a304dbadc76531740e89ee48`, released 2026-09-16; `json/licenses.json` sha256 `47d1cc68…f509a` (740 licenses, 32 deprecated), `json/exceptions.json` sha256 `59ee7c15…ada2` (86 exceptions, 1 deprecated) | identifiers and deprecated flags, stored in `spdx-license-list-3.29.0.json` |
| SPDX 3.0.1 Annex "SPDX License Expressions" (`spdx/spdx-spec`) | tag `3.0.1`, commit `61a649da8ca27924ac1ca8d2a061cb228839b24c`, `docs/annexes/spdx-license-expressions.md` | ABNF grammar, precedence, case rules |
| SPDX 2.3 §7.15 Declared license field (`spdx/spdx-spec`) | tag `v2.3`, commit `f7f7bce5511a23fe3c9d8a1edca0d870a7d0bea5`, `chapters/package-information.md` | `NONE` and `NOASSERTION` as whole field values |

The full hashes are in the snapshot file. Updating the list is a new snapshot file and a new contract version.

## 2. Input contract

`SpdxClaimStore.apply(operation)`:

| Operation | Fields |
| --- | --- |
| `parse` | `expression` (string or null), `document_namespace` (needed for a local `LicenseRef-`/`AdditionRef-`), `policy {unknown_id, deprecated_id}` each `refuse` or `flag` (default: unknown `refuse`, deprecated `flag`) |
| `record_expression` | `subject_kind` (`product`, `release`, `package`, `build`), `subject_id`, `claim_origin` (`submitted`, `observed`, `inferred`), `spdx_field` (`declared`, `concluded` — as stated by the source document), `expression`, `source {source_id, document_namespace, recorded_at}`, `policy` |

## 3. Output shape

`parse` returns `parsed`; `record_expression` stores `{contract_version, collection, claim}` (`spdx-integration.schema.json`) with the same parsed fields plus subject, origin, field, source and `expression_raw`:

| Field | Meaning |
| --- | --- |
| `assertion_kind` | `expression`, `no_assertion` (`NOASSERTION` or no value), `no_license_information` (`NONE`) |
| `canonical` | operators in upper case, identifiers in the list's case, parentheses only where precedence needs them; `NOASSERTION` / `NONE` for the special values |
| `tree` | `license {id, or_later, status}`, `license_ref` / `addition_ref {document_ref, ref, scope, status}`, `exception {id, status}`, `with {license, exception}`, `and` / `or {args}` (same-operator chains flattened) |
| `operators` | counts of `AND`, `OR`, `WITH` |
| `identifiers` | every identifier with its status: `listed`, `deprecated`, `unknown` or `document_scoped` |
| `list_status` | `all_listed`, `contains_deprecated`, `contains_unknown`, or `not_applicable` |
| `permission` | always `not_verified` |

Refusals: `{disposition: "refused", reason, detail}`.

## 4. Semantics

- **Grammar:** precedence `+`, `WITH`, `AND`, `OR`; parentheses override. `WITH` takes a simple expression on the left and an exception identifier or `AdditionRef-` on the right. Operators are case-sensitive (`AND`/`and`, never `And`); identifiers are case-insensitive. A `+` directly follows a license id. Expressions are single-line, at most 4096 characters and 64 levels of parentheses.
- **Round trip:** parsing the canonical text gives the same tree and operator counts.
- **Document scope:** a local `LicenseRef-x` is scoped to `document:<document_namespace>`; `DocumentRef-d:LicenseRef-x` to `external:DocumentRef-d`. The same reference in two documents is two licenses.
- **Policy:** unknown and deprecated identifiers are refused or flagged as declared; a trailing `+` is always the or-later operator on the base id (the six deprecated `…+` list entries have deprecated base ids, so the status is the same).
- **No assertion is not permission:** `NOASSERTION` and `NONE` are whole values and are refused inside an expression. No parse result verifies permission: `to_licensing_declared_license` hands an expression to #722 as a declared license and the special values as no declaration, and #722 keeps the decision `held` until a review decides.
- **Claims:** the claim id covers subject, origin, field, source and canonical text, so the same expression from two origins is two records; an exact repeat is a duplicate.
- **Fail closed:** tenant, device, installation, serial and user keys at any depth (#722 rule), another collection, and invalid subject, origin, field, source or policy are refused.

## 5. Fixture cases

| Case | Evidence or disposition |
| --- | --- |
| `mixed_expression_precedence` | `LGPL-2.1-only OR BSD-3-Clause AND MIT` → `or[LGPL, and[BSD, MIT]]`; `MIT AND (… OR …)` keeps its parentheses; lower-case input normalized; `And`, a trailing operator, an open parenthesis and a detached `+` refused |
| `with_exception` | `GPL-2.0-or-later WITH Classpath-exception-2.0 OR MIT`; `AdditionRef-` accepted and scoped; a license after `WITH`, `WITH` after a group and a `LicenseRef-` after `WITH` refused; deprecated `Nokia-Qt-exception-1.1` flagged, or refused by policy; unknown exception refused |
| `license_ref_scope_and_malformed` | `LicenseRef-1` in two documents → two scopes; `DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2` external scope; empty, underscore, lower-case prefix, dangling and empty `DocumentRef` refs refused; missing namespace refused |
| `noassertion_and_none_are_not_permission` | `NOASSERTION`, no value and `NONE` recorded as such; `permission: not_verified`; inside an expression refused; lower-case `noassertion` is an unknown id |
| `unknown_and_deprecated_policy` | unknown refused by default, flagged on request; `GPL-2.0+` flagged deprecated, refused on request; invalid policies refused |
| `claim_origins_distinct_and_refusals` | submitted, observed and inferred claims kept as 3 records; duplicate, `installed_on`, `tenant_id`, `device_uuid`, a `device` subject, another collection and an invalid origin refused |

## 6. Decisions for review

1. Default policy: unknown identifiers refused, deprecated identifiers flagged (not mapped to successors; the list data has no successor field).
2. Same-operator chains are flattened (`(A OR B) OR C` → `A OR B OR C`); the operator count is unchanged.
3. `spdx_field: concluded` records what a source document concluded; it is still a claim, not our verification.

All verification is synthetic. These tests do not show policy or legal compliance.
