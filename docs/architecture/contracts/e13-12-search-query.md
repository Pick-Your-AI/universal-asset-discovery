# E13-12 search query contract

Status: accepted initial contract for `UAD-E13-WP12-T01` ([#971](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/971)); subtasks ST01 (#995, fixtures) and ST02 (#996, checks).

Builds on, unchanged:
- [E13-01](e13-01-architecture-contracts.md): planes, request context, authorization and problem documents;
- the #1024 search index normalization (`database/search/index/search_index.sql`).

Implementation: `services/api/search/query/search_query.py`. Tests: `test_api_search_query.py`. Fixture: `search-query-fixtures.json` (synthetic).

## Path mapping

ST01 names `tests/fixtures/uad/e13/search/query/` and ST02 names `tests/contracts/uad/e13/search/query/`; neither exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e13/search/query/` | `services/api/search/query/search-query-fixtures.json` |
| `tests/contracts/uad/e13/search/query/` | `services/api/search/query/test_api_search_query.py` |

`services/api/search/` has no `__init__.py`. The module is loaded under a unique name, registered in `sys.modules` before `exec_module`, so a full `pytest services/api/` never collides on `query`.

## 1. Planes and authorization

**The requested plane is the request context's plane** (E13-01 `RequestContext.plane`). Results come from that plane only.

| Plane | Searches | Result type | Authorized as (E13-01 route) |
|---|---|---|---|
| `shared_catalog` | hardware and software catalog records; never tenant data | `hardware_product`, `hardware_vendor` | `GET /api/v1/hardware/catalog`: `catalog:read`, no tenant context |
| | | `software_product`, `software_package` | `GET /api/v1/software/catalog`: `catalog:read`, no tenant context |
| `private_user_device` | the **context tenant's** inventory records only | `device` | `GET /api/v1/tenants/{tenant_id}/devices`: `tenant:read`, interactive users and collectors |
| | | `installation` | `GET /api/v1/tenants/{tenant_id}/installations`: `tenant:read`, interactive users only |

**Authorization.** It goes through E13-01 `boundaries.authorize` **once per result type**, on the route that type is read through, because the route table has no search route yet. Adding one is an open item.
- **Types the principal may not read are not searched.** A collector with `tenant:read` gets devices but never installations, and the response lists `types_searched`.
- A `type:` qualifier naming a type the principal may not read is 403 `UAD_AUTH_FORBIDDEN`.
- When no type of the plane is readable, the first type's denial is returned.
- A tenant mismatch is 403 `UAD_AUTH_TENANT_MISMATCH`.
- A missing scope is 403 `UAD_AUTH_FORBIDDEN`.
- A tenant context on the catalog plane is refused by `RequestContext` itself.

**Tenant filtering.** Inventory records of other tenants are filtered out **before** matching. They never affect results, totals or ambiguity (tested by removing them and comparing the documents).

**The index refuses to load:**
- a catalog record carrying unit fields (`tenant_id`, `device_id`, `hostname`, `serial_number`, `mac_address`, `local_username`, `ip_address`, ...);
- an inventory record without a tenant;
- a record of a type, or with a field, not on its plane.

## 2. Query grammar and bounds

```
query     := item (" " item)*          at most 8 items
item      := [qualifier ":"] (word | phrase)
phrase    := '"' text '"'
qualifier := catalog: name, vendor, alias, identifier, type
             inventory: name, label, software, type
```

**Bounds** (provisional, not measured):

| Bound | Value |
|---|---|
| query length | at most 200 characters after NFKC normalization, so a compatibility character cannot expand past the bound; a raw query over 800 characters is refused before any normalization work |
| items | at most 8 |
| term length | each normalized term at least 2 characters |
| `limit` | 1 to 50, default 20 |

**Refused with 400 `UAD_REQ_INVALID_FORMAT`.** Each refusal gives its reason in `details.reason` and never echoes the query. Outside quoted phrases, these are refused, never reinterpreted:

| Reason | Trigger |
|---|---|
| `empty_query` | blank query |
| `query_too_long` | over 800 raw characters, or over 200 after NFKC |
| `too_many_terms` | over 8 items |
| `term_too_short` | a term under 2 characters after normalization |
| `control_character` | Unicode `Cc`/`Cf` characters |
| `unbalanced_quote` | an odd number of `"` |
| `boolean_operator` | `AND`, `OR`, `NOT` as uppercase words, `&&`, `\|\|` |
| `unsupported_wildcard` | `*`, `?` |
| `unsupported_regex` | `/.../` |
| `unsupported_grouping` | `( ) [ ] { }` |
| `unsupported_fuzzy`, `unsupported_boost` | `~`, `^` |
| `unsupported_escape` | `\` |
| `unsupported_prefix_operator` | a leading `+` or `-` on an item |
| `unknown_qualifier` | a qualifier not on the plane |
| `type_not_on_plane` | `type:` naming another plane's type |
| `invalid_limit` | `limit` outside 1 to 50 |

The query is never passed to SQL or a search engine as syntax. Terms are matched as normalized text.

## 3. Normalization and matching

**Normalization** follows the same steps as the #1024 SQL function, applied to both the query and the indexed values: NFKC, ASCII-only lowercasing, and runs of punctuation, whitespace and underscore collapsed to one space. Non-ASCII letters are kept verbatim, never locale-folded, so `café` does not match `cafe`. Python's `[\W_]+` and PostgreSQL's `[[:punct:][:space:]]` may differ on rare symbols and uncomposed combining marks; the tests cover ASCII, full-width and accented input only.

**Matching.**
- Every item must match (AND).
- A qualified item matches only its field; `type:` matches the record type.
- Each match is `exact` (3), `prefix` (2) or `contains` (1), and a record's score is the sum over items.
- Results are ordered by score descending, then type, then ID.
- `total` counts all hits on the plane, and `truncated` says whether `limit` cut them.

## 4. Typed results and ambiguity

Each result is exactly `{type, plane, id, display_name, matched_fields, match, score}`. It never includes `tenant_id` or field values beyond `display_name`.

**Ambiguity is never resolved by guessing.**
- When the best score is shared by more than one record, the response has `ambiguous: true`, lists those records in `top_candidates`, and returns them all.
- A `type:` qualifier, or a more specific term, narrows the result (`ambiguity-resolved-by-type-qualifier`).

## 5. Response

| Result | Shape |
|---|---|
| 200 | `{contract_version, plane, query: [{qualifier, text}], limit, results, total, truncated, ambiguous, top_candidates}`, headers `X-Request-Id` and `Content-Type: application/json` |
| refusal | E13-01 RFC 9457 problem document (`application/problem+json`), with `details.reason` for query refusals |

## 6. Cases

The cases are synthetic. The shared terms are `aurora 14 laptop`, which is both a catalog product and a device name in both tenants, and `nimbus`, which is a hardware alias, a software product, an npm package and a tenant installation. Expected IDs are in result order.

The expected results were written by hand from sections 2 to 4. Three of them contradicted those rules and were corrected to the rules, as the fixture note records:
- the tie order for `nimbus`;
- `limit-truncates`, whose six hits tie;
- the SQL-like query, whose last item normalizes to `x` and is too short.

| Case | Plane | Query | Expected |
|---|---|---|---|
| `shared-term-catalog-plane` | catalog | `aurora 14 laptop` | 200; `uad-hw-prod:aurora-14` |
| `shared-term-inventory-plane` | inventory, tenant A | `aurora 14 laptop` | 200; `d1a00001-1111-4111-8111-111111111111` |
| `shared-term-other-tenant-sees-own-only` | inventory, tenant B | `aurora 14 laptop` | 200; `d2b00001-2222-4222-8222-222222222222` |
| `shared-term-nimbus-catalog-only-catalog-types` | catalog | `name:nimbus` | 200; `pkg:npm/nimbus@1.0.0`, `uad-sw-prod:nimbus`, `uad-hw-prod:nimbus-gpu`; ambiguous |
| `shared-term-nimbus-inventory-only-inventory-types` | inventory, tenant A | `nimbus` | 200; `e1a00001-1111-4111-8111-111111111111` |
| `ambiguous-exact-name-across-types` | catalog | `nimbus` | 200; `uad-hw-prod:nimbus-gpu`, `pkg:npm/nimbus@1.0.0`, `uad-sw-prod:nimbus`; ambiguous |
| `ambiguity-resolved-by-type-qualifier` | catalog | `nimbus type:software_product` | 200; `uad-sw-prod:nimbus` |
| `unambiguous-exact-identifier` | catalog | `identifier:"pkg:npm/nimbus@1.0.0"` | 200; `pkg:npm/nimbus@1.0.0` |
| `alias-match` | catalog | `aur-14` | 200; `uad-hw-prod:aurora-14` |
| `prefix-ranked-below-exact` | catalog | `orbit` | 200; `uad-sw-prod:orbit-editor` |
| `all-terms-must-match` | catalog | `nimbus gpu` | 200; `uad-hw-prod:nimbus-gpu` |
| `non-ascii-kept-verbatim` | catalog | `café` | 200; `uad-sw-prod:cafe` |
| `non-ascii-not-folded` | catalog | `cafe` | 200; no results |
| `no-match-is-empty-not-error` | catalog | `zzzz-no-such` | 200; no results |
| `tenant-a-never-sees-tenant-b-label` | inventory, tenant A | `b-secret-aurora` | 200; no results |
| `tenant-b-sees-own-label` | inventory, tenant B | `b-secret-aurora` | 200; `d2b00001-2222-4222-8222-222222222222`, `e2b00001-2222-4222-8222-222222222222`; ambiguous |
| `inventory-tenant-mismatch` | inventory, tenant A | `aurora` | 403 `UAD_AUTH_TENANT_MISMATCH` |
| `inventory-missing-scope` | inventory, tenant A | `aurora` | 403 `UAD_AUTH_FORBIDDEN` |
| `catalog-missing-scope` | catalog | `aurora` | 403 `UAD_AUTH_FORBIDDEN` |
| `tenant-collector-gets-devices-not-installations` | inventory, tenant A, collector | `render-node` | 200; `d1a00002-1111-4111-8111-111111111111` |
| `tenant-collector-type-installation-forbidden` | inventory, tenant A, collector | `type:installation` | 403 `UAD_AUTH_FORBIDDEN` |
| `tenant-interactive-gets-devices-and-installations` | inventory, tenant A | `render-node` | 200; `d1a00002-1111-4111-8111-111111111111`, `e1a00001-1111-4111-8111-111111111111`; ambiguous |
| `catalog-type-on-inventory-plane-refused` | inventory, tenant A | `type:software_product` | 400 `UAD_REQ_INVALID_FORMAT` (`type_not_on_plane`) |
| `inventory-type-on-catalog-plane-refused` | catalog | `type:device` | 400 `UAD_REQ_INVALID_FORMAT` (`type_not_on_plane`) |
| `inventory-qualifier-on-catalog-refused` | catalog | `label:render-node` | 400 `UAD_REQ_INVALID_FORMAT` (`unknown_qualifier`) |
| `query-too-long` | catalog | `qqqqqqqqqqqqqqqqqqqq… (201 chars)` | 400 `UAD_REQ_INVALID_FORMAT` (`query_too_long`) |
| `query-over-raw-cap-refused-before-normalizing` | catalog | `qqqqqqqqqqqqqqqqqqqq… (801 chars)` | 400 `UAD_REQ_INVALID_FORMAT` (`query_too_long`) |
| `query-at-length-bound` | catalog | `ab ab ab ab ab ab ab… (200 chars)` | 400 `UAD_REQ_INVALID_FORMAT` (`too_many_terms`) |
| `query-200-chars-single-term` | catalog | `xxxxxxxxxxxxxxxxxxxx… (200 chars)` | 200; no results |
| `too-many-terms` | catalog | `aa bb cc dd ee ff gg hh ii` | 400 `UAD_REQ_INVALID_FORMAT` (`too_many_terms`) |
| `eight-terms-allowed` | catalog | `aa bb cc dd ee ff gg hh` | 200; no results |
| `term-too-short` | catalog | `a` | 400 `UAD_REQ_INVALID_FORMAT` (`term_too_short`) |
| `empty-query` | catalog | `   ` | 400 `UAD_REQ_INVALID_FORMAT` (`empty_query`) |
| `boolean-and` | catalog | `nimbus AND gpu` | 400 `UAD_REQ_INVALID_FORMAT` (`boolean_operator`) |
| `boolean-or-symbol` | catalog | `nimbus \|\| gpu` | 400 `UAD_REQ_INVALID_FORMAT` (`boolean_operator`) |
| `lowercase-and-is-a-term` | catalog | `nimbus and` | 200; no results |
| `wildcard` | catalog | `nimb*` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_wildcard`) |
| `regex` | catalog | `/nim.*/` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_wildcard`) |
| `regex-without-wildcard` | catalog | `/nimbus/` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_regex`) |
| `grouping` | catalog | `(nimbus gpu)` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_grouping`) |
| `fuzzy` | catalog | `nimbus~2` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_fuzzy`) |
| `boost` | catalog | `nimbus^3` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_boost`) |
| `negation-prefix` | catalog | `nimbus -gpu` | 400 `UAD_REQ_INVALID_FORMAT` (`unsupported_prefix_operator`) |
| `unbalanced-quote` | catalog | `"nimbus gpu` | 400 `UAD_REQ_INVALID_FORMAT` (`unbalanced_quote`) |
| `unknown-qualifier` | catalog | `owner:alice` | 400 `UAD_REQ_INVALID_FORMAT` (`unknown_qualifier`) |
| `control-character` | catalog | `nimbus\u0000gpu` | 400 `UAD_REQ_INVALID_FORMAT` (`control_character`) |
| `sql-text-is-just-a-term-or-refused` | catalog | `nimbus'; DROP TABLE x;--` | 400 `UAD_REQ_INVALID_FORMAT` (`term_too_short`) |
| `operators-inside-a-phrase-are-text` | catalog | `"orbit editor"` | 200; `uad-sw-prod:orbit-editor` |
| `limit-over-max` | catalog | `nimbus` | 400 `UAD_REQ_INVALID_FORMAT` (`invalid_limit`) |
| `limit-truncates` | catalog | `example` | 200; `uad-hw-prod:aurora-14`, `uad-hw-prod:nimbus-gpu`; ambiguous; total 6 |

## 7. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named case then fails:
- the tenant filter;
- the length bound;
- the boolean-operator check;
- the forbidden-character check;
- the qualifier check;
- the plane type check;
- the ambiguity flag;
- the item-count bound;
- the per-type authorization (a collector then gets installations).

## 8. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Typed results from only the requested plane | the `shared-term-*` cases; `test_every_result_is_typed_and_on_the_requested_plane`; `type_not_on_plane` cases |
| Bound query length | `query-too-long`, `query-over-raw-cap-refused-before-normalizing`, `query-200-chars-single-term`, `too-many-terms`, `eight-terms-allowed`, `term-too-short`; the NFKC length test |
| Reject unsupported syntax | `boolean-and`, `boolean-or-symbol`, `wildcard`, `regex`, `regex-without-wildcard`, `grouping`, `fuzzy`, `boost`, `negation-prefix`, `unbalanced-quote`, `unknown-qualifier`, `control-character` |
| Shared term, ambiguous query and tenant access (testing requirement) | the `shared-term-*`, `ambiguous-*` and `tenant-*` cases (including `tenant-collector-gets-devices-not-installations`); `inventory-tenant-mismatch`; the other-tenant-records test |

## 9. Open items

- **Search route.** Add a search route to the E13-01 route table, and authorize against it as well as each type's route.
- **Per-role scoping.** Inventory search returns every device and installation of the tenant to a principal with `tenant:read`. The per-role device and field scoping of the user data access contract (#519, not on `main` yet) is not applied; it should be once #519 lands.
- **Production backing.** The in-memory index is a reference. Production uses the #1024 trigram and identifier indexes on the same planes, with the inventory under forced RLS.
- **Pagination.** Cursor pagination (E13-01 `pagination`) is not part of this contract.
- **Measured bounds.** The bounds are provisional.
