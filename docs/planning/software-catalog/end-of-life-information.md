# Software End-of-Life Information (`UAD-E10-WP19-T01`)

Status: versioned contract `1.0.0`. Implementation in [`schemas/software-catalog/end-of-life-information/`](../../../schemas/software-catalog/end-of-life-information/).

Fixture: [`tests/fixtures/uad/software-catalog/end-of-life-information.json`](../../../tests/fixtures/uad/software-catalog/end-of-life-information.json) (synthetic). Subtask `UAD-E10-WP19-T01-ST01` (#749).

## 1. Purpose and rules

This contract records published end-of-support and end-of-life dates for a product release, by product, version, edition, platform and support contract. Each date carries its type, granularity and time zone, its source, and its correction history. `software_catalog` stores product and release claims, never device installations.

1. **Unavailable is unknown.** A claim may state that a date is not published (`availability: "unknown"`, `date: null`), and a question with no claim resolves to `unknown`. Nothing is defaulted, padded or inferred.
2. **Granularity is kept.** A year-only date stays a year, covering the whole year as an interval; it is never turned into the first or last day of that year. Month and day work the same way.
   - A date-only value keeps the source's stated time zone, or `null` when the source states none. It is never assumed to be UTC.
   - An instant must carry its own offset, and its `timezone` field is `null`.
3. **Extended support is its own contract.** Every claim belongs to one support contract:
   - `standard`;
   - `extended`, which must name its offering;
   - `long_term`.

   Extended support uses the date type `end_of_extended_support`, which only an `extended` contract may carry. It therefore never answers a question about standard support.
4. **Distinct contracts on one release.** The same release may carry several contracts, and each is resolved on its own.
5. **Claim origins stay distinct.**
   - Published claims (`submitted`, `observed`) decide.
   - `inferred` claims (which need an `inference_basis`) are listed beside them, and decide only when nothing is published (`inferred_only`).
6. **Disagreements are surfaced.**
   - Published claims whose date intervals do not overlap are `disputed`: every claim is shown and no date is chosen.
   - Overlapping intervals agree, and the narrowest date is reported.
   - Two instants are compared in UTC. An instant and a date-only value are compared at the instant's own wall-clock time, so "23:59 on 30 April, Pacific" agrees with "30 April".
7. **Corrections are appended.** A correction is a new claim that names the claim it corrects, for the same key (release, edition, platform, contract, date type), recorded no earlier than it. The corrected claim stays, marked `superseded_by`, and `history()` returns the chain.
   - **Same source, same origin.** A correction must come from the same source and keep the same origin. Another source's date is registered as its own claim, so it surfaces as a disagreement instead of silently superseding (`correction_from_other_source`, `correction_changes_origin`).
   - A correction may arrive after the date itself (late correction).
   - A claim can be corrected only once; correct the latest claim in the chain instead.
8. **Scope.**
   - An edition or platform of `"*"` means the source states the claim for all of them, and it answers a question about a specific one.
   - A claim for one edition never answers another.
   - `null` means "not stated", and answers only a `null` question.
   - **The most specific published claims decide.** A claim is more specific for each of edition and platform it states rather than `"*"`. For example, a product-wide date plus a later date for one edition gives that edition its own date. The less specific claims are not hidden: they are listed in `general_claims`.
9. **No installation data.** Installation, device, tenant, user and serial keys are refused at any depth, using the #714 forbidden-key scan.

## 2. Input contract

All operations go through `EndOfLifeStore.apply()`, with `target_collection: "software_catalog"`.

| Operation | Input |
|---|---|
| `register_contract` | `contract {contract_id, kind (standard, extended, long_term), name, offering}`; `offering` is required for `extended` |
| `register_claim` | `claim {claim_id, product_id (UUID), version_id (UUID, #714), edition, platform ("*", a value or null), contract_id, date_type, availability (published, unknown), date {value, granularity (year, month, day, instant), timezone} or null, claim_origin (submitted, observed, inferred), inference_basis (inferred only), source {source_id, url, published_at}, recorded_at (ISO-8601 UTC)}` |
| `correct_claim` | `corrects` (the claim ID) and a `claim` with the same key, recorded no earlier |
| `resolve` | `query {product_id, version_id, edition, platform, contract_id, date_type}` |

**Date types:** `end_of_active_support`, `end_of_security_support` and `end_of_life`, for `standard` and `long_term` contracts; `end_of_extended_support`, for `extended` contracts only.

## 3. Output contract

| Operation | Output |
|---|---|
| any operation, accepted | `{disposition: accepted, reason: ok, record: {contract_version: "1.0.0", collection: "software_catalog", contract | claim | resolution}}`, with exactly one body |
| any operation, refused | `{disposition: refused, reason}`, plus `forbidden_fields` for the installation boundary; no `record` |
| `resolution` | `{status, date, decided_by, claims, disagreements, inferred, general_claims, contract, query}` |

**Resolution statuses:**

| Status | Meaning |
|---|---|
| `known` | published claims agree; `date` is the narrowest |
| `unknown` | no claim, or only claims that the date is unavailable |
| `disputed` | published claims disagree; `date` is null, and `disagreements` lists the pairs |
| `inferred_only` | only inferred claims exist; `date` is theirs, and the status says so |

Each listed claim shows its origin, availability, date, source, `recorded_at` and correction `history`. The JSON schema, [`end-of-life-information.schema.json`](../../../schemas/software-catalog/end-of-life-information/end-of-life-information.schema.json), describes `record`. A test checks, for every accepted output in every case, that its keys match the schema's record, claim, contract and resolution keys.

**Refusal reasons:**

| Area | Reasons |
|---|---|
| shape | `invalid_contract_shape`, `duplicate_contract`, `invalid_claim_shape`, `duplicate_claim` |
| contracts and claims | `extended_support_needs_offering`, `invalid_release_reference`, `invalid_scope`, `unknown_contract`, `invalid_date_type`, `date_type_not_for_contract` |
| dates | `invalid_availability`, `unknown_date_has_value`, `missing_date`, `invalid_date`, `granularity_mismatch`, `instant_carries_its_offset`, `invalid_timezone` |
| provenance | `invalid_claim_origin`, `missing_source`, `invalid_recorded_at`, `inferred_claim_needs_basis` |
| corrections | `corrected_claim_not_found`, `claim_already_corrected`, `correction_changes_key`, `correction_predates_claim`, `correction_from_other_source`, `correction_changes_origin` |
| boundary | `forbidden_installation_or_tenant_data`, `forbidden_target_collection`, `unknown_operation` |

## 4. Cases

Every case first registers three contracts: `c-standard` (standard), `c-esu` (extended, with a named offering) and `c-lts` (long term). Questions are about edition `pro` on platform `windows` unless a case says otherwise. The expected results were written by hand from this specification.

### `year_only_date_stays_a_year`

A year-only end-of-life date is kept as the year 2027, never padded to a day.

1. register `eol-year` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027` (year) → accepted
2. resolve c-standard / end_of_life / edition pro → **known**, `2027` (year), decided by `eol-year`

### `year_and_day_in_that_year_agree`

A day inside the published year agrees with it; the narrowest date is reported.

1. register `eol-year` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027` (year) → accepted
2. register `eol-day` observed from `synthetic-release-notes`, end_of_life on c-standard = `2027-06-30` (day) → accepted
3. resolve c-standard / end_of_life / edition pro → **known**, `2027-06-30` (day), decided by `eol-day`

### `year_and_day_outside_it_disagree`

A day outside the published year is a disagreement; both claims are shown and no date is chosen.

1. register `eol-year` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027` (year) → accepted
2. register `eol-day` observed from `synthetic-release-notes`, end_of_life on c-standard = `2028-01-15` (day) → accepted
3. resolve c-standard / end_of_life / edition pro → **disputed**, no date, disagreement [['eol-day', 'eol-year']]

### `extended_offering_is_not_standard_support`

Extended support is its own contract and date type; it never answers a standard-support question.

1. register `std-eol` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-04-30` (day) → accepted
2. register `esu-end` submitted from `synthetic-vendor-lifecycle-page`, end_of_extended_support on c-esu = `2029-04-30` (day) → accepted
3. resolve c-standard / end_of_life / edition pro → **known**, `2026-04-30` (day), decided by `std-eol`
4. resolve c-esu / end_of_extended_support / edition pro → **known**, `2029-04-30` (day), decided by `esu-end`
5. resolve c-standard / end_of_extended_support / edition pro → **unknown**, no date
6. register `bad-esu-on-standard` submitted from `synthetic-vendor-lifecycle-page`, end_of_extended_support on c-standard = `2029-04-30` (day) → refused (`date_type_not_for_contract`)

### `late_correction_keeps_history`

A correction recorded after the published date replaces it in resolution; the original stays in the history. A correction must come from the same source with the same origin; another source's date is its own claim and surfaces as a disagreement.

1. register `eol-first` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-03-31` (day) → accepted
2. correct `eol-first` with `eol-corrected` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-04-30` (day) → accepted
3. resolve c-standard / end_of_life / edition pro → **known**, `2026-04-30` (day), decided by `eol-corrected`
4. correct `eol-first` with `eol-again` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-05-31` (day) → refused (`claim_already_corrected`)
5. correct `eol-corrected` with `eol-other-contract` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-lts = `2026-05-31` (day) → refused (`correction_changes_key`)
6. correct `eol-corrected` with `eol-backdated` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-05-31` (day) → refused (`correction_predates_claim`)
7. correct `eol-corrected` with `eol-other-source` submitted from `synthetic-third-party-tracker`, end_of_life on c-standard = `2026-09-30` (day) → refused (`correction_from_other_source`)
8. correct `eol-corrected` with `eol-as-inferred` inferred from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-09-30` (day) → refused (`correction_changes_origin`)
9. register `eol-third-party` observed from `synthetic-third-party-tracker`, end_of_life on c-standard = `2026-09-30` (day) → accepted
10. resolve c-standard / end_of_life / edition pro → **disputed**, no date, disagreement [['eol-corrected', 'eol-third-party']]

### `same_release_distinct_support_contracts`

One release carries a standard and a long-term contract with different end-of-life dates; each resolves on its own.

1. register `std-eol` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-04-30` (day) → accepted
2. register `lts-eol` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-lts = `2031-04-30` (day) → accepted
3. resolve c-standard / end_of_life / edition pro → **known**, `2026-04-30` (day), decided by `std-eol`
4. resolve c-lts / end_of_life / edition pro → **known**, `2031-04-30` (day), decided by `lts-eol`

### `unavailable_date_is_unknown`

No claim, or a claim that the date is not published, resolves to unknown.

1. resolve c-standard / end_of_life / edition pro → **unknown**, no date
2. register `eol-unpublished` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard (unknown) → accepted
3. resolve c-standard / end_of_life / edition pro → **unknown**, no date
4. register `eol-unknown-with-value` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027` (year) → refused (`unknown_date_has_value`)

### `inferred_claims_stay_separate`

A published claim decides; an inferred claim is listed beside it. With only an inferred claim the status says so.

1. register `eol-inferred` inferred from `synthetic-cadence-model`, end_of_life on c-standard = `2027-12-31` (day) → accepted
2. resolve c-standard / end_of_life / edition pro → **inferred_only**, `2027-12-31` (day), decided by `eol-inferred`, inferred ['eol-inferred']
3. register `eol-published` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-06-30` (day) → accepted
4. resolve c-standard / end_of_life / edition pro → **known**, `2027-06-30` (day), decided by `eol-published`, inferred ['eol-inferred']
5. register `eol-inferred-no-basis` inferred from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-12-31` (day) → refused (`inferred_claim_needs_basis`)

### `edition_and_platform_scope`

A claim for every edition answers a specific edition; a claim for one edition never answers another; for that edition, its own published claim decides and the all-editions claim is listed.

1. register `eol-enterprise` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2028-01-31` (day), edition enterprise → accepted
2. resolve c-standard / end_of_life / edition pro → **unknown**, no date
3. resolve c-standard / end_of_life / edition enterprise → **known**, `2028-01-31` (day), decided by `eol-enterprise`
4. register `eol-all-editions` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-01-31` (day) → accepted
5. resolve c-standard / end_of_life / edition pro → **known**, `2027-01-31` (day), decided by `eol-all-editions`
6. resolve c-standard / end_of_life / edition enterprise → **known**, `2028-01-31` (day), decided by `eol-enterprise`, general claims ['eol-all-editions']

### `timezone_and_instant`

A date-only value keeps its stated time zone; an instant carries its offset and agrees with the same local day.

1. register `eol-day-pacific` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2026-04-30` (day) → accepted
2. register `eol-instant` observed from `synthetic-release-notes`, end_of_life on c-standard = `2026-04-30T23:59:59-07:00` (instant) → accepted
3. resolve c-standard / end_of_life / edition pro → **known**, `2026-04-30T23:59:59-07:00` (instant), decided by `eol-instant`

### `malformed_dates_refused`

Granularity and value must match, an instant needs an offset, impossible dates are refused.

1. register `bad-1` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-06` (year) → refused (`granularity_mismatch`)
2. register `bad-2` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-06-30T23:59:59` (instant) → refused (`granularity_mismatch`)
3. register `bad-3` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-06-30T23:59:59Z` (instant) → refused (`instant_carries_its_offset`)
4. register `bad-4` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-02-30` (day) → refused (`invalid_date`)
5. register `bad-5` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027-06-30` (day) → refused (`invalid_timezone`)
6. register `bad-6` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-unknown = `2027` (year) → refused (`unknown_contract`)

### `installation_data_refused`

Device installation keys are refused at any depth: the catalog stores release claims only.

1. register `eol-with-install` submitted from `synthetic-vendor-lifecycle-page`, end_of_life on c-standard = `2027` (year) → refused (`forbidden_installation_or_tenant_data`)

## 5. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named case then fails:

| Removed rule | Case that fails |
|---|---|
| disagreement detection | `year_and_day_outside_it_disagree` |
| extended date type limited to extended contracts | `extended_offering_is_not_standard_support` |
| correct a claim only once | `late_correction_keeps_history` |
| a correction comes from the same source | `late_correction_keeps_history` |
| the most specific claims decide | `edition_and_platform_scope` |
| inferred claims kept separate | `inferred_claims_stay_separate` |
| edition and platform scope | `edition_and_platform_scope` |
| granularity check | `malformed_dates_refused` |
| comparing an instant at its own wall clock | `timezone_and_instant` |
| an unknown date carries no value | `unavailable_date_is_unknown` |

## 6. Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/end-of-life-information/
```

## 7. Dependencies and open items

- **#714 (software versions).** Supplies `version_id` and the forbidden-key scan.
- **Phase 3.** Identity and ingest wiring follows when the integrated catalog consumes approved identity and ingest contracts (as the work item states).
- **Unchecked inputs.** The time-zone field is checked for syntax only, not against the IANA zone database. `version_id` is not checked against the #714 version store.
- **Fiscal and quarter dates.** Publisher fiscal-year or quarter dates (for example "Q3 FY27") are not a granularity here; they need a source-specific mapping before they can be recorded.
