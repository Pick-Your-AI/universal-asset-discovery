# Software End-of-Life Information (UAD-E10-WP19-T01, #728)

Published end-of-support and end-of-life dates for a product release, by product, version, edition, platform and support contract. Spec: [`docs/planning/software-catalog/end-of-life-information.md`](../../../docs/planning/software-catalog/end-of-life-information.md).

- **Unknown is never filled in.** An unavailable date is `unknown`, never defaulted or inferred.
- **Granularity is kept.** A year-only date stays a year, as an interval, never padded to a day. Date-only values keep the source's time zone (or `null`); instants carry their offset.
- **Extended support is separate.** It is its own contract (naming its offering) and date type, and never answers a standard-support question. One release may carry several contracts.
- **Origins stay distinct.** Published claims (`submitted`, `observed`) decide. `inferred` claims are listed beside them, and decide only when nothing is published.
- **Disagreements are surfaced.** Non-overlapping published dates are `disputed`, with every claim shown.
- **Corrections are appended.** A correction comes from the same source with the same origin. The corrected claim stays in the history, and late corrections are allowed.
- **The most specific claim decides.** For an edition or platform, its own published claim decides over an all-editions (`"*"`) claim, which is still listed.
- **No installation data.** Device, installation, tenant, user and serial keys are refused at any depth.

Files: `end_of_life_information.py` (store and resolver), `test_end_of_life_information.py`, `end-of-life-information.schema.json`. There is no `__init__.py`; the module is imported flat, as in the sibling directories.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/end-of-life-information/
```
