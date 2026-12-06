# Device observations (UAD-E07-WP09-T01, #514)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Depends on user-device relationships (#245), the observation envelope (#251) and device registration (#499). Uses the historical observation model (#286) for corrections and as-of reads. Named gate: the ingestion envelope version (#251, `schema_version` 2.0.0) and the PostgreSQL migration interfaces.

- [`device_observations.py`](device_observations.py): observation store.
- [`test_device_observations.py`](test_device_observations.py): tests, including negative controls and an integration with the real #499 registration service.

## Stored record

`observation_id`, `tenant_id`, `device_uuid`, `subject`, `source_id`, `source_record_id`, `observed_at_as_sent`, `observed_at_utc`, `incoming_offset`, `time_source` (`device`, `collector`, `source_record`, `none`), `time_uncertainty` (`kind`, `seconds`), `ingested_at` (UTC), `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `confidence_tier`, `quality`, `kind` (`observation` or `correction`), `supersedes`.

## Admission and quarantine

Refused input goes to a quarantine unchanged, with a reason, and never enters the history:

| Reason | Cause |
|---|---|
| `missing_identity` | no `device_uuid`, or not a UUID |
| `unknown_device` | not a registered device of this tenant (#499) |
| `time_without_offset` | `observed_at` has no explicit offset |
| `malformed_time` | `observed_at` cannot be parsed |
| `divergent_record` | same source record with a different payload (send a correction instead) |

An identical repeat of a source record is a `duplicate` and changes nothing.

## Times

- `observed_at` is kept in UTC (`observed_at_utc`) together with the string as sent and its `incoming_offset` (for example `+05:30` or `Z`).
- `time_source` and the source's `uncertainty_seconds` are kept (`time_uncertainty.kind: reported`).
- More than 300 seconds after ingestion is `future_skew`, with the skew in seconds; the time is kept as reported and never moved, so the observation is not visible for valid times before it.
- A null `observed_at` is stored with `time_uncertainty.kind: missing` and is never placed in valid time.

## Corrections and as-of views

Through the #286 history: a correction supersedes the earlier observation, which stays unchanged and traceable (auditors see the full chain, members only the current record). `as_of(valid_at, known_at)` is deterministic, and a late arrival never changes an earlier `known_at` answer.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/device-observations/
python3 -B schemas/user-data/device-observations/device_observations.py
```

Synthetic and in memory. No database. These tests do not show policy or legal compliance.
