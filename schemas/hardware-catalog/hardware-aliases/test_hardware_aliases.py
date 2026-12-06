"""Offline tests for the hardware alias contract (#597).

Drives AliasStore with the synthetic fixture: raw/normalized separation,
whitespace collapse, punctuation distinction, same-name-across-OEMs
collisions, documented-identifier override refusal, expired aliases,
case-sensitive part codes, forbidden unit/tenant key refusal, and schema
conformance. Standard library only (Python 3.12+); zero secrets.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # schemas/hardware-catalog/hardware-aliases -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from hardware_aliases import (  # noqa: E402
    REQUIRED_KEYS,
    VALID_ALIAS_TYPES,
    VALID_CURATION_STATUSES,
    VALID_TARGET_ENTITY_TYPES,
    VALID_VERIFICATION_STATES,
    AliasStore,
    check_fixture_metadata,
    normalize_form,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-aliases.json"
ALIASES_DOC = ROOT / "docs" / "planning" / "hardware-catalog" / "hardware-aliases.md"
SCHEMA_PATH = MODULE_DIR / "hardware-aliases.schema.json"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _store(fixture: dict) -> AliasStore:
    store = AliasStore(documented_identifiers=fixture["documented_identifiers"])
    for alias in fixture["aliases"]:
        result = store.register(alias)
        assert result.disposition == "accepted", (alias["alias_id"], result.reason)
    return store


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_collection() -> None:
    fixture = _fixture()
    check_fixture_metadata(fixture)
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["documented_identifiers"]["NVIDIA GeForce GTX 7600 Super 16GB"]


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "raw_value", "raw_payload"):
        assert marker not in rendered, marker


def test_schema_file_describes_the_record() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["type"] == "object"
    assert set(schema["required"]) == set(REQUIRED_KEYS)
    assert schema["additionalProperties"] is False
    properties = schema["properties"]
    assert set(properties["alias_type"]["enum"]) == set(VALID_ALIAS_TYPES)
    assert set(properties["curation_status"]["enum"]) == set(VALID_CURATION_STATUSES)
    assert set(properties["verification_state"]["enum"]) == set(VALID_VERIFICATION_STATES)
    assert set(properties["target"]["properties"]["entity_type"]["enum"]) == set(VALID_TARGET_ENTITY_TYPES)


# -------------------------------------------------------------- normalization

def test_normalization_preserves_case_and_punctuation() -> None:
    assert normalize_form("GTX   7600   Super") == "GTX 7600 Super"
    assert normalize_form("GTX-7600") != normalize_form("GTX 7600")
    assert normalize_form("ZX-8000") != normalize_form("zx-8000")
    assert normalize_form("  padded  name  ") == "padded name"


# -------------------------------------------------------------------- cases

def test_every_fixture_case() -> None:
    fixture = _fixture()
    store = _store(fixture)
    for case in fixture["cases"]:
        expected = case["expected"]
        if "alias_id" in case["input"]:  # registration case
            result = store.register(case["input"])
            assert result.disposition == expected["disposition"], case["case_id"]
            assert result.reason == expected["reason"], case["case_id"]
            if expected["disposition"] == "accepted":
                stored = next(r for r in store.records() if r.alias_id == case["input"]["alias_id"])
                assert stored.raw_form == expected["raw_preserved"], case["case_id"]
                assert stored.normalized_form == expected["normalized_stored"], case["case_id"]
        else:  # lookup case
            lookup = store.lookup(case["input"]["form"], now=case["input"].get("now", ""))
            assert lookup.disposition == expected["disposition"], case["case_id"]
            assert lookup.reason == expected["reason"], case["case_id"]
            assert len(lookup.candidates) == expected["candidate_count"], case["case_id"]
            if "targets" in expected:
                assert {record.target_id for record in lookup.candidates} == set(expected["targets"]), case["case_id"]
            if "expired_count" in expected:
                assert len(lookup.expired) == expected["expired_count"], case["case_id"]


def test_collision_lookup_never_silently_overrides() -> None:
    fixture = _fixture()
    store = _store(fixture)
    lookup = store.lookup("RX 7900")
    assert lookup.ambiguous is True
    assert {record.target_id for record in lookup.candidates} == {
        "model-mfr-a-rx7900",
        "model-mfr-b-rx7900",
    }
    # Both targets remain independently resolvable through their aliases.
    for alias_id in ("alias-rx-oem-a", "alias-rx-oem-b"):
        assert any(record.alias_id == alias_id for record in lookup.candidates)


def test_raw_and_normalized_forms_stored_separately() -> None:
    fixture = _fixture()
    store = _store(fixture)
    records = {record.alias_id: record for record in store.records()}
    gtx = records["alias-gtx-oem-01"]
    assert gtx.raw_form == "GTX 7600 Super"
    assert gtx.normalized_form == "GTX 7600 Super"


def test_expired_alias_stays_recorded_but_unresolvable() -> None:
    fixture = _fixture()
    store = _store(fixture)
    lookup = store.lookup("Legacy GTX 7600", now="2026-06-01T12:00:00Z")
    assert lookup.disposition == "expired"
    assert lookup.candidates == ()
    assert [record.alias_id for record in lookup.expired] == ["alias-historical-01"]
    # Before expiry it resolves normally.
    live = store.lookup("Legacy GTX 7600", now="2024-06-01T12:00:00Z")
    assert live.disposition == "resolved"


def test_forbidden_keys_refused_via_sibling_guard() -> None:
    fixture = _fixture()
    store = _store(fixture)
    for forbidden in ("serial_number", "device_id", "tenant_id", "user_id", "raw_payload"):
        payload = {
            "alias_id": f"alias-forbidden-{forbidden}",
            "raw_form": "Forbidden Alias",
            "normalized_form": "Forbidden Alias",
            "locale": "en-US",
            "source": {"source_id": "synthetic:oem-sheet", "recorded_at": "2026-02-06T00:00:00Z"},
            "validity": {"effective_from": "2026-02-06T00:00:00Z", "effective_until": None},
            "target": {"entity_type": "model", "target_id": "model-forbidden"},
            "alias_type": "oem",
            "curation_status": "curated",
            "verification_state": "verified",
            forbidden: "synthetic-forbidden-value",
        }
        result = store.register(payload)
        assert result.disposition == "refused", forbidden
        assert result.reason == "forbidden_unit_keys", forbidden


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return ALIASES_DOC.read_text(encoding="utf-8")


def test_doc_fields_table_matches_schema_required_keys() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN fields -->", 1)[1].split("<!-- END fields -->", 1)[0]
    fields: list[str] = []
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) >= 2 and cells[0] and not cells[0].startswith("-") and cells[0] != "Field":
            fields.append(cells[0])
    assert set(fields) == set(REQUIRED_KEYS), (fields, REQUIRED_KEYS)


def test_doc_records_normalization_and_collision_rules() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN normalization -->", 1)[1].split("<!-- END normalization -->", 1)[0]
    assert "GTX-7600" in block and "never equals" in block
    assert "ZX-8000" in block and "case-sensitive" in block
    collisions = doc.split("<!-- BEGIN collisions -->", 1)[1].split("<!-- END collisions -->", 1)[0]
    for phrase in ("multiple candidates", "would_override_documented_identifier", "alias_expired"):
        assert phrase in collisions, phrase
    assert "forbidden_unit_keys" in doc


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (ALIASES_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
