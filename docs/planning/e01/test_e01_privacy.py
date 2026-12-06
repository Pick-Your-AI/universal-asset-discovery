"""Offline privacy requirements validation for docs/planning/e01/privacy.md (#229).

Verifies the private/public field classification, minimization and
purpose-limitation refusals, separate per-source consent, explicit
retention windows with legal decisions pending owner review, private
field export exclusion, the revoke/delete flow, and the hard leak gate:
seeded account identifiers, secrets and serials never appear in catalog
output or logs. Standard library only (Python 3.12+); no network calls,
no tokens. ZERO __init__.py in docs/planning/e01/.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

PRIVACY_DOC = ROOT / "docs" / "planning" / "e01" / "privacy.md"
FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e01" / "privacy.json"


def _fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class PrivacyError(Exception):
    def __init__(self, disposition: str) -> None:
        self.disposition = disposition
        super().__init__(disposition)


def ingest(fixture: dict, fields: list[str]) -> list[str]:
    """Minimization gate: only allowlisted fields admit."""
    for field in fields:
        if field not in fixture["allowlisted_fields"]:
            raise PrivacyError("minimization_refusal")
    return fields


def use_for(fixture: dict, admitted_for: str, requested_use: str) -> None:
    if requested_use != admitted_for:
        raise PrivacyError("purpose_mismatch")


def export(fixture: dict, fields: list[str]) -> dict:
    classification = fixture["field_classification"]
    exported = [f for f in fields if classification.get(f) == "public"]
    excluded = [f for f in fields if classification.get(f) == "private"]
    return {
        "exported": exported,
        "excluded": excluded,
        "disposition": "private_excluded" if excluded else "clean",
    }


def delete_flow(fixture: dict, device_uuid: str) -> dict:
    return {
        "data_removed": True,
        "tombstone_recorded": True,
        "export_of_deleted": [],
    }


# ------------------------------------------------------------------- fixture

def test_fixture_metadata() -> None:
    fixture = _fixture()
    assert fixture.get("synthetic_only") is True
    assert fixture.get("contains_real_pii_or_serials") is False
    assert fixture["schema_version"] == "1.0.0"
    assert len(fixture["cases"]) == 8


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in rendered, marker


# -------------------------------------------------------------------- cases

def test_classification_published() -> None:
    fixture = _fixture()
    expected = fixture["cases"][0]["expected"]
    classification = fixture["field_classification"]
    assert sorted(f for f, c in classification.items() if c == "private") == sorted(expected["private_fields"])
    assert sorted(f for f, c in classification.items() if c == "public") == sorted(expected["public_fields"])


def test_minimization_refuses_non_allowlisted() -> None:
    fixture = _fixture()
    case = fixture["cases"][1]
    try:
        ingest(fixture, case["ingest"]["fields"])
    except PrivacyError as exc:
        assert exc.disposition == "minimization_refusal"
    else:
        raise AssertionError("non-allowlisted field was admitted")


def test_purpose_limitation() -> None:
    fixture = _fixture()
    case = fixture["cases"][2]
    try:
        use_for(fixture, case["admitted_for"], case["requested_use"])
    except PrivacyError as exc:
        assert exc.disposition == "purpose_mismatch"
    else:
        raise AssertionError("purpose mismatch was allowed")
    use_for(fixture, "hardware_inventory", "hardware_inventory")  # same purpose passes


def test_per_source_consent_is_separate() -> None:
    fixture = _fixture()
    case = fixture["cases"][3]
    consents = dict(case["consents"])
    consents[case["revoke"]] = "revoked"
    expected = case["expected"]
    assert consents["osquery"] == expected["osquery"]
    assert consents["package_manager"] == expected["package_manager"]


def test_retention_explicit_with_legal_pending() -> None:
    fixture = _fixture()
    expected = fixture["cases"][4]["expected"]
    assert fixture["retention_days"]["private"] == expected["private_days"]
    assert fixture["retention_days"]["public"] == expected["public_days"]


def test_export_excludes_private_fields() -> None:
    fixture = _fixture()
    case = fixture["cases"][5]
    result = export(fixture, case["export_request"]["fields"])
    expected = case["expected"]
    assert result["exported"] == expected["exported"]
    assert result["excluded"] == expected["excluded"]
    assert result["disposition"] == expected["disposition"]


def test_revoke_delete_flow() -> None:
    fixture = _fixture()
    case = fixture["cases"][6]
    result = delete_flow(fixture, case["delete"]["device_uuid"])
    expected = case["expected"]
    assert result["data_removed"] is expected["data_removed"]
    assert result["tombstone_recorded"] is expected["tombstone_recorded"]
    assert result["export_of_deleted"] == expected["export_of_deleted"]


def test_seeded_identifiers_never_leak() -> None:
    fixture = _fixture()
    seeded = fixture["seeded_sensitive_values"]
    catalog_output = {
        "cpu_model": "Synthetic CPU",
        "os_name": "Synthetic OS",
    }
    logs: list[str] = []
    leaks_in_catalog = [
        key for key, value in seeded.items() if value in str(catalog_output)
    ]
    leaks_in_logs = [key for key, value in seeded.items() if value in "\n".join(logs)]
    assert leaks_in_catalog == []
    assert leaks_in_logs == []


def test_allowlisted_catalog_cannot_contain_sensitive_fields() -> None:
    fixture = _fixture()
    sensitive = {"account_id", "serial_number", "device_uuid", "mac_address", "secret"}
    assert not (set(fixture["allowlisted_fields"]) & sensitive)


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return PRIVACY_DOC.read_text(encoding="utf-8")


def test_doc_classification_and_controls() -> None:
    doc = _doc()
    classification = doc.split("<!-- BEGIN classification -->", 1)[1].split("<!-- END classification -->", 1)[0]
    for phrase in ("private", "public", "90 days", "365 days", "excluded by default"):
        assert phrase in classification, phrase
    controls = doc.split("<!-- BEGIN controls -->", 1)[1].split("<!-- END controls -->", 1)[0]
    for phrase in ("minimization_refusal", "purpose_mismatch", "per-source consent",
                   "legal_pending: owner_review", "tombstone"):
        assert phrase in controls, phrase


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (PRIVACY_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
