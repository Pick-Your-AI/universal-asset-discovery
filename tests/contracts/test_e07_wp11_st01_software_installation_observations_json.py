"""Offline contract tests for UAD-E07-WP11-T01-ST01 (#548).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/software-installation-observations.json``
against ``schemas/user-data/software-installation-observations/software_installation_observations.py``
and validates every planned positive, negative/refusal, and boundary/edge case:

- All 6 documented ST01 cases (``sw-01-install-and-upgrade-replay`` through
  ``sw-06-upgrade-without-previous-refused-unless-partial``) replay cleanly with
  exact expected installed identities, scope stats, explicit removals, or
  fail-closed error reasons
- Install + upgrade replay shares one installation identity
  ``(source_namespace, package, scope, architecture)`` and preserves optional
  ``catalog_link`` pointers without duplicating catalog definitions
- Coexisting architectures (``amd64`` and ``arm64``) are tracked as distinct
  installation identities
- Partial snapshots merge new sightings without deleting prior sightings or
  inferring uninstalls from missing scan evidence; full snapshots replace the
  device list atomically on valid input
- Explicit ``uninstall`` sightings remove only the targeted installation
  identity, leave sibling architectures/scopes/namespaces intact, and preserve
  the uninstall sighting separately in ``explicit_removals()``
- Catalog definition keys (``name``, ``vendor``, ``publisher``, ``description``,
  ``license``, ``license_url``, ``homepage``, ``website``, ``download_url``,
  ``category``) are rejected on sightings and documents (fail closed)
- Upgrades without ``previous_version`` are refused unless
  ``partial_snapshot`` is ``True``

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "user-data").is_dir(), "schemas/user-data marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "software-installation-observations.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "user-data"
    / "software-installation-observations"
    / "software_installation_observations.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "software-installation-observations.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP11-T01-ST01.md"
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "user-data"
    / "software-installation-observations"
    / "test_software_installation_observations.py"
)

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e07_wp11_t01_software_installation_observations", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_SW_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _SW_MOD
_MOD_SPEC.loader.exec_module(_SW_MOD)

CONTRACT_VERSION_STR: str = _SW_MOD.CONTRACT_VERSION_STR
FORBIDDEN_CATALOG_DEFINITION_KEYS: tuple[str, ...] = _SW_MOD.FORBIDDEN_CATALOG_DEFINITION_KEYS
SIGHTING_KINDS: tuple[str, ...] = _SW_MOD.SIGHTING_KINDS
SCOPES: tuple[str, ...] = _SW_MOD.SCOPES
DeviceSoftwareLedger = _SW_MOD.DeviceSoftwareLedger
SoftwareObservationError = _SW_MOD.SoftwareObservationError
SoftwareSighting = _SW_MOD.SoftwareSighting
find_catalog_definition_keys = _SW_MOD.find_catalog_definition_keys
load_document = _SW_MOD.load_document
validate_document = _SW_MOD.validate_document
validate_sighting = _SW_MOD.validate_sighting

EXPECTED_CASE_IDS = (
    "sw-01-install-and-upgrade-replay",
    "sw-02-coexisting-architectures",
    "sw-03-partial-scan-infer-no-deletion",
    "sw-04-explicit-uninstall-one-identity",
    "sw-05-catalog-definition-refused",
    "sw-06-upgrade-without-previous-refused-unless-partial",
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_synthetic_sighting(**overrides: Any) -> dict[str, Any]:
    sighting: dict[str, Any] = {
        "sighting_id": "sw-synthetic-example-1",
        "source_namespace": "winget",
        "package": "synthetic-example-pkg",
        "kind": "install",
        "scope": "user",
        "observed_at": "2026-06-01T12:00:00Z",
        "version": "1.0.0",
        "build": "100",
        "architecture": "amd64",
        "previous_version": None,
        "catalog_link": "catalog/synthetic-example-pkg",
        "partial_snapshot": False,
        "unverified": True,
        "provenance": ["synthetic-scanner"],
    }
    sighting.update(overrides)
    return sighting


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case against DeviceSoftwareLedger and return outcome."""
    device_key = case["device_key"]
    expected = case["expected"]

    if "error" in expected:
        ledger = DeviceSoftwareLedger()
        try:
            for sighting in case["sightings"]:
                ledger.add_sighting(device_key, copy.deepcopy(sighting))
        except SoftwareObservationError as exc:
            return {
                "status": "refused",
                "error": str(exc),
                "sighting_count": len(ledger.sightings(device_key)),
            }
        raise AssertionError(f"{case['case_id']} unexpectedly succeeded")

    ledger = DeviceSoftwareLedger()
    for sighting in case["sightings"]:
        ledger.add_sighting(device_key, copy.deepcopy(sighting))
    if "partial_snapshot_sightings" in case:
        ledger.snapshot(
            device_key,
            copy.deepcopy(case["partial_snapshot_sightings"]),
            partial=True,
        )

    return {
        "status": "accepted",
        "installed_identities": list(ledger.installed_identities(device_key)),
        "scope_stats": ledger.scope_stats(device_key),
        "explicit_removals": [s.to_dict() for s in ledger.explicit_removals(device_key)],
        "sighting_count": len(ledger.sightings(device_key)),
        "document": ledger.to_document(device_key),
    }


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert "synthetic" in FIXTURE_DATA["description"].lower()
    assert isinstance(CASES, list) and len(CASES) == len(EXPECTED_CASE_IDS)

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["device_key"], str) and "synthetic" in case["device_key"]
        assert isinstance(case["sightings"], list) and len(case["sightings"]) > 0
        assert isinstance(case["expected"], dict) and len(case["expected"]) > 0

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "software-installation-observations.json" in prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "software-installation-observations.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"

    assert PARENT_TEST_PATH.is_file()


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    device_key = case["device_key"]
    expected = case["expected"]

    if "error" in expected:
        # Both sighting-level, document-level, and ledger-level APIs must refuse.
        all_problems = []
        for sighting in case["sightings"]:
            all_problems.extend(validate_sighting(copy.deepcopy(sighting)))
        assert any(expected["error"] in msg for msg in all_problems), (
            f"{case_id}: expected {expected['error']!r} in {all_problems}"
        )

        doc = {
            "schema_version": CONTRACT_VERSION_STR,
            "device_key": device_key,
            "sightings": copy.deepcopy(case["sightings"]),
        }
        doc_problems = validate_document(doc)
        assert any(expected["error"] in msg for msg in doc_problems), (
            f"{case_id}: expected {expected['error']!r} in {doc_problems}"
        )
        with pytest.raises(SoftwareObservationError, match=re.escape(expected["error"])):
            load_document(doc)

        outcome = _replay_case(case)
        assert outcome["status"] == "refused"
        assert expected["error"] in outcome["error"]
        assert outcome["sighting_count"] == 0
        return

    for sighting in case["sightings"]:
        assert validate_sighting(sighting) == [], f"{case_id}: invalid sighting {sighting}"
    for sighting in case.get("partial_snapshot_sightings", []):
        assert validate_sighting(sighting) == [], f"{case_id}: invalid partial sighting"

    outcome = _replay_case(case)
    assert outcome["status"] == "accepted"

    if "installed_identities" in expected:
        assert outcome["installed_identities"] == expected["installed_identities"], case_id
    if "installed_count" in expected:
        assert len(outcome["installed_identities"]) == expected["installed_count"], case_id
    if "installed_packages" in expected:
        packages = sorted(identity["package"] for identity in outcome["installed_identities"])
        assert packages == sorted(expected["installed_packages"]), case_id
    if "scope_stats" in expected:
        assert outcome["scope_stats"] == expected["scope_stats"], case_id
    if "explicit_removals" in expected:
        assert outcome["explicit_removals"] == expected["explicit_removals"], case_id
    if "explicit_removal_count" in expected:
        assert len(outcome["explicit_removals"]) == expected["explicit_removal_count"], case_id
    if "removed_identity_architecture" in expected:
        assert outcome["explicit_removals"][0]["architecture"] == expected["removed_identity_architecture"]
        assert outcome["explicit_removals"][0]["kind"] == "uninstall"
    if "sighting_count" in expected:
        assert outcome["sighting_count"] == expected["sighting_count"], case_id

    doc = outcome["document"]
    assert validate_document(doc) == [], case_id
    rebuilt = load_document(copy.deepcopy(doc))
    assert rebuilt.to_document(device_key) == doc, case_id


def test_fixture_digest_and_replay_determinism() -> None:
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    first_run = {case["case_id"]: _replay_case(case) for case in CASES}
    second_run = {case["case_id"]: _replay_case(case) for case in CASES}
    assert first_run == second_run


def test_upgrade_replay_catalog_link_and_provenance_preservation() -> None:
    case = CASES_BY_ID["sw-01-install-and-upgrade-replay"]
    device_key = case["device_key"]
    ledger = DeviceSoftwareLedger()
    for sighting in case["sightings"]:
        ledger.add_sighting(device_key, copy.deepcopy(sighting))

    assert list(ledger.installed_identities(device_key)) == [
        {
            "source_namespace": "winget",
            "package": "synthetic-viewer",
            "scope": "user",
            "architecture": "amd64",
        }
    ]
    assert ledger.scope_stats(device_key) == {"user": 1, "system": 0}
    assert ledger.explicit_removals(device_key) == ()

    sightings = ledger.sightings(device_key)
    assert len(sightings) == 2
    assert sightings[0].version == "1.0.0"
    assert sightings[1].version == "1.1.0"
    assert sightings[1].previous_version == "1.0.0"
    assert sightings[0].catalog_link == "catalog/synthetic-viewer"
    assert sightings[1].catalog_link == "catalog/synthetic-viewer"
    assert sightings[0].unverified is True
    assert sightings[0].provenance == ("winget-list",)
    assert sightings[0].identity() == sightings[1].identity()


def test_coexisting_architectures_scopes_and_namespaces_distinct_identities() -> None:
    case = CASES_BY_ID["sw-02-coexisting-architectures"]
    device_key = case["device_key"]
    ledger = DeviceSoftwareLedger()
    for sighting in case["sightings"]:
        ledger.add_sighting(device_key, copy.deepcopy(sighting))

    assert len(ledger.installed_identities(device_key)) == 2
    assert ledger.scope_stats(device_key) == {"user": 0, "system": 2}

    # Same package/arch in user scope or another namespace is a separate identity.
    ledger.add_sighting(
        device_key,
        _make_synthetic_sighting(
            sighting_id="sw2-user-amd64",
            source_namespace="apt",
            package="synthetic-runtime",
            scope="user",
            architecture="amd64",
            catalog_link=None,
        ),
    )
    ledger.add_sighting(
        device_key,
        _make_synthetic_sighting(
            sighting_id="sw2-winget-system-amd64",
            source_namespace="winget",
            package="synthetic-runtime",
            scope="system",
            architecture="amd64",
            catalog_link=None,
        ),
    )
    assert len(ledger.installed_identities(device_key)) == 4
    assert ledger.scope_stats(device_key) == {"user": 1, "system": 3}


def test_partial_snapshot_merges_idempotently_and_full_snapshot_replaces() -> None:
    case = CASES_BY_ID["sw-03-partial-scan-infer-no-deletion"]
    device_key = case["device_key"]
    ledger = DeviceSoftwareLedger()
    for sighting in case["sightings"]:
        ledger.add_sighting(device_key, copy.deepcopy(sighting))

    ledger.snapshot(device_key, copy.deepcopy(case["partial_snapshot_sightings"]), partial=True)
    # Re-applying the same partial snapshot deduplicates by sighting_id.
    ledger.snapshot(device_key, copy.deepcopy(case["partial_snapshot_sightings"]), partial=True)
    assert [s.sighting_id for s in ledger.sightings(device_key)] == ["sw3-a", "sw3-b"]
    assert ledger.explicit_removals(device_key) == ()

    # Invalid full snapshot must fail closed without replacing existing state.
    bad_snapshot = [_make_synthetic_sighting(sighting_id="sw-bad-snap", kind="reinstall")]
    with pytest.raises(SoftwareObservationError, match="kind must be one of"):
        ledger.snapshot(device_key, bad_snapshot, partial=False)
    assert [s.sighting_id for s in ledger.sightings(device_key)] == ["sw3-a", "sw3-b"]

    # Valid full snapshot replaces the device list.
    replacement = [_make_synthetic_sighting(sighting_id="sw3-full-replace", package="synthetic-tool-c")]
    ledger.snapshot(device_key, replacement, partial=False)
    assert [s.sighting_id for s in ledger.sightings(device_key)] == ["sw3-full-replace"]
    assert ledger.installed_identities(device_key) == (
        {
            "source_namespace": "winget",
            "package": "synthetic-tool-c",
            "scope": "user",
            "architecture": "amd64",
        },
    )


def test_explicit_uninstall_and_reinstall_fold_in_event_order() -> None:
    case = CASES_BY_ID["sw-04-explicit-uninstall-one-identity"]
    device_key = case["device_key"]
    ledger = DeviceSoftwareLedger()
    for sighting in case["sightings"]:
        ledger.add_sighting(device_key, copy.deepcopy(sighting))

    assert list(ledger.installed_identities(device_key)) == [
        {
            "source_namespace": "apt",
            "package": "synthetic-runtime",
            "scope": "system",
            "architecture": "arm64",
        }
    ]
    removals = ledger.explicit_removals(device_key)
    assert len(removals) == 1
    assert removals[0].sighting_id == "sw4-uninstall-amd64"
    assert removals[0].architecture == "amd64"

    # Reinstalling amd64 sets it back to installed while preserving the prior uninstall sighting.
    ledger.add_sighting(
        device_key,
        _make_synthetic_sighting(
            sighting_id="sw4-reinstall-amd64",
            source_namespace="apt",
            package="synthetic-runtime",
            kind="install",
            scope="system",
            architecture="amd64",
            observed_at="2026-02-08T09:00:00Z",
            catalog_link=None,
        ),
    )
    assert len(ledger.installed_identities(device_key)) == 2
    assert len(ledger.explicit_removals(device_key)) == 1


@pytest.mark.parametrize("forbidden_key", FORBIDDEN_CATALOG_DEFINITION_KEYS)
def test_all_forbidden_catalog_definition_keys_refused(forbidden_key: str) -> None:
    sighting = _make_synthetic_sighting(sighting_id=f"sw-bad-{forbidden_key}")
    sighting[forbidden_key] = f"synthetic-{forbidden_key}-value"

    assert find_catalog_definition_keys(sighting) == [forbidden_key]
    problems = validate_sighting(sighting)
    assert any("unknown sighting fields" in msg for msg in problems)
    assert any("catalog definition keys not allowed in user_data" in msg for msg in problems)

    ledger = DeviceSoftwareLedger()
    with pytest.raises(SoftwareObservationError, match="catalog definition keys not allowed in user_data"):
        ledger.add_sighting("device-synthetic-edge-01", sighting)

    # Nested forbidden keys inside a document are also detected by find_catalog_definition_keys.
    nested_doc = {
        "schema_version": CONTRACT_VERSION_STR,
        "device_key": "device-synthetic-edge-01",
        "sightings": [_make_synthetic_sighting()],
        "extra_block": [{forbidden_key: "synthetic-nested"}],
    }
    doc_problems = validate_document(nested_doc)
    assert any("catalog definition keys not allowed in user_data" in msg for msg in doc_problems)


def test_upgrade_previous_version_rule_and_partial_exception() -> None:
    case = CASES_BY_ID["sw-06-upgrade-without-previous-refused-unless-partial"]
    device_key = case["device_key"]
    bad_upgrade = copy.deepcopy(case["sightings"][0])
    assert bad_upgrade["kind"] == "upgrade"
    assert bad_upgrade["previous_version"] is None
    assert bad_upgrade["partial_snapshot"] is False

    problems = validate_sighting(bad_upgrade)
    assert problems == ["upgrade sighting requires previous_version unless the snapshot is partial"]

    ledger = DeviceSoftwareLedger()
    with pytest.raises(SoftwareObservationError, match="requires previous_version"):
        ledger.add_sighting(device_key, bad_upgrade)

    # Allowed when partial_snapshot is True, or when previous_version is provided.
    partial_upgrade = copy.deepcopy(bad_upgrade)
    partial_upgrade["partial_snapshot"] = True
    assert validate_sighting(partial_upgrade) == []
    ledger.add_sighting(device_key, partial_upgrade)

    full_upgrade = copy.deepcopy(bad_upgrade)
    full_upgrade["sighting_id"] = "sw6-upgrade-with-prev"
    full_upgrade["previous_version"] = "1.0.0"
    assert validate_sighting(full_upgrade) == []
    ledger.add_sighting(device_key, full_upgrade)
    assert len(ledger.sightings(device_key)) == 2


def test_malformed_inputs_types_and_duplicate_ids_fail_closed() -> None:
    assert validate_sighting("not-an-object") == ["sighting must be an object"]
    assert validate_document(["not-an-object"]) == ["document must be an object"]

    assert "install" in SIGHTING_KINDS and "upgrade" in SIGHTING_KINDS and "uninstall" in SIGHTING_KINDS
    assert SCOPES == ("user", "system")

    bad_fields = _make_synthetic_sighting(
        sighting_id="",
        kind="invalid-kind",
        scope="invalid-scope",
        version=123,
        partial_snapshot="yes",
        provenance=["valid", 42],
        unexpected_extra="nope",
    )
    problems = validate_sighting(bad_fields)
    for expected_fragment in (
        "unknown sighting fields: unexpected_extra",
        "sighting sighting_id must be a non-empty string",
        "kind must be one of",
        "scope must be one of",
        "version must be a string or null",
        "partial_snapshot must be boolean",
        "provenance entries must be strings",
    ):
        assert any(expected_fragment in msg for msg in problems), (expected_fragment, problems)

    bad_provenance_type = _make_synthetic_sighting(provenance="not-an-array")
    assert validate_sighting(bad_provenance_type) == ["provenance must be an array"]

    bad_doc = {
        "schema_version": "9.9.9",
        "device_key": "",
        "sightings": [
            _make_synthetic_sighting(sighting_id="dup-1"),
            _make_synthetic_sighting(sighting_id="dup-1"),
        ],
        "extra_doc_field": True,
    }
    doc_problems = validate_document(bad_doc)
    for expected_fragment in (
        "unknown document fields: extra_doc_field",
        "schema_version must be '1.0.0'",
        "device_key must be a non-empty string",
        "sightings[1]: duplicate sighting_id 'dup-1'",
    ):
        assert any(expected_fragment in msg for msg in doc_problems), (expected_fragment, doc_problems)

    # SoftwareSighting dataclass instances work directly and remain device-isolated.
    ledger = DeviceSoftwareLedger()
    sighting_obj = SoftwareSighting(**_make_synthetic_sighting(sighting_id="sw-obj-1"))
    ledger.add_sighting("device-synthetic-a", sighting_obj)
    ledger.add_sighting("device-synthetic-b", sighting_obj)
    assert len(ledger.sightings("device-synthetic-a")) == 1
    assert len(ledger.sightings("device-synthetic-b")) == 1
    assert ledger.scope_stats("device-synthetic-missing") == {"user": 0, "system": 0}

    with pytest.raises(SoftwareObservationError, match="duplicate sighting_id"):
        ledger.add_sighting("device-synthetic-a", sighting_obj)
    with pytest.raises(SoftwareObservationError, match="device_key must be a non-empty string"):
        ledger.add_sighting("", sighting_obj)
    with pytest.raises(SoftwareObservationError, match="must be a SoftwareSighting"):
        ledger.add_sighting("device-synthetic-a", 123)  # type: ignore[arg-type]
    with pytest.raises(SoftwareObservationError, match="snapshot sightings must be a list"):
        ledger.snapshot("device-synthetic-a", "not-a-list")  # type: ignore[arg-type]


def test_fixture_docs_and_module_have_no_secrets_or_live_identifiers() -> None:
    for path in (FIXTURE_PATH, DOC_PATH, PROMPT_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert "synthetic" in FIXTURE_DATA["description"].lower()
    for case in CASES:
        assert "synthetic" in case["device_key"]
