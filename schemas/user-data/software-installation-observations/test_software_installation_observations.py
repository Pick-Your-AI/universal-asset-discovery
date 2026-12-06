"""Tests for schemas/user-data/software-installation-observations/.

Covers UAD-E07-WP11-T01: install/upgrade/uninstall sightings with source
namespace, package, version/build/architecture, device and time; user vs
system scope; partial-snapshot uncertainty (no deletion inferred from a
partial scan); explicit removals kept separate from missing scan evidence;
catalog pointers without duplicated catalog definitions. Table-driven over
tests/fixtures/uad/tenant-device/software-installation-observations.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from software_installation_observations import (  # noqa: E402
    DeviceSoftwareLedger,
    SoftwareObservationError,
    SoftwareSighting,
    find_catalog_definition_keys,
    load_document,
    validate_document,
)

FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "tenant-device"
    / "software-installation-observations.json"
)
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _ledger(case: dict) -> DeviceSoftwareLedger:
    ledger = DeviceSoftwareLedger()
    for sighting in case["sightings"]:
        ledger.add_sighting(case["device_key"], sighting)
    return ledger


def test_install_and_upgrade_replay_share_identity() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-01-install-and-upgrade-replay")
    ledger = _ledger(case)
    expected = case["expected"]
    assert list(ledger.installed_identities(case["device_key"])) == expected["installed_identities"]
    assert ledger.scope_stats(case["device_key"]) == expected["scope_stats"]
    assert ledger.explicit_removals(case["device_key"]) == ()
    # The upgrade updated the same identity: exactly one installed identity.
    assert len(ledger.sightings(case["device_key"])) == 2


def test_coexisting_architectures_are_distinct_identities() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-02-coexisting-architectures")
    ledger = _ledger(case)
    expected = case["expected"]
    assert len(ledger.installed_identities(case["device_key"])) == expected["installed_count"]
    architectures = {identity["architecture"] for identity in ledger.installed_identities(case["device_key"])}
    assert architectures == {"amd64", "arm64"}
    assert ledger.explicit_removals(case["device_key"]) == ()


def test_partial_snapshot_merges_and_infers_no_deletion() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-03-partial-scan-infer-no-deletion")
    ledger = _ledger(case)
    expected = case["expected"]
    ledger.snapshot(case["device_key"], case["partial_snapshot_sightings"], partial=True)

    packages = {identity["package"] for identity in ledger.installed_identities(case["device_key"])}
    assert packages == set(expected["installed_packages"])
    # The pre-existing install was NOT removed by the partial scan.
    assert ledger.explicit_removals(case["device_key"]) == ()
    assert len(ledger.sightings(case["device_key"])) == expected["sighting_count"]
    partial = ledger.sightings(case["device_key"])[-1]
    assert partial.partial_snapshot is True


def test_explicit_uninstall_removes_only_one_identity() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-04-explicit-uninstall-one-identity")
    ledger = _ledger(case)
    expected = case["expected"]
    assert list(ledger.installed_identities(case["device_key"])) == expected["installed_identities"]
    removals = ledger.explicit_removals(case["device_key"])
    assert len(removals) == expected["explicit_removal_count"]
    assert removals[0].architecture == expected["removed_identity_architecture"]
    # The uninstall sighting itself is preserved, separate from scan evidence.
    assert removals[0].kind == "uninstall"


def test_catalog_definition_keys_are_refused() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-05-catalog-definition-refused")
    with pytest.raises(SoftwareObservationError, match="catalog definition keys"):
        _ledger(case)
    assert find_catalog_definition_keys(case["sightings"][0]) == ["license", "name", "vendor"]


def test_upgrade_without_previous_version_refused_unless_partial() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-06-upgrade-without-previous-refused-unless-partial")
    with pytest.raises(SoftwareObservationError, match="requires previous_version"):
        _ledger(case)
    # A partial snapshot may legitimately lack the previous version.
    partial = copy.deepcopy(case["sightings"][0])
    partial["partial_snapshot"] = True
    ledger = DeviceSoftwareLedger()
    ledger.add_sighting(case["device_key"], partial)
    assert ledger.sightings(case["device_key"])[0].kind == "upgrade"


def test_full_snapshot_replaces_device_list() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-01-install-and-upgrade-replay")
    ledger = _ledger(case)
    replacement = [case["sightings"][0]]
    ledger.snapshot(case["device_key"], replacement, partial=False)
    assert [s.sighting_id for s in ledger.sightings(case["device_key"])] == ["sw1-install"]


def test_document_round_trip_is_lossless_and_clean() -> None:
    for case in CASES:
        if case["case_id"] in ("sw-05-catalog-definition-refused", "sw-06-upgrade-without-previous-refused-unless-partial"):
            continue
        ledger = _ledger(case)
        document = ledger.to_document(case["device_key"])
        assert validate_document(document) == [], case["case_id"]
        rebuilt = load_document(copy.deepcopy(document))
        assert rebuilt.to_document(case["device_key"]) == document, case["case_id"]


def test_malformed_inputs_fail_closed() -> None:
    case = next(c for c in CASES if c["case_id"] == "sw-01-install-and-upgrade-replay")
    ledger = _ledger(case)
    bad = copy.deepcopy(case["sightings"][0])
    bad["sighting_id"] = "sw-x"
    bad["scope"] = "root"
    with pytest.raises(SoftwareObservationError, match="scope must be one of"):
        ledger.add_sighting(case["device_key"], bad)
    with pytest.raises(SoftwareObservationError, match="duplicate sighting_id"):
        ledger.add_sighting(case["device_key"], case["sightings"][0])
    with pytest.raises(SoftwareObservationError, match="device_key must be"):
        ledger.add_sighting("", case["sightings"][0])
    with pytest.raises(SoftwareObservationError, match="must be a SoftwareSighting"):
        ledger.add_sighting(case["device_key"], "not-a-sighting")
    with pytest.raises(SoftwareObservationError, match="snapshot sightings must be a list"):
        ledger.snapshot(case["device_key"], "not-a-list")
