"""Offline contract tests for UAD-E02-WP04-T02 (#240) and ST01 (#270).

Validates `tests/fixtures/planning/e02/hardware-catalog.json` against the
parent universal hardware catalog model contract
(`schemas/hardware-catalog/universal-hardware-catalog-model/hardware_catalog.py`
and `contract.json`):
  - All baseline T01 fixture keys (`contract`, `contract_version`, `synthetic`,
    `note`, `catalog`, `negative_cases` with 22 cases) remain preserved intact
    and pass parent T01 checks.
  - Every acceptance case (positive, negative, and boundary) records inputs and
    preconditions, expected outcome, observed outcome, and failure_state
    separately with `live_pass=False`.
  - Equal model titles across distinct vendors (`Model X100` under
    `example-silicon` and `sample-devices`), distinct evidenced revisions
    (`A0`, `B1`) plus explicit `unresolved` revision (`revision_label=null`),
    and composite key / governed alias boundaries are verified with zero serials.
  - Unsupported platforms/permissions and fail-closed refusals for live probes,
    credentials, device/user telemetry, unconsented compute participation,
    unit/serial leaks, non-normalized units/identifiers, and non-cleared
    provenance are verified offline.
  - PostgreSQL three-collections boundary (`user_data`, `hardware_catalog`,
    `software_catalog`) and synthetic-only fixture hygiene are enforced.

Python stdlib-only (>= 3.12) + pytest, 100% offline, no network calls.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "hardware-catalog.json"
PARENT_DIR = ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model"
PARENT_MODULE_PATH = PARENT_DIR / "hardware_catalog.py"
PARENT_CONTRACT_PATH = PARENT_DIR / "contract.json"
HARDWARE_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "hardware-catalog.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP04-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP04-T02-ST01.md"

ALLOWED_CASE_KINDS = frozenset({"positive", "negative", "boundary"})
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_module() -> Any:
    """Load the parent T01 hardware_catalog module with sys.modules registered first."""
    module_name = "uad_e02_wp04_t01_hardware_catalog"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent contract module: {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()
CONTRACT = PARENT.load_contract(PARENT_CONTRACT_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _replay_case(
    case: dict[str, Any], baseline_catalog: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Replay a hardware-catalog acceptance case offline and fail-closed."""
    precond = case["preconditions"]
    pre_errors: list[str] = []
    if precond.get("live_operations"):
        pre_errors.append("live_operations_forbidden")
    if precond.get("credentials_present"):
        pre_errors.append("credentials_forbidden")
    if precond.get("device_or_user_telemetry_present"):
        pre_errors.append("device_telemetry_forbidden")
    if precond.get("compute_participation_opted_in") and not precond.get(
        "separate_compute_opt_in_granted"
    ):
        pre_errors.append("compute_opt_in_missing")

    if pre_errors:
        observed = {
            "accepted": False,
            "errors": pre_errors,
            "live_pass": False,
            "record_adjusted": False,
            "source_lineage_preserved": True,
            "unverified_fields_explicit": True,
        }
        failure_state = {
            "refused": True,
            "disposition": "refused_before_validation",
            "error_codes": pre_errors,
            "record_adjusted": False,
            "serial_copied": False,
            "unresolved_guessed": False,
            "stripped_instead_of_refused": False,
        }
        return observed, failure_state

    case_input = case["input"]
    mode = case_input["mode"]
    if mode == "baseline_catalog":
        dataset = copy.deepcopy(baseline_catalog)
    elif mode == "patch":
        dataset = PARENT.apply_patch(baseline_catalog, case_input["patch"])
    else:
        raise AssertionError(f"Unsupported input mode: {mode!r}")

    errors = PARENT.validate(dataset, CONTRACT)
    accepted = len(errors) == 0
    source_lineage_preserved = not any(
        err.startswith(("no evidence:", "evidence field missing:")) for err in errors
    )

    observed: dict[str, Any] = {
        "accepted": accepted,
        "errors": errors,
        "live_pass": False,
        "record_adjusted": False,
        "source_lineage_preserved": source_lineage_preserved,
        "unverified_fields_explicit": True,
    }

    if mode == "baseline_catalog":
        if case["case_id"] == "E02-HC-POS-001-EQUAL-MODEL-TITLES-ACROSS-VENDORS":
            titled = [
                p for p in dataset["products"] if p["title"] == case_input["title_under_test"]
            ]
            observed["equal_title_product_ids"] = [p["id"] for p in titled]
            observed["distinct_vendor_ids"] = [p["vendor_id"] for p in titled]
            observed["serial_leaks"] = len(list(PARENT._leaks(dataset, "$", CONTRACT)))
        elif case["case_id"] == "E02-HC-POS-002-DISTINCT-REVISIONS-WITHOUT-SERIALS":
            revs = [
                r for r in dataset["revisions"] if r["product_id"] == case_input["product_id"]
            ]
            observed["evidenced_revision_labels"] = sorted(
                r["revision_label"] for r in revs if r["revision_status"] == "evidenced"
            )
            observed["unresolved_revision_labels"] = [
                r["revision_label"] for r in revs if r["revision_status"] == "unresolved"
            ]
            observed["serial_leaks"] = len(list(PARENT._leaks(dataset, "$", CONTRACT)))
        elif case["case_id"] == "E02-HC-POS-003-NORMALIZED-UNITS-AND-EXPLICIT-UNKNOWNS":
            observed["unknown_spec_ids"] = [
                s["id"] for s in dataset["specifications"] if s["value_status"] == "unknown"
            ]
            observed["normalized_units_only"] = all(
                s["unit"] == CONTRACT["spec_units"][s["name"]]
                for s in dataset["specifications"]
            )
            observed["serial_leaks"] = len(list(PARENT._leaks(dataset, "$", CONTRACT)))

    if accepted:
        return observed, None

    failure_state = {
        "refused": True,
        "disposition": "refused_catalog_validation",
        "error_codes": errors,
        "record_adjusted": False,
        "serial_copied": False,
        "unresolved_guessed": False,
        "stripped_instead_of_refused": False,
    }
    return observed, failure_state


def test_baseline_t01_keys_preserved_and_parent_contract_passes() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.hardware-catalog-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert isinstance(fixture["note"], str) and fixture["note"].strip()
    assert len(fixture["negative_cases"]) == 22

    assert PARENT.run_fixture(FIXTURE_PATH) == []

    neg_by_name = {case["name"]: case for case in fixture["negative_cases"]}
    evidence_neg_by_name = {
        case["input"]["negative_case_name"]: case
        for case in fixture["acceptance_evidence"]["cases"]
        if case["kind"] == "negative"
    }
    assert set(evidence_neg_by_name) == set(neg_by_name)
    for name, neg_case in neg_by_name.items():
        ev_case = evidence_neg_by_name[name]
        assert ev_case["input"]["patch"] == neg_case["patch"]
        assert neg_case["expect_error"] in ev_case["expected"]["error_prefixes"]


def test_t02_metadata_synthetic_hygiene_and_three_collections_boundary() -> None:
    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E02-WP04-T02"
    assert fixture["issue"] == 240
    assert fixture["parent"] == {"id": "UAD-E02-WP04", "issue": 79}
    assert fixture["subtask"] == {"id": "UAD-E02-WP04-T02-ST01", "issue": 270}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True

    boundary = fixture["three_collections_boundary"]
    assert boundary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["unit_specific_schema"] == "user_data"
    assert boundary["catalog_schema"] == "hardware_catalog"
    assert boundary["software_schema"] == "software_catalog"
    assert boundary["serials_and_device_ids_stay_in"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["unverified_fields_explicit"] is True
    assert boundary["separate_compute_opt_in_required"] is True
    assert boundary["compute_opt_in_granted"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, f"Forbidden secret pattern: {pattern.pattern}"

    catalog = fixture["catalog"]
    assert list(PARENT._leaks(catalog, "$", CONTRACT)) == []
    assert "serial" not in json.dumps(catalog).lower()


def test_unsupported_platforms_and_permissions_explicit_and_not_live_pass() -> None:
    fixture = _load_fixture()
    entries = fixture["unsupported_platforms_and_permissions"]
    assert len(entries) >= 5
    by_id = {entry["id"]: entry for entry in entries}
    assert {
        "live_hardware_probe_or_registry_sync",
        "credentialed_telemetry_or_unit_serial_ingestion",
        "unprivileged_or_missing_revision_evidence",
        "unverified_or_not_cleared_provenance",
        "compute_participation_without_separate_opt_in",
    } <= set(by_id)

    for entry in entries:
        assert entry["live_pass"] is False
        assert isinstance(entry["description"], str) and entry["description"].strip()

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP04-T02"
    assert evidence["issue"] == 240
    assert evidence["subtask"] == "UAD-E02-WP04-T02-ST01"
    assert evidence["subtask_issue"] == 270
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True
    assert len(evidence["cases"]) >= 32


def test_cases_record_inputs_expected_observed_and_failure_state_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_evidence"]["cases"]
    seen_ids: set[str] = set()
    kinds_present: set[str] = set()

    for case in cases:
        cid = case["case_id"]
        assert cid not in seen_ids, f"Duplicate case_id: {cid}"
        seen_ids.add(cid)

        assert case["kind"] in ALLOWED_CASE_KINDS
        kinds_present.add(case["kind"])
        assert case["collection"] == "hardware_catalog"
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["preconditions"], dict)
        assert isinstance(case["input"], dict)
        assert isinstance(case["expected"], dict)
        assert isinstance(case["observed"], dict)
        assert "failure_state" in case
        assert case["expected"] is not case["observed"]

    assert kinds_present == ALLOWED_CASE_KINDS


@pytest.mark.parametrize(
    "case",
    _load_fixture()["acceptance_evidence"]["cases"],
    ids=lambda c: c["case_id"],
)
def test_acceptance_case_replays_expected_observed_and_failure_state(
    case: dict[str, Any],
) -> None:
    fixture = _load_fixture()
    baseline_snapshot = copy.deepcopy(fixture["catalog"])

    observed, failure_state = _replay_case(case, fixture["catalog"])
    assert fixture["catalog"] == baseline_snapshot, "replay mutated baseline catalog"

    assert observed == case["observed"], f"{case['case_id']} observed mismatch"
    assert observed["errors"] == case["expected"]["errors"]
    assert observed["live_pass"] is False
    assert observed["record_adjusted"] is False

    for prefix in case["expected"]["error_prefixes"]:
        assert any(err.startswith(prefix) for err in observed["errors"]), (
            f"{case['case_id']} missing expected prefix {prefix!r} in {observed['errors']}"
        )

    assert failure_state == case["failure_state"], f"{case['case_id']} failure_state mismatch"
    if case["expected"]["accepted"]:
        assert observed["accepted"] is True
        assert failure_state is None
    else:
        assert observed["accepted"] is False
        assert failure_state is not None
        assert failure_state["refused"] is True
        assert failure_state["error_codes"] == case["expected"]["errors"]
        assert failure_state["record_adjusted"] is False
        assert failure_state["serial_copied"] is False
        assert failure_state["unresolved_guessed"] is False
        assert failure_state["stripped_instead_of_refused"] is False


def test_equal_model_titles_across_vendors_and_distinct_revisions_without_serials() -> None:
    fixture = _load_fixture()
    cases = {c["case_id"]: c for c in fixture["acceptance_evidence"]["cases"]}

    equal_titles = cases["E02-HC-POS-001-EQUAL-MODEL-TITLES-ACROSS-VENDORS"]
    assert equal_titles["observed"]["accepted"] is True
    assert equal_titles["observed"]["equal_title_product_ids"] == [
        "uad-hw-prod:example-silicon/model-x100",
        "uad-hw-prod:sample-devices/model-x100",
    ]
    assert equal_titles["observed"]["distinct_vendor_ids"] == [
        "uad-hw-ven:example-silicon",
        "uad-hw-ven:sample-devices",
    ]
    assert equal_titles["observed"]["serial_leaks"] == 0

    revisions = cases["E02-HC-POS-002-DISTINCT-REVISIONS-WITHOUT-SERIALS"]
    assert revisions["observed"]["accepted"] is True
    assert revisions["observed"]["evidenced_revision_labels"] == ["A0", "B1"]
    assert revisions["observed"]["unresolved_revision_labels"] == [None]
    assert revisions["observed"]["serial_leaks"] == 0

    cross_vendor_rev = cases["E02-HC-BND-001-CROSS-VENDOR-SAME-REVISION-LABEL-ALLOWED"]
    assert cross_vendor_rev["observed"]["accepted"] is True

    second_unresolved = cases["E02-HC-BND-002-SECOND-UNRESOLVED-REVISION-SAME-PRODUCT-REFUSED"]
    assert second_unresolved["observed"]["accepted"] is False
    assert second_unresolved["failure_state"]["disposition"] == "refused_catalog_validation"

    cross_vendor_alias = cases["E02-HC-BND-003-CROSS-VENDOR-SAME-ALIAS-ALLOWED"]
    assert cross_vendor_alias["observed"]["accepted"] is True

    colliding_alias = cases["E02-HC-BND-004-ALIAS-COLLIDING-WITH-OTHER-PRODUCT-TITLE-REFUSED"]
    assert colliding_alias["observed"]["accepted"] is False

    copied_serial = cases["E02-HC-BND-007-USER-DATA-SERIAL-AND-DEVICE-UUID-NOT-COPIED"]
    assert copied_serial["observed"]["accepted"] is False
    assert copied_serial["observed"]["errors"] == [
        "leak: $.products[0].device_uuid",
        "leak: $.revisions[0].unit_serial",
    ]


def test_units_unknowns_identifiers_and_provenance_invariants() -> None:
    fixture = _load_fixture()
    cases = {c["case_id"]: c for c in fixture["acceptance_evidence"]["cases"]}

    specs_case = cases["E02-HC-POS-003-NORMALIZED-UNITS-AND-EXPLICIT-UNKNOWNS"]
    assert specs_case["observed"]["accepted"] is True
    assert specs_case["observed"]["normalized_units_only"] is True
    assert specs_case["observed"]["unknown_spec_ids"] == [
        "uad-hw-spec:pa-base-frequency",
        "uad-hw-spec:pb-cores",
        "uad-hw-spec:pb-threads",
    ]

    id_boundary = cases["E02-HC-BND-005-PCI-SUBSYSTEM-AND-USB-IDS-ACCEPTED"]
    assert id_boundary["observed"]["accepted"] is True

    forbidden_live = cases["E02-HC-BND-006-LIVE-PROBE-CREDENTIALS-TELEMETRY-OPT-IN-REFUSED"]
    assert forbidden_live["observed"]["accepted"] is False
    assert forbidden_live["failure_state"]["disposition"] == "refused_before_validation"
    assert forbidden_live["observed"]["errors"] == [
        "live_operations_forbidden",
        "credentials_forbidden",
        "device_telemetry_forbidden",
        "compute_opt_in_missing",
    ]


def test_docs_prompts_and_repo_hygiene() -> None:
    hw_doc = HARDWARE_DOC_PATH.read_text(encoding="utf-8")
    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")

    assert "hardware_catalog" in hw_doc
    assert "tests/fixtures/planning/e02/hardware-catalog.json" in hw_doc
    for col in ("user_data", "hardware_catalog", "software_catalog"):
        assert col in three_doc

    expected_phrase = "equal model titles across vendors and distinct revisions without copying serials"
    assert expected_phrase in t02_prompt.lower()
    assert expected_phrase in st01_prompt.lower()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    matches = [
        p
        for p in ROOT.rglob("test_e02_wp04_t02_hardware_catalog.py")
        if ".git" not in p.parts
    ]
    assert len(matches) == 1
