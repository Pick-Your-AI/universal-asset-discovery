"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP04-T02-ST01 (#270).

Replays every negative and boundary hardware-catalog case in
``tests/fixtures/planning/e02/hardware-catalog.json`` against the real parent
T01 contract module
(``schemas/hardware-catalog/universal-hardware-catalog-model/hardware_catalog.py``
and ``contract.json``) and parent T02 contract suite
(``tests/contracts/test_e02_wp04_t02_hardware_catalog.py``).

Verifies:
- Separate recording of fixture ``input``/``preconditions``, ``expected``,
  ``failure_state``, and ``observed`` outcomes.
- Explicit offline/synthetic posture (``synthetic_only=True``,
  ``synthetic_replay_only=True``, ``live_pass=False``) with unsupported
  platforms and missing permissions identified explicitly rather than treated
  as a live pass.
- Equal model titles across distinct vendors and distinct evidenced revisions
  plus explicit ``unresolved`` revision without copying serials or guessing.
- Fail-closed refusals for live probes, credentials, device/user telemetry,
  unconsented compute participation, unit/serial leaks, non-normalized units
  or identifiers, missing required specifications, and unverified or
  non-cleared provenance.
- Unique ``sys.modules`` registration (``uad_e02_wp04_t02_st01_*``) before
  ``exec_module``, zero ``__init__.py`` files, and three-collections separation
  (``user_data``, ``hardware_catalog``, ``software_catalog``).

Python 3.12+ stdlib + pytest only, 100% offline, no network calls.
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
PARENT_T01_DIR = ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model"
PARENT_T01_MODULE_PATH = PARENT_T01_DIR / "hardware_catalog.py"
PARENT_T01_CONTRACT_PATH = PARENT_T01_DIR / "contract.json"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp04_t02_hardware_catalog.py"
HARDWARE_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "hardware-catalog.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP04-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp04_t02_st01_parent_t01_hardware_catalog"
T02_SYS_MODULE_KEY = "uad_e02_wp04_t02_st01_parent_t02_hardware_catalog"

POSITIVE_CASE_IDS = (
    "E02-HC-POS-001-EQUAL-MODEL-TITLES-ACROSS-VENDORS",
    "E02-HC-POS-002-DISTINCT-REVISIONS-WITHOUT-SERIALS",
    "E02-HC-POS-003-NORMALIZED-UNITS-AND-EXPLICIT-UNKNOWNS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "E02-HC-NEG-001-UNIT-SERIAL-ON-REVISION",
    "E02-HC-NEG-002-SERIAL-NESTED-IN-EVIDENCE",
    "E02-HC-NEG-003-DEVICE-ID-ON-SPEC",
    "E02-HC-NEG-004-TENANT-ID-ON-PRODUCT",
    "E02-HC-NEG-005-MAC-ADDRESS-ON-IDENTIFIER",
    "E02-HC-NEG-006-DUPLICATE-TITLE-SAME-VENDOR",
    "E02-HC-NEG-007-IDENTIFIER-MAPPED-TWICE",
    "E02-HC-NEG-008-PCI-ID-NOT-NORMALIZED",
    "E02-HC-NEG-009-SMBIOS-VALUE-WITH-UNIT-FIELD",
    "E02-HC-NEG-010-FREQUENCY-NOT-IN-HZ",
    "E02-HC-NEG-011-NULL-VALUE-NOT-MARKED-UNKNOWN",
    "E02-HC-NEG-012-UNKNOWN-STATUS-WITH-VALUE",
    "E02-HC-NEG-013-REQUIRED-SPEC-MISSING",
    "E02-HC-NEG-014-EVIDENCED-REVISION-WITHOUT-LABEL",
    "E02-HC-NEG-015-UNRESOLVED-REVISION-WITH-GUESSED-LABEL",
    "E02-HC-NEG-016-DUPLICATE-REVISION-LABEL",
    "E02-HC-NEG-017-EVIDENCE-RIGHTS-NOT-CLEARED",
    "E02-HC-NEG-018-EVIDENCE-RIGHTS-UNKNOWN",
    "E02-HC-NEG-019-CLEARED-EVIDENCE-WITHOUT-TERMS",
    "E02-HC-NEG-020-MEASURED-VALUE-WITHOUT-MEASUREMENT",
    "E02-HC-NEG-021-AMBIGUOUS-ALIAS-IN-VENDOR",
    "E02-HC-NEG-022-REVISION-OF-MISSING-PRODUCT",
    "E02-HC-BND-001-CROSS-VENDOR-SAME-REVISION-LABEL-ALLOWED",
    "E02-HC-BND-002-SECOND-UNRESOLVED-REVISION-SAME-PRODUCT-REFUSED",
    "E02-HC-BND-003-CROSS-VENDOR-SAME-ALIAS-ALLOWED",
    "E02-HC-BND-004-ALIAS-COLLIDING-WITH-OTHER-PRODUCT-TITLE-REFUSED",
    "E02-HC-BND-005-PCI-SUBSYSTEM-AND-USB-IDS-ACCEPTED",
    "E02-HC-BND-006-LIVE-PROBE-CREDENTIALS-TELEMETRY-OPT-IN-REFUSED",
    "E02-HC-BND-007-USER-DATA-SERIAL-AND-DEVICE-UUID-NOT-COPIED",
)

_FORBIDDEN_SECRET_PATTERNS = (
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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e02_wp04_t02_st01_"), module_key
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)
CONTRACT = PARENT_T01.load_contract(PARENT_T01_CONTRACT_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_evidence"]["cases"]}


def _has_precondition_blockers(precond: dict[str, Any]) -> bool:
    return bool(
        precond.get("live_operations")
        or precond.get("credentials_present")
        or precond.get("device_or_user_telemetry_present")
        or (
            precond.get("compute_participation_opted_in")
            and not precond.get("separate_compute_opt_in_granted")
        )
    )


def _build_replay_record(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case offline and keep input, expected, failure_state, and observed distinct."""
    case_copy = copy.deepcopy(case)
    baseline_copy = copy.deepcopy(fixture["catalog"])
    replayed_observed, replayed_failure_state = PARENT_T02._replay_case(
        case_copy, baseline_copy
    )

    direct_validator_errors: list[str] | None = None
    if not _has_precondition_blockers(case["preconditions"]):
        case_input = case["input"]
        mode = case_input["mode"]
        if mode == "baseline_catalog":
            dataset = copy.deepcopy(fixture["catalog"])
        elif mode == "patch":
            dataset = PARENT_T01.apply_patch(
                copy.deepcopy(fixture["catalog"]), case_input["patch"]
            )
        else:
            raise AssertionError(f"Unsupported input mode: {mode!r}")
        direct_validator_errors = PARENT_T01.validate(dataset, CONTRACT)

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "collection": case["collection"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "synthetic_replay_only": bool(fixture["acceptance_evidence"]["synthetic_replay_only"]),
        "live_pass": bool(replayed_observed["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "input": copy.deepcopy(case["input"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case.get("failure_state")),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed_observed": replayed_observed,
            "replayed_failure_state": replayed_failure_state,
            "direct_validator_errors": direct_validator_errors,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp04_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp04_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("load_contract", "validate", "apply_patch", "run_fixture", "_leaks", "_evidence_errors"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("_replay_case", "_load_fixture"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        PARENT_T01_DIR,
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_synthetic_hygiene_and_three_collections_boundary() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.hardware-catalog-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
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

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP04-T02"
    assert evidence["issue"] == 240
    assert evidence["subtask"] == "UAD-E02-WP04-T02-ST01"
    assert evidence["subtask_issue"] == 270
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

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
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, pattern.pattern

    assert list(PARENT_T01._leaks(fixture["catalog"], "$", CONTRACT)) == []
    assert "serial" not in json.dumps(fixture["catalog"]).lower()

    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    hw_doc = HARDWARE_DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_doc
        assert schema_name in st01_prompt
    assert "hardware_catalog" in hw_doc
    assert (
        "equal model titles across vendors and distinct revisions without copying serials"
        in st01_prompt.lower()
    )


def test_unsupported_platforms_and_permissions_explicit_and_not_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = {
        entry["id"]: entry for entry in fixture["unsupported_platforms_and_permissions"]
    }
    assert set(unsupported) == {
        "live_hardware_probe_or_registry_sync",
        "credentialed_telemetry_or_unit_serial_ingestion",
        "unprivileged_or_missing_revision_evidence",
        "unverified_or_not_cleared_provenance",
        "compute_participation_without_separate_opt_in",
    }
    assert (
        unsupported["live_hardware_probe_or_registry_sync"]["error_code"]
        == "live_operations_forbidden"
    )
    assert (
        unsupported["credentialed_telemetry_or_unit_serial_ingestion"]["error_code"]
        == "credentials_or_telemetry_forbidden"
    )
    assert (
        unsupported["unprivileged_or_missing_revision_evidence"]["unknown_reason"]
        == "revision_unresolved"
    )
    assert (
        unsupported["unverified_or_not_cleared_provenance"]["error_code"]
        == "rights not cleared:"
    )
    assert (
        unsupported["compute_participation_without_separate_opt_in"]["error_code"]
        == "compute_opt_in_missing"
    )
    for entry in unsupported.values():
        assert entry["live_pass"] is False
        assert isinstance(entry["description"], str) and entry["description"].strip()


def test_negative_and_boundary_cases_record_separate_input_expected_and_failure_state() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert set(POSITIVE_CASE_IDS).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    neg_or_boundary = tuple(
        case["case_id"]
        for case in fixture["acceptance_evidence"]["cases"]
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_or_boundary == NEGATIVE_AND_BOUNDARY_CASE_IDS

    neg_by_name = {case["name"]: case for case in fixture["negative_cases"]}
    seen_neg_names: set[str] = set()

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["kind"] in {"negative", "boundary"}, case_id
        assert case["collection"] == "hardware_catalog", case_id
        assert isinstance(case["preconditions"], dict) and case["preconditions"], case_id
        assert isinstance(case["input"], dict) and case["input"], case_id
        assert isinstance(case["expected"], dict) and "errors" in case["expected"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert "failure_state" in case, case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["record_adjusted"] is False, case_id

        if case["kind"] == "negative":
            assert case["observed"]["accepted"] is False, case_id
            assert case["failure_state"] is not None, case_id
            assert case["failure_state"]["refused"] is True, case_id
            neg_name = case["input"]["negative_case_name"]
            seen_neg_names.add(neg_name)
            assert neg_name in neg_by_name, neg_name
            assert case["input"]["patch"] == neg_by_name[neg_name]["patch"]
            assert neg_by_name[neg_name]["expect_error"] in case["expected"]["error_prefixes"]

    assert seen_neg_names == set(neg_by_name)


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _build_replay_record(fixture, case)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    replayed_obs = observed["replayed_observed"]
    fixture_obs = observed["fixture_observed"]

    assert replayed_obs == fixture_obs
    assert replayed_obs["errors"] == expected["errors"]
    assert replayed_obs["live_pass"] is False
    assert replayed_obs["record_adjusted"] is False

    for prefix in expected["error_prefixes"]:
        assert any(err.startswith(prefix) for err in replayed_obs["errors"]), (
            f"{case_id} missing prefix {prefix!r} in {replayed_obs['errors']}"
        )

    if observed["direct_validator_errors"] is not None:
        assert observed["direct_validator_errors"] == expected["errors"]

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["replayed_observed"]["live_pass"] = True
    probe["replayed_observed"]["errors"].append("mutated_probe_error")
    assert record["expected"] == case["expected"]
    assert record["input"]["input"] == case["input"]

    failure_state = record["failure_state"]
    assert observed["replayed_failure_state"] == failure_state
    if replayed_obs["accepted"]:
        assert failure_state is None
        assert expected["errors"] == []
    else:
        assert failure_state is not None
        assert failure_state["refused"] is True
        assert failure_state["error_codes"] == expected["errors"]
        assert failure_state["record_adjusted"] is False
        assert failure_state["serial_copied"] is False
        assert failure_state["unresolved_guessed"] is False
        assert failure_state["stripped_instead_of_refused"] is False


# ------------------------------------------------------------------ targeted domain contracts


def test_equal_titles_across_vendors_revisions_aliases_and_no_serial_copying() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    # Same title under same vendor is refused, while distinct vendors keep distinct products.
    dup_title = _build_replay_record(fixture, cases["E02-HC-NEG-006-DUPLICATE-TITLE-SAME-VENDOR"])
    assert dup_title["observed"]["replayed_observed"]["accepted"] is False
    assert (
        "duplicate: products ('uad-hw-ven:example-silicon', 'Model X100')"
        in dup_title["observed"]["direct_validator_errors"]
    )
    assert dup_title["observed"]["direct_validator_errors"] == dup_title["expected"]["errors"]

    # Revision boundaries: cross-vendor same label allowed; duplicate or guessed labels refused.
    cross_vendor_rev = _build_replay_record(
        fixture, cases["E02-HC-BND-001-CROSS-VENDOR-SAME-REVISION-LABEL-ALLOWED"]
    )
    assert cross_vendor_rev["observed"]["replayed_observed"]["accepted"] is True
    assert cross_vendor_rev["failure_state"] is None

    second_unresolved = _build_replay_record(
        fixture, cases["E02-HC-BND-002-SECOND-UNRESOLVED-REVISION-SAME-PRODUCT-REFUSED"]
    )
    assert second_unresolved["observed"]["replayed_observed"]["accepted"] is False
    assert second_unresolved["observed"]["direct_validator_errors"] == [
        "duplicate: second unresolved revision for uad-hw-prod:example-silicon/model-x100"
    ]
    assert second_unresolved["failure_state"]["unresolved_guessed"] is False

    evidenced_no_label = _build_replay_record(
        fixture, cases["E02-HC-NEG-014-EVIDENCED-REVISION-WITHOUT-LABEL"]
    )
    assert evidenced_no_label["observed"]["replayed_observed"]["accepted"] is False
    assert evidenced_no_label["observed"]["direct_validator_errors"] == [
        "revision: revisions[0] evidenced revision needs a label"
    ]

    unresolved_guessed = _build_replay_record(
        fixture, cases["E02-HC-NEG-015-UNRESOLVED-REVISION-WITH-GUESSED-LABEL"]
    )
    assert unresolved_guessed["observed"]["replayed_observed"]["accepted"] is False
    assert unresolved_guessed["observed"]["direct_validator_errors"] == [
        "revision: revisions[2] unresolved revision must have a null label"
    ]
    assert unresolved_guessed["failure_state"]["unresolved_guessed"] is False

    dup_rev = _build_replay_record(fixture, cases["E02-HC-NEG-016-DUPLICATE-REVISION-LABEL"])
    assert dup_rev["observed"]["replayed_observed"]["accepted"] is False
    assert dup_rev["observed"]["direct_validator_errors"] == [
        "duplicate: revision label A0 for uad-hw-prod:example-silicon/model-x100"
    ]

    # Alias governance is scoped per vendor.
    cross_vendor_alias = _build_replay_record(
        fixture, cases["E02-HC-BND-003-CROSS-VENDOR-SAME-ALIAS-ALLOWED"]
    )
    assert cross_vendor_alias["observed"]["replayed_observed"]["accepted"] is True

    ambig_alias = _build_replay_record(fixture, cases["E02-HC-NEG-021-AMBIGUOUS-ALIAS-IN-VENDOR"])
    assert ambig_alias["observed"]["replayed_observed"]["accepted"] is False

    title_collision = _build_replay_record(
        fixture, cases["E02-HC-BND-004-ALIAS-COLLIDING-WITH-OTHER-PRODUCT-TITLE-REFUSED"]
    )
    assert title_collision["observed"]["replayed_observed"]["accepted"] is False

    # Unit serials, device UUIDs, tenant IDs, and MAC addresses are refused without copying/stripping.
    for cid in (
        "E02-HC-NEG-001-UNIT-SERIAL-ON-REVISION",
        "E02-HC-NEG-002-SERIAL-NESTED-IN-EVIDENCE",
        "E02-HC-NEG-003-DEVICE-ID-ON-SPEC",
        "E02-HC-NEG-004-TENANT-ID-ON-PRODUCT",
        "E02-HC-NEG-005-MAC-ADDRESS-ON-IDENTIFIER",
        "E02-HC-BND-007-USER-DATA-SERIAL-AND-DEVICE-UUID-NOT-COPIED",
    ):
        rec = _build_replay_record(fixture, cases[cid])
        assert rec["observed"]["replayed_observed"]["accepted"] is False
        assert rec["failure_state"]["serial_copied"] is False
        assert rec["failure_state"]["stripped_instead_of_refused"] is False
        assert rec["failure_state"]["disposition"] == "refused_catalog_validation"
        assert all(err.startswith("leak:") for err in rec["observed"]["direct_validator_errors"])


def test_units_identifiers_unknowns_and_provenance_failure_contracts() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    id_accepted = _build_replay_record(
        fixture, cases["E02-HC-BND-005-PCI-SUBSYSTEM-AND-USB-IDS-ACCEPTED"]
    )
    assert id_accepted["observed"]["replayed_observed"]["accepted"] is True
    assert id_accepted["observed"]["direct_validator_errors"] == []

    for cid, expected_prefix in (
        ("E02-HC-NEG-007-IDENTIFIER-MAPPED-TWICE", "duplicate:"),
        ("E02-HC-NEG-008-PCI-ID-NOT-NORMALIZED", "bad identifier:"),
        ("E02-HC-NEG-009-SMBIOS-VALUE-WITH-UNIT-FIELD", "bad identifier:"),
        ("E02-HC-NEG-010-FREQUENCY-NOT-IN-HZ", "unit:"),
        ("E02-HC-NEG-011-NULL-VALUE-NOT-MARKED-UNKNOWN", "unknown value:"),
        ("E02-HC-NEG-012-UNKNOWN-STATUS-WITH-VALUE", "unknown value:"),
        ("E02-HC-NEG-013-REQUIRED-SPEC-MISSING", "missing required spec:"),
        ("E02-HC-NEG-017-EVIDENCE-RIGHTS-NOT-CLEARED", "rights not cleared:"),
        ("E02-HC-NEG-018-EVIDENCE-RIGHTS-UNKNOWN", "rights not cleared:"),
        ("E02-HC-NEG-019-CLEARED-EVIDENCE-WITHOUT-TERMS", "terms missing:"),
        ("E02-HC-NEG-020-MEASURED-VALUE-WITHOUT-MEASUREMENT", "evidence kind:"),
        ("E02-HC-NEG-022-REVISION-OF-MISSING-PRODUCT", "dangling reference:"),
    ):
        rec = _build_replay_record(fixture, cases[cid])
        assert rec["observed"]["replayed_observed"]["accepted"] is False
        assert any(
            err.startswith(expected_prefix)
            for err in rec["observed"]["direct_validator_errors"]
        ), (cid, rec["observed"]["direct_validator_errors"])


def test_unsupported_platforms_permissions_and_precondition_blockers() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    forbidden = _build_replay_record(
        fixture, cases["E02-HC-BND-006-LIVE-PROBE-CREDENTIALS-TELEMETRY-OPT-IN-REFUSED"]
    )
    assert forbidden["observed"]["direct_validator_errors"] is None
    assert forbidden["observed"]["replayed_observed"]["accepted"] is False
    assert forbidden["observed"]["replayed_observed"]["live_pass"] is False
    assert forbidden["failure_state"]["disposition"] == "refused_before_validation"
    assert forbidden["observed"]["replayed_observed"]["errors"] == [
        "live_operations_forbidden",
        "credentials_forbidden",
        "device_telemetry_forbidden",
        "compute_opt_in_missing",
    ]

    # Single-flag precondition boundary probes refuse fail-closed before validation.
    clean_base = copy.deepcopy(cases["E02-HC-POS-001-EQUAL-MODEL-TITLES-ACROSS-VENDORS"])
    for flag, expected_code in (
        ("live_operations", "live_operations_forbidden"),
        ("credentials_present", "credentials_forbidden"),
        ("device_or_user_telemetry_present", "device_telemetry_forbidden"),
        ("compute_participation_opted_in", "compute_opt_in_missing"),
    ):
        probe_case = copy.deepcopy(clean_base)
        probe_case["preconditions"][flag] = True
        obs, fs = PARENT_T02._replay_case(probe_case, copy.deepcopy(fixture["catalog"]))
        assert obs["accepted"] is False
        assert obs["live_pass"] is False
        assert obs["errors"] == [expected_code]
        assert fs is not None and fs["disposition"] == "refused_before_validation"

    # Separate compute opt-in granted satisfies the compute opt-in gate.
    compute_ok_case = copy.deepcopy(clean_base)
    compute_ok_case["preconditions"]["compute_participation_opted_in"] = True
    compute_ok_case["preconditions"]["separate_compute_opt_in_granted"] = True
    obs_ok, fs_ok = PARENT_T02._replay_case(compute_ok_case, copy.deepcopy(fixture["catalog"]))
    assert obs_ok["accepted"] is True
    assert obs_ok["live_pass"] is False
    assert fs_ok is None


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    first = [_build_replay_record(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_build_replay_record(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]

    assert first == second
    assert fixture == snapshot
