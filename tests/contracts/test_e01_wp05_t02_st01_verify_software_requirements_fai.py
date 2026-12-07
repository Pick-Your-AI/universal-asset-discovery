"""Failure and boundary contract replay tests for UAD-E01-WP05-T02-ST01 (#210).

Replays every negative and boundary software-requirements case in
`tests/fixtures/planning/e01/software-requirements.json` against the parent T01
contract module (`docs/planning/e01/test_e01_software_requirements.py`), parent
contract doc (`docs/planning/e01/software-requirements.md`), and parent T02
contract suite (`tests/contracts/test_e01_wp05_t02_software_requirements.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`, and
  `observed` outcomes (`live_pass=False`, `synthetic_only=True`).
- Explicit reporting of unsupported platforms (`unsupported_platform`) and
  permission denials (`permission_denied`) rather than collapsing into absent or
  claiming a live pass.
- Refusal of bare version tokens without vendor/product context, missing
  required install context, portable installs missing `install_location`,
  whitespace-only empty licenses vs valid `null`/`"unknown"` licenses, and
  unit-specific install fields leaking into `software_catalog`.
- Boundary normalization for package aliases with case/whitespace padding and
  preservation of two installs of the same product and version in `user_data`.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "software-requirements.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "software-requirements.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_software_requirements.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp05_t02_software_requirements.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp05_t02_st01_parent_t01_software_requirements"
T02_SYS_MODULE_KEY = "uad_e01_wp05_t02_st01_parent_t02_software_requirements"

POSITIVE_CASE_IDS = (
    "SW-001-PACKAGE-ALIASES-RESOLVE",
    "SW-002-SIDE-BY-SIDE-EDITIONS",
    "SW-003-PORTABLE-APPS-TWO-INSTALLS",
    "SW-004-THREE-COLLECTIONS-AND-OPT-IN",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "SW-005-BARE-VERSION-NOT-IDENTITY",
    "SW-006-MISSING-VERSION-AND-PLATFORM",
    "SW-007-PORTABLE-MISSING-LOCATION",
    "SW-008-UNSUPPORTED-PLATFORM",
    "SW-009-PERMISSION-DENIED",
    "SW-010-CATALOG-UNIT-RECORD-LEAK-REFUSED",
    "SW-011-LICENSE-UNKNOWN-VS-EMPTY-BOUNDARY",
    "SW-012-ALIAS-CASE-WHITESPACE-BOUNDARY",
    "SW-013-SAME-VERSION-TWO-INSTALLS-BOUNDARY",
)

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "device_id",
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp05_t02_st01_")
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


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _build_replay_record(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one case via T02/T01 and record input, expected, and observed separately."""
    case_copy = copy.deepcopy(case)
    replayed = PARENT_T02.replay_software_case(case_copy)
    pre = case_copy["input"]["preconditions"]
    aliases = case_copy["input"].get("aliases", {})
    installs = case_copy["input"].get("installs", [])
    valid_installs = [
        inst
        for inst in installs
        if PARENT_T01.install_evidence_is_valid(inst)
        and (
            inst.get("package_manager") is not None
            or (
                isinstance(inst.get("install_location"), str)
                and inst["install_location"].strip() != ""
            )
        )
    ]
    t01_grouped = PARENT_T01.group_by_identity(valid_installs, aliases)
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(pre["synthetic_only"]),
        "live_pass": bool(case["observed"]["live_pass"]),
        "input": copy.deepcopy(case["input"]),
        "expected": copy.deepcopy(case["expected"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed": replayed,
            "t01_grouped_identities": [list(identity) for identity in t01_grouped.keys()],
            "t01_grouped_counts": {
                list(identity)[0] + ":" + list(identity)[1]: len(items)
                for identity, items in t01_grouped.items()
            },
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp05_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp05_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "product_identity_key",
        "license_is_valid",
        "install_evidence_is_valid",
        "group_by_identity",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("replay_software_case", "UNIT_ONLY_KEYS", "ORDERED_REQUIRED_INSTALL_FIELDS"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_collection_isolation() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "planning.e01.software-requirements.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    for product in fixture["products"]:
        assert PARENT_T01.license_is_valid(product), product
    for install in fixture["installs"]:
        assert PARENT_T01.install_evidence_is_valid(install), install

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    sw_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
    for phrase in (
        "software_catalog",
        "user_data",
        "package aliases",
        "portable apps",
        "two installs",
    ):
        assert phrase in sw_doc, phrase


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) | set(POSITIVE_CASE_IDS) == set(cases)

    neg_or_boundary_ids = tuple(
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_or_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        pre = case["input"]["preconditions"]
        assert pre["live_network"] is False, case_id
        assert pre["synthetic_only"] is True, case_id
        assert pre["compute_opt_in"] is False, case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert (
            case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass"
        ), case_id
        if case["kind"] == "negative":
            assert case["expected"]["status"] in {"refused", "unsupported", "inaccessible"}, case_id
            assert case["expected"]["failure_state"] is not None, case_id
            assert case["observed"]["failure_state"] == case["expected"]["failure_state"], case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _build_replay_record(case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    fixture_observed = observed["fixture_observed"]
    replayed = observed["replayed"]

    for key in (
        "status",
        "failure_state",
        "identities",
        "install_count",
        "license_valid",
        "installs_valid",
        "error_codes",
    ):
        assert replayed[key] == expected[key] == fixture_observed[key], (case_id, key)

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(observed)
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["status"] = "mutated"
    assert record["expected"] == case["expected"]

    # When platform and permission allow evaluation, T01 grouping agrees on valid installs.
    pre = record["input"]["preconditions"]
    if (
        pre.get("permission") != "denied"
        and (pre.get("platform") == "multi" or pre.get("platform") in pre.get("supported_platforms", []))
    ):
        assert observed["t01_grouped_identities"] == expected["identities"], case_id


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_unsupported_platform_and_permission_denied_never_live_pass() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    unsup_rec = _build_replay_record(by_id["SW-008-UNSUPPORTED-PLATFORM"])
    unsup_rep = unsup_rec["observed"]["replayed"]
    assert unsup_rep["status"] == "unsupported"
    assert unsup_rep["failure_state"] == "unsupported_platform"
    assert unsup_rep["error_codes"] == ["unsupported_platform:linux"]
    assert unsup_rep["installs_valid"] is False
    assert unsup_rec["live_pass"] is False

    denied_rec = _build_replay_record(by_id["SW-009-PERMISSION-DENIED"])
    denied_rep = denied_rec["observed"]["replayed"]
    assert denied_rep["status"] == "inaccessible"
    assert denied_rep["failure_state"] == "permission_denied"
    assert denied_rep["status"] != "absent"
    assert denied_rep["error_codes"] == ["permission_denied:synthetic:restricted_registry"]
    assert denied_rep["installs_valid"] is False
    assert denied_rec["live_pass"] is False

    # Synthetic platform probes remain unsupported even if install records are supplied.
    for target_platform in ("android", "ios"):
        probe = copy.deepcopy(by_id["SW-008-UNSUPPORTED-PLATFORM"])
        probe["input"]["preconditions"]["platform"] = target_platform
        probe_out = PARENT_T02.replay_software_case(probe)
        assert probe_out["status"] == "unsupported"
        assert probe_out["failure_state"] == "unsupported_platform"
        assert probe_out["error_codes"] == [f"unsupported_platform:{target_platform}"]


def test_bare_version_missing_context_and_catalog_unit_leak_refused() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    bare_rec = _build_replay_record(by_id["SW-005-BARE-VERSION-NOT-IDENTITY"])
    bare_rep = bare_rec["observed"]["replayed"]
    assert bare_rep["status"] == "refused"
    assert bare_rep["failure_state"] == "missing_install_context"
    assert bare_rep["identities"] == [
        ["synthetic vendor alpha", "tool-a"],
        ["synthetic vendor beta", "tool-b"],
    ]
    assert bare_rep["install_count"] == 3
    assert bare_rep["installs_valid"] is False
    assert bare_rep["error_codes"] == [
        "missing_install_context:vendor",
        "missing_install_context:product_name",
    ]

    missing_rec = _build_replay_record(by_id["SW-006-MISSING-VERSION-AND-PLATFORM"])
    missing_rep = missing_rec["observed"]["replayed"]
    assert missing_rep["status"] == "refused"
    assert missing_rep["failure_state"] == "missing_install_context"
    assert missing_rep["identities"] == []
    assert missing_rep["error_codes"] == [
        "missing_install_context:version",
        "missing_install_context:platform",
    ]

    # T01 validator rejects any empty or None required install field individually.
    base_install = copy.deepcopy(fixture["installs"][0])
    for required_field in PARENT_T02.ORDERED_REQUIRED_INSTALL_FIELDS:
        for bad_value in ("", None):
            broken = dict(base_install)
            broken[required_field] = bad_value
            assert PARENT_T01.install_evidence_is_valid(broken) is False

    leak_rec = _build_replay_record(by_id["SW-010-CATALOG-UNIT-RECORD-LEAK-REFUSED"])
    leak_rep = leak_rec["observed"]["replayed"]
    assert leak_rep["status"] == "refused"
    assert leak_rep["failure_state"] == "unit_record_in_software_catalog"
    assert leak_rep["error_codes"] == [
        "unit_record_in_software_catalog:install_location",
        "unit_record_in_software_catalog:observed_at",
        "unit_record_in_software_catalog:source_record_id",
    ]

    # Every unit-only key must be rejected if placed inside software_catalog.
    for unit_key in PARENT_T02.UNIT_ONLY_KEYS:
        probe_leak = copy.deepcopy(by_id["SW-010-CATALOG-UNIT-RECORD-LEAK-REFUSED"])
        probe_leak["input"]["products"] = [
            {
                "vendor": "Example Corp",
                "product_name": "sidecar",
                "license": "unknown",
                "collection": "software_catalog",
                unit_key: "synthetic-unit-value",
            }
        ]
        probe_out = PARENT_T02.replay_software_case(probe_leak)
        assert probe_out["status"] == "refused"
        assert probe_out["failure_state"] == "unit_record_in_software_catalog"
        assert probe_out["error_codes"] == [f"unit_record_in_software_catalog:{unit_key}"]


def test_portable_apps_aliases_and_two_installs_boundaries() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    # Portable app missing install_location is refused, including whitespace-only path.
    portable_missing = _build_replay_record(by_id["SW-007-PORTABLE-MISSING-LOCATION"])
    assert portable_missing["observed"]["replayed"]["status"] == "refused"
    assert portable_missing["observed"]["replayed"]["failure_state"] == (
        "portable_missing_install_location"
    )
    blank_loc_probe = copy.deepcopy(by_id["SW-007-PORTABLE-MISSING-LOCATION"])
    blank_loc_probe["input"]["installs"][0]["install_location"] = "   "
    assert PARENT_T02.replay_software_case(blank_loc_probe)["failure_state"] == (
        "portable_missing_install_location"
    )

    # License unknown/null vs whitespace-only boundary.
    lic_case = by_id["SW-011-LICENSE-UNKNOWN-VS-EMPTY-BOUNDARY"]
    lic_products = lic_case["input"]["products"]
    assert PARENT_T01.license_is_valid(lic_products[0]) is True
    assert PARENT_T01.license_is_valid(lic_products[1]) is True
    assert PARENT_T01.license_is_valid(lic_products[2]) is False
    lic_rec = _build_replay_record(lic_case)
    assert lic_rec["observed"]["replayed"]["status"] == "refused"
    assert lic_rec["observed"]["replayed"]["failure_state"] == "invalid_empty_license"
    assert lic_rec["observed"]["replayed"]["license_valid"] is False
    assert lic_rec["observed"]["replayed"]["error_codes"] == ["invalid_empty_license:alpha-blank"]

    # Alias case and whitespace boundary resolves to one catalog identity with 2 installs.
    alias_case = by_id["SW-012-ALIAS-CASE-WHITESPACE-BOUNDARY"]
    alias_rec = _build_replay_record(alias_case)
    assert alias_rec["observed"]["replayed"]["status"] == "valid"
    assert alias_rec["observed"]["replayed"]["identities"] == [
        ["python software foundation", "python"]
    ]
    assert alias_rec["observed"]["replayed"]["install_count"] == 2
    assert alias_rec["observed"]["t01_grouped_counts"] == {
        "python software foundation:python": 2
    }
    aliases = alias_case["input"]["aliases"]
    assert PARENT_T01.product_identity_key(
        alias_case["input"]["installs"][0], aliases
    ) == PARENT_T01.product_identity_key(
        alias_case["input"]["installs"][1], aliases
    )

    # Two installs of the exact same product and version across platforms stay distinct.
    two_case = by_id["SW-013-SAME-VERSION-TWO-INSTALLS-BOUNDARY"]
    two_rec = _build_replay_record(two_case)
    assert two_rec["observed"]["replayed"]["status"] == "valid"
    assert two_rec["observed"]["replayed"]["identities"] == [["example corp", "sidecar"]]
    assert two_rec["observed"]["replayed"]["install_count"] == 2
    assert two_rec["observed"]["t01_grouped_counts"] == {"example corp:sidecar": 2}
    grouped_two = PARENT_T01.group_by_identity(two_case["input"]["installs"])
    (records,) = grouped_two.values()
    assert len(records) == 2
    assert {r["platform"] for r in records} == {"windows", "darwin"}
    assert {r["install_location"] for r in records} == {
        "C:\\portable\\sidecar",
        "/Applications/SyntheticSidecar.app",
    }


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    by_id = _cases_by_id(fixture)

    first = [_build_replay_record(by_id[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_build_replay_record(by_id[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot
