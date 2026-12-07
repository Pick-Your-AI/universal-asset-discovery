"""Failure and boundary contract replay tests for UAD-E02-WP05-T02-ST01 (#271).

Replays every negative and boundary software-catalog case in
`tests/fixtures/planning/e02/software-catalog.json` against the real parent T01
contract module
(`schemas/software-catalog/universal-software-catalog-model/software_catalog.py`),
schema contract
(`schemas/software-catalog/universal-software-catalog-model/contract.json`), and
parent T02 contract test suite
(`tests/contracts/test_e02_wp05_t02_software_catalog.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Version reuse across OS (`linux` deb/rpm, `any` pypi, `windows` generic,
  `macos` generic fallback), version reuse across editions (`Community`,
  `Enterprise`, `edition_id=null`), and duplicate-release / cross-edition
  refusals.
- SPDX-unknown values (`unresolved`, `noassertion`, `conflicting`) kept explicit
  and blocked from redistribution, alongside superseding license evidence
  boundaries (same-timestamp acceptance vs earlier-timestamp, cross-subject,
  and cycle refusals).
- Unsupported platforms/ecosystems (`plan9`, `brew`, `winget`), denied source
  permissions (`inaccessible`), live operations, credentials, and unconsented
  compute participation fail closed and never record a live pass.
- Three-collections isolation (`user_data`, `hardware_catalog`,
  `software_catalog`): unit/tenant/serial/install leaks fail closed at any
  depth, source lineage stays preserved, and compute participation stays gated
  on a separate explicit opt-in.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "software-catalog.json"
PARENT_T01_MODULE_PATH = (
    ROOT
    / "schemas"
    / "software-catalog"
    / "universal-software-catalog-model"
    / "software_catalog.py"
)
CONTRACT_JSON_PATH = (
    ROOT
    / "schemas"
    / "software-catalog"
    / "universal-software-catalog-model"
    / "contract.json"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp05_t02_software_catalog.py"
E02_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "software-catalog.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP05-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP05-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp05_t02_st01_parent_t01_software_catalog"
T02_SYS_MODULE_KEY = "uad_e02_wp05_t02_st01_parent_t02_software_catalog"

OBSERVED_STATUS_NOTE = "synthetic_offline_replay_only_not_live_pass"

BOUNDARY_CASE_IDS = (
    "E02-SW-006-SPDX-UNKNOWN-VALUES-KEPT-AND-BLOCKED",
    "E02-SW-007-PURL-CANONICALIZATION-AND-GENERIC-FALLBACK",
    "E02-SW-008-SAME-TIMESTAMP-SUPERSESSION-BOUNDARY",
    "E02-SW-009-EDITION-NULL-VS-NAMED-BOUNDARY",
    "E02-SW-010-PASSIVE-ONLY-NO-COMPUTE-OPT-IN",
)

T01_MAPPED_NEGATIVE_CASE_IDS = (
    "E02-SW-011-INSTALL-ID-LEAK",
    "E02-SW-012-TENANT-ID-LEAK",
    "E02-SW-013-NESTED-SERIAL-LEAK",
    "E02-SW-014-DEVICE-ID-LEAK",
    "E02-SW-015-NON-CANONICAL-PURL-CASE",
    "E02-SW-016-NON-CANONICAL-PURL-QUALIFIER-ORDER",
    "E02-SW-017-PURL-TYPE-NOT-ALLOWED",
    "E02-SW-018-PURL-VERSION-DIFFERS",
    "E02-SW-019-PACKAGE-WITHOUT-RELEASE",
    "E02-SW-020-DUPLICATE-RELEASE-SAME-EDITION-VERSION",
    "E02-SW-021-OPAQUE-VERSION-CLAIMED-COMPARABLE",
    "E02-SW-022-RESOLVED-WITH-NOASSERTION",
    "E02-SW-023-INVALID-SPDX-SYNTAX",
    "E02-SW-024-UNRESOLVED-ALLOWS-REDISTRIBUTION",
    "E02-SW-025-UNRESOLVED-WITH-EXPRESSION",
    "E02-SW-026-SUPERSEDES-OTHER-SUBJECT",
    "E02-SW-027-SUPERSEDING-CLAIM-EARLIER",
    "E02-SW-028-CLAIM-WITHOUT-EVIDENCE",
)

PRECONDITION_AND_CYCLE_NEGATIVE_CASE_IDS = (
    "E02-SW-029-UNSUPPORTED-PLATFORM-PRECONDITION",
    "E02-SW-030-PERMISSION-DENIED-SOURCE",
    "E02-SW-031-LIVE-OPERATIONS-FORBIDDEN",
    "E02-SW-032-CREDENTIALS-FORBIDDEN",
    "E02-SW-033-COMPUTE-WITHOUT-OPT-IN-REFUSED",
    "E02-SW-034-SUPERSESSION-CYCLE-REFUSED",
)

ALL_NEGATIVE_CASE_IDS = (
    *T01_MAPPED_NEGATIVE_CASE_IDS,
    *PRECONDITION_AND_CYCLE_NEGATIVE_CASE_IDS,
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *BOUNDARY_CASE_IDS,
    *ALL_NEGATIVE_CASE_IDS,
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

_FORBIDDEN_CATALOG_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "hostname",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "install_id",
        "installation_id",
        "install_path",
        "tenant_id",
        "user_id",
        "raw_payload",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e02_wp05_t02_st01_")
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


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _walk_keys(node: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key).lower())
            keys.extend(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.extend(_walk_keys(item))
    return keys


def _replay_case_direct(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one case directly against PARENT_T01 and contract.json, returning separated fields."""
    inp = case["input"]
    pre = inp["preconditions"]
    expected = case["expected"]
    platform = pre.get("platform")
    supported = pre.get("supported_platforms", [])

    replayed: dict[str, Any]
    if platform != "multi" and platform not in supported:
        replayed = {
            "accepted": False,
            "status": "unsupported",
            "errors": [f"unsupported_platform:{platform}"],
            "failure_state": "unsupported_platform",
            "live_pass": False,
        }
    elif pre.get("permission") == "denied":
        source_id = pre.get("source_id", "unknown_source")
        replayed = {
            "accepted": False,
            "status": "inaccessible",
            "errors": [f"permission_denied:{source_id}"],
            "failure_state": "permission_denied",
            "live_pass": False,
        }
    else:
        pre_errors: list[str] = []
        if pre.get("live_operations"):
            pre_errors.append("live_operations_forbidden")
        if pre.get("credentials_present"):
            pre_errors.append("credentials_forbidden")
        if pre.get("device_or_user_telemetry_present"):
            pre_errors.append("device_telemetry_forbidden")
        if pre.get("compute_requested") and not pre.get("compute_opt_in"):
            pre_errors.append("compute_opt_in_missing")
        if pre_errors:
            replayed = {
                "accepted": False,
                "status": "refused",
                "errors": pre_errors,
                "failure_state": pre_errors[0],
                "live_pass": False,
            }
        else:
            contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
            dataset = PARENT_T01.apply_patch(fixture["catalog"], inp.get("patch", []))
            errors = PARENT_T01.validate(dataset, contract)
            if errors:
                status = (
                    "unsupported"
                    if any(e.startswith("purl type not allowed:") for e in errors)
                    else "refused"
                )
                replayed = {
                    "accepted": False,
                    "status": status,
                    "errors": errors,
                    "live_pass": False,
                }
            else:
                replayed = {
                    "accepted": True,
                    "status": "valid",
                    "errors": [],
                    "live_pass": False,
                }
                query = inp.get("query", {})
                if "version_raw" in query:
                    releases = [
                        r for r in dataset["releases"] if r["version_raw"] == query["version_raw"]
                    ]
                    replayed["release_count"] = len(releases)
                if "subject_id" in query:
                    current = PARENT_T01.current_license(dataset, query["subject_id"])
                    replayed["current_claim_id"] = current["id"] if current else None
                if "unknown_statuses" in expected:
                    unknown = [c for c in dataset["license_claims"] if c["status"] != "resolved"]
                    replayed["unknown_statuses"] = sorted({c["status"] for c in unknown})
                    replayed["all_redistribution_blocked"] = all(
                        c["redistribution"] != "allowed_with_notices" for c in unknown
                    )
                if "canonical_purl_sample" in expected:
                    replayed["canonical_purl_sample"] = PARENT_T01.canonical_purl(inp["purl_sample"])
                    replayed["operating_systems"] = sorted({p["os"] for p in dataset["packages"]})
                if "compute_participation_allowed" in expected:
                    replayed["compute_participation_allowed"] = bool(pre.get("compute_opt_in", False))
                    replayed["source_lineage_preserved"] = all(
                        bool(rec.get("evidence"))
                        for records in dataset.values()
                        for rec in records
                    )

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed"]["live_pass"]),
        "input": copy.deepcopy(inp),
        "expected": copy.deepcopy(expected),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed": replayed,
            "parent_t02_replayed": PARENT_T02._replay_case(fixture, case),
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp05_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp05_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "load_contract",
        "parse_purl",
        "canonical_purl",
        "spdx_syntax_ok",
        "validate",
        "current_license",
        "apply_patch",
        "run_fixture",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in ("_load_fixture", "_case_by_id", "_replay_case", "PARENT"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_three_collections_boundary() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in _FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern

    fixture = json.loads(raw)
    assert fixture["contract"] == "uad.software-catalog-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True
    assert fixture["work_item"] == "UAD-E02-WP05-T02"
    assert fixture["issue"] == 242
    assert fixture["parent"] == {"id": "UAD-E02-WP05", "issue": 80}
    assert fixture["subtask"] == {"id": "UAD-E02-WP05-T02-ST01", "issue": 271}

    boundary = fixture["three_collections_boundary"]
    assert boundary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["software_catalog_owns"] == [
        "publishers",
        "products",
        "editions",
        "releases",
        "packages",
        "license_claims",
    ]
    assert boundary["unit_specific_records_stay_in"] == "user_data"
    assert boundary["source_payload_lineage_preserved"] is True
    assert boundary["unverified_fields_kept_explicit"] is True
    assert boundary["separate_compute_opt_in_required"] is True

    unsup_entries = fixture["unsupported_platforms_and_permissions"]
    assert {entry["category"] for entry in unsup_entries} == {
        "unsupported_platform",
        "insufficient_permission",
        "forbidden_live_or_active_operation",
    }
    assert all(entry["live_pass"] is False for entry in unsup_entries)

    catalog_keys = set(_walk_keys(fixture["catalog"]))
    assert not (catalog_keys & _FORBIDDEN_CATALOG_TELEMETRY_KEYS), sorted(
        catalog_keys & _FORBIDDEN_CATALOG_TELEMETRY_KEYS
    )

    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val

    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
    assert contract["schema"] == "software_catalog"
    assert set(contract["purl_types"]) == {"deb", "rpm", "pypi", "npm", "nuget", "generic"}
    assert set(contract["license_statuses"]) == {
        "resolved",
        "noassertion",
        "unresolved",
        "conflicting",
    }

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    e02_doc = E02_DOC_PATH.read_text(encoding="utf-8").lower()
    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in st01_prompt.lower(), schema_name
    for token in ("release", "package", "unresolved", "superseding", "spdx"):
        assert token in e02_doc, token
    assert "tests/fixtures/planning/e02/software-catalog.json" in t02_prompt
    assert "tests/fixtures/planning/e02/software-catalog.json" in st01_prompt


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    discovered_neg_or_boundary = tuple(
        c["case_id"]
        for c in fixture["cases"]
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS

    discovered_boundary = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] == "boundary"
    )
    discovered_negative = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] == "negative"
    )
    assert discovered_boundary == BOUNDARY_CASE_IDS
    assert discovered_negative == ALL_NEGATIVE_CASE_IDS

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["input"] is not case["expected"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["input"] is not case["observed"], case_id

        pre = case["input"]["preconditions"]
        assert pre["synthetic_only"] is True, case_id
        assert pre["compute_opt_in"] is False, case_id
        assert pre["device_or_user_telemetry_present"] is False, case_id
        assert pre["target_collection"] == "software_catalog", case_id

        obs = case["observed"]
        assert obs["live_pass"] is False, case_id
        assert obs["status_note"] == OBSERVED_STATUS_NOTE, case_id

        if case["kind"] == "boundary":
            assert case["expected"]["accepted"] is True, case_id
            assert case["failure_state"] is None, case_id
        else:
            assert case["expected"]["accepted"] is False, case_id
            assert isinstance(case["expected"]["expected_error_prefix"], str), case_id
            assert case["expected"]["expected_error_prefix"], case_id
            assert obs["error_prefix_matched"] is True, case_id
            assert isinstance(case["failure_state"], str) and case["failure_state"], case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _replay_case_direct(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["kind"] in {"negative", "boundary"}
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]
    parent_t02 = record["observed"]["parent_t02_replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False
    assert parent_t02["live_pass"] is False
    assert replayed["accepted"] == expected["accepted"] == fixture_observed["accepted"] == parent_t02["accepted"]
    assert replayed["status"] == expected["status"] == fixture_observed["status"] == parent_t02["status"]
    assert replayed["errors"] == parent_t02["errors"]

    if expected["accepted"]:
        assert replayed["errors"] == [] == fixture_observed["errors"]
        assert record["failure_state"] is None
        for key in (
            "unknown_statuses",
            "all_redistribution_blocked",
            "canonical_purl_sample",
            "operating_systems",
            "current_claim_id",
            "release_count",
            "compute_participation_allowed",
            "source_lineage_preserved",
        ):
            if key in expected:
                assert replayed[key] == expected[key] == fixture_observed[key] == parent_t02[key], (
                    case_id,
                    key,
                )
    else:
        prefix = expected["expected_error_prefix"]
        assert prefix is not None
        assert any(err.startswith(prefix) for err in replayed["errors"]), (
            case_id,
            prefix,
            replayed["errors"],
        )
        assert fixture_observed["error_prefix_matched"] is True
        assert isinstance(record["failure_state"], str) and record["failure_state"]
        if "failure_state" in replayed:
            assert replayed["failure_state"] == record["failure_state"]

    # Mutating a copy of observed must never alter expected or the input preconditions.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["accepted"] = not expected["accepted"]
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]


# ------------------------------------------------------------------ T01 negative_cases & ST01 domain invariants


def test_all_t01_negative_cases_replayed_directly_through_t01_validator() -> None:
    fixture = _load_fixture()
    assert PARENT_T01.run_fixture(FIXTURE_PATH) == []

    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
    cases = _cases_by_id(fixture)
    mapped_by_name = {
        cases[cid]["negative_case_name"]: cases[cid]
        for cid in T01_MAPPED_NEGATIVE_CASE_IDS
    }
    assert len(fixture["negative_cases"]) == 18
    assert set(mapped_by_name) == {neg["name"] for neg in fixture["negative_cases"]}

    for neg in fixture["negative_cases"]:
        name = neg["name"]
        case = mapped_by_name[name]
        assert case["input"]["patch"] == neg["patch"], name
        assert case["expected"]["expected_error_prefix"] == neg["expect_error"], name

        mutated = PARENT_T01.apply_patch(fixture["catalog"], neg["patch"])
        errors = PARENT_T01.validate(mutated, contract)
        assert any(err.startswith(neg["expect_error"]) for err in errors), (name, errors)
        assert case["observed"]["live_pass"] is False, name


def test_version_reuse_across_os_editions_and_spdx_unknown_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)

    # 1. Version reuse across OS & generic macOS fallback vs unconfirmed PURL ecosystems.
    os_case = cases["E02-SW-002-VERSION-REUSE-ACROSS-OS"]
    os_rep = PARENT_T02._replay_case(fixture, os_case)
    assert os_rep["release_count"] == 1
    assert os_rep["package_count"] == 4
    assert os_rep["operating_systems"] == ["any", "linux", "windows"]
    assert os_case["observed"]["live_pass"] is False

    purl_boundary = _replay_case_direct(
        fixture, cases["E02-SW-007-PURL-CANONICALIZATION-AND-GENERIC-FALLBACK"]
    )
    assert purl_boundary["observed"]["replayed"]["accepted"] is True
    assert purl_boundary["observed"]["replayed"]["canonical_purl_sample"] == "pkg:pypi/example-editor@2.1.0?os=any"
    assert purl_boundary["observed"]["replayed"]["operating_systems"] == [
        "any",
        "linux",
        "macos",
        "windows",
    ]

    for unconfirmed_purl in (
        "pkg:brew/example-editor@2.1.0",
        "pkg:winget/Example.Editor@2.1.0",
    ):
        patched = PARENT_T01.apply_patch(
            fixture["catalog"],
            [{"op": "set", "path": ["packages", 2, "id"], "value": unconfirmed_purl}],
        )
        errs = PARENT_T01.validate(patched, contract)
        assert any(e.startswith("purl type not allowed:") for e in errs), unconfirmed_purl

    # 2. Version reuse across editions (Community, Enterprise, and edition_id=null) vs duplicates.
    ed_case = cases["E02-SW-003-VERSION-REUSE-ACROSS-EDITIONS"]
    ed_rep = PARENT_T02._replay_case(fixture, ed_case)
    assert ed_rep["release_count"] == 2
    assert ed_rep["edition_ids"] == [
        "uad-sw-ed:example-editor-community",
        "uad-sw-ed:example-editor-enterprise",
    ]

    null_ed = _replay_case_direct(fixture, cases["E02-SW-009-EDITION-NULL-VS-NAMED-BOUNDARY"])
    assert null_ed["observed"]["replayed"]["accepted"] is True
    assert null_ed["observed"]["replayed"]["release_count"] == 3

    dup_rel = _replay_case_direct(
        fixture, cases["E02-SW-020-DUPLICATE-RELEASE-SAME-EDITION-VERSION"]
    )
    assert dup_rel["observed"]["replayed"]["accepted"] is False
    assert dup_rel["failure_state"] == "duplicate_release_identity"

    # 3. SPDX-unknown values kept explicit and blocked from redistribution; superseding evidence rules.
    spdx_boundary = _replay_case_direct(
        fixture, cases["E02-SW-006-SPDX-UNKNOWN-VALUES-KEPT-AND-BLOCKED"]
    )
    assert spdx_boundary["observed"]["replayed"]["unknown_statuses"] == [
        "conflicting",
        "noassertion",
        "unresolved",
    ]
    assert spdx_boundary["observed"]["replayed"]["all_redistribution_blocked"] is True

    same_ts = _replay_case_direct(
        fixture, cases["E02-SW-008-SAME-TIMESTAMP-SUPERSESSION-BOUNDARY"]
    )
    assert same_ts["observed"]["replayed"]["accepted"] is True
    assert same_ts["observed"]["replayed"]["current_claim_id"] == "uad-sw-lic:community-2.1.0-b"

    for spdx_neg_id in (
        "E02-SW-022-RESOLVED-WITH-NOASSERTION",
        "E02-SW-023-INVALID-SPDX-SYNTAX",
        "E02-SW-024-UNRESOLVED-ALLOWS-REDISTRIBUTION",
        "E02-SW-025-UNRESOLVED-WITH-EXPRESSION",
        "E02-SW-026-SUPERSEDES-OTHER-SUBJECT",
        "E02-SW-027-SUPERSEDING-CLAIM-EARLIER",
        "E02-SW-034-SUPERSESSION-CYCLE-REFUSED",
    ):
        rec = _replay_case_direct(fixture, cases[spdx_neg_id])
        assert rec["observed"]["replayed"]["accepted"] is False, spdx_neg_id
        assert rec["observed"]["replayed"]["status"] == "refused", spdx_neg_id
        assert rec["live_pass"] is False, spdx_neg_id

    assert not PARENT_T01.spdx_syntax_ok("MIT OR")
    assert PARENT_T01.spdx_syntax_ok("MIT OR Apache-2.0")


def test_unsupported_platforms_permissions_leaks_and_compute_opt_in_fail_closed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)

    expected_gates = [
        ("E02-SW-017-PURL-TYPE-NOT-ALLOWED", "unsupported", "unsupported_purl_type"),
        ("E02-SW-029-UNSUPPORTED-PLATFORM-PRECONDITION", "unsupported", "unsupported_platform"),
        ("E02-SW-030-PERMISSION-DENIED-SOURCE", "inaccessible", "permission_denied"),
        ("E02-SW-031-LIVE-OPERATIONS-FORBIDDEN", "refused", "live_operations_forbidden"),
        ("E02-SW-032-CREDENTIALS-FORBIDDEN", "refused", "credentials_forbidden"),
        ("E02-SW-033-COMPUTE-WITHOUT-OPT-IN-REFUSED", "refused", "compute_opt_in_missing"),
    ]
    for case_id, expected_status, expected_failure in expected_gates:
        rec = _replay_case_direct(fixture, cases[case_id])
        assert rec["observed"]["replayed"]["accepted"] is False, case_id
        assert rec["observed"]["replayed"]["status"] == expected_status, case_id
        assert rec["failure_state"] == expected_failure, case_id
        assert rec["live_pass"] is False, case_id

    for leak_id in (
        "E02-SW-011-INSTALL-ID-LEAK",
        "E02-SW-012-TENANT-ID-LEAK",
        "E02-SW-013-NESTED-SERIAL-LEAK",
        "E02-SW-014-DEVICE-ID-LEAK",
    ):
        rec = _replay_case_direct(fixture, cases[leak_id])
        assert rec["observed"]["replayed"]["accepted"] is False, leak_id
        assert rec["observed"]["replayed"]["status"] == "refused", leak_id
        assert rec["failure_state"] == "unit_or_tenant_leak_in_software_catalog", leak_id
        assert rec["live_pass"] is False, leak_id

    # Additional three-collections isolation probes on user_id and raw_payload.
    for entity, field, val in (
        ("products", "user_id", "synthetic-user-example"),
        ("releases", "raw_payload", {"synthetic": True}),
    ):
        patched = PARENT_T01.apply_patch(
            fixture["catalog"],
            [{"op": "set", "path": [entity, 0, field], "value": val}],
        )
        errs = PARENT_T01.validate(patched, contract)
        assert any(e.startswith("leak:") for e in errs), (entity, field, errs)

    passive = _replay_case_direct(fixture, cases["E02-SW-010-PASSIVE-ONLY-NO-COMPUTE-OPT-IN"])
    assert passive["observed"]["replayed"]["accepted"] is True
    assert passive["observed"]["replayed"]["compute_participation_allowed"] is False
    assert passive["observed"]["replayed"]["source_lineage_preserved"] is True
    assert passive["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    first = [_replay_case_direct(fixture, cases[cid]) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case_direct(fixture, cases[cid]) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
