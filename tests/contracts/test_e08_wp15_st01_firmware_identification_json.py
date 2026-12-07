"""Offline contract tests for UAD-E08-WP15-T01-ST01 (#615).

Replays every planned synthetic case in
``tests/fixtures/uad/hardware-catalog/firmware-identification.json`` against
``schemas/hardware-catalog/firmware-identification/e08_wp15_firmware_identification.py``
and verifies every positive, negative/refusal, and boundary invariant:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, synthetic-only fixture hygiene, schema alignment, and deterministic
  SHA-256 fixture digest.
- All 23 documented ST01/T01 cases (``FW-001-REGISTER-MFR-A-VERSION-1-2`` through
  ``FW-023-REFUSE-FLASH-OR-UPGRADE-INSTRUCTION``) replay deterministically with
  exact expected dispositions, reasons, and invariant flags.
- Two manufacturers (``mfr-synth-acme`` and ``mfr-synth-beta``) and multiple
  board models sharing version ``"1.2"`` produce distinct ``uuid5`` IDs and
  never collide; unscoped lookups yield ``ambiguous_board_model`` with
  ``collided: false``.
- Incompatible and unlisted board revisions resolve as
  ``incompatible_board_revision`` (``applicable: false``,
  ``resolved_release_id: null``); generic revision wildcards and overlapping
  applicable/incompatible revisions are refused.
- Passive ``user_data`` identification never mutates ``hardware_catalog``,
  accepts ``installed_version: null`` as ``unknown_installed_version``, refuses
  length/segment/32-bit numeric overflows with ``installed_version_overflow``,
  and marks valid newer versions as ``installed_exceeds_catalog: true`` with
  ``upgrade_action: "none"``.
- Collection boundaries, Decision 5A licensing/source-bytes rules, and strict
  prohibition of automatic flash or upgrade instructions hold across every
  operation and nesting depth.

Python stdlib-only (>= 3.12) + pytest; 100% offline; synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "hardware-catalog").is_dir(), (
    "schemas/hardware-catalog marker missing"
)

FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "hardware-catalog"
    / "firmware-identification.json"
)
MODULE_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "firmware-identification"
    / "e08_wp15_firmware_identification.py"
)
SCHEMA_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "firmware-identification"
    / "schema.v1.json"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "hardware-catalog"
    / "firmware-identification"
    / "test_e08_wp15_firmware_identification.py"
)
DOC_PATH = (
    ROOT / "docs" / "planning" / "hardware-catalog" / "firmware-identification.md"
)
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP15-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "FW-001-REGISTER-MFR-A-VERSION-1-2",
    "FW-002-REGISTER-MFR-B-VERSION-1-2",
    "FW-003-REGISTER-MFR-A-SECOND-BOARD-VERSION-1-2",
    "FW-004-LOOKUP-VERSION-1-2-AMBIGUOUS-NO-COLLISION",
    "FW-005-LOOKUP-MFR-A-COMPATIBLE-REV-1-0",
    "FW-006-LOOKUP-MFR-B-VERSION-1-2-ISOLATED",
    "FW-007-LOOKUP-INCOMPATIBLE-BOARD-REVISION",
    "FW-008-LOOKUP-UNLISTED-BOARD-REVISION",
    "FW-009-USER-DATA-IDENTIFY-COMPATIBLE-INSTALLED",
    "FW-010-USER-DATA-IDENTIFY-INCOMPATIBLE-BOARD-REV",
    "FW-011-USER-DATA-NULLABLE-INSTALLED-VERSION-NULL",
    "FW-012-USER-DATA-INSTALLED-VERSION-LENGTH-OVERFLOW-REFUSED",
    "FW-013-USER-DATA-INSTALLED-VERSION-NUMERIC-OVERFLOW-REFUSED",
    "FW-014-USER-DATA-INSTALLED-VERSION-EXCEEDS-CATALOG",
    "FW-015-REFUSE-INSTALLED-VERSION-IN-HARDWARE-CATALOG",
    "FW-016-REFUSE-USER-DATA-TARGET-FOR-CATALOG-REGISTER",
    "FW-017-REFUSE-UNIT-SERIAL-AND-TENANT-ID",
    "FW-018-REFUSE-GENERIC-APPLICABLE-REVISIONS",
    "FW-019-REFUSE-CONFLICTING-REVISION-APPLICABILITY",
    "FW-020-REFUSE-UNAPPROVED-SOURCE-BYTES",
    "FW-021-REFUSE-UNAPPROVED-LICENSE",
    "FW-022-REFUSE-CLEARED-WITHOUT-TERMS",
    "FW-023-REFUSE-FLASH-OR-UPGRADE-INSTRUCTION",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_FW_MOD = _load_module("uad_e08_wp15_st01_firmware_identification", MODULE_PATH)

CONTRACT_VERSION: str = _FW_MOD.CONTRACT_VERSION
COLLECTION: str = _FW_MOD.COLLECTION
USER_DATA_COLLECTION: str = _FW_MOD.USER_DATA_COLLECTION
FIRMWARE_NAMESPACE: uuid.UUID = _FW_MOD.FIRMWARE_NAMESPACE
MAX_VERSION_LENGTH: int = _FW_MOD.MAX_VERSION_LENGTH
MAX_VERSION_SEGMENTS: int = _FW_MOD.MAX_VERSION_SEGMENTS
MAX_VERSION_SEGMENT_VALUE: int = _FW_MOD.MAX_VERSION_SEGMENT_VALUE
MAX_REVISION_LENGTH: int = _FW_MOD.MAX_REVISION_LENGTH
GENERIC_TOKENS: frozenset[str] = _FW_MOD.GENERIC_TOKENS
VALID_FIRMWARE_FAMILIES: frozenset[str] = _FW_MOD.VALID_FIRMWARE_FAMILIES
APPROVED_LICENSE_STATES: frozenset[str] = _FW_MOD.APPROVED_LICENSE_STATES
REJECTED_LICENSE_STATES: frozenset[str] = _FW_MOD.REJECTED_LICENSE_STATES
FirmwareCatalogStore = _FW_MOD.FirmwareCatalogStore
find_device_installed_keys = _FW_MOD.find_device_installed_keys
find_forbidden_keys = _FW_MOD.find_forbidden_keys
has_flash_or_upgrade_instruction = _FW_MOD.has_flash_or_upgrade_instruction
has_unapproved_source_bytes = _FW_MOD.has_unapproved_source_bytes
replay_fixture = _FW_MOD.replay_fixture

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: "
        f"{sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _base_register_op(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": COLLECTION,
        "operation": "register_firmware_release",
        "manufacturer_id": "mfr-synth-example",
        "board_model_slug": "synthboard-example",
        "firmware_family": "uefi_bios",
        "firmware_version": "1.2",
        "applicable_hardware_revisions": ["1.0", "1.1"],
        "incompatible_hardware_revisions": ["2.0"],
        "revision_applicability_state": "verified",
        "spec_claims": [],
        "licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
        },
        "evidence": [
            {
                "source_id": "synthetic:fw-example-registry",
                "source_type": "synthetic_release_note",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "recorded_at": "2026-02-01T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _base_identify_op(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target_collection": USER_DATA_COLLECTION,
        "operation": "identify_device_firmware",
        "tenant_id": "tenant-synth-example-01",
        "device_id": "device-synth-test-01",
        "manufacturer_id": "mfr-synth-example",
        "board_model_slug": "synthboard-example",
        "board_revision": "1.0",
        "firmware_family": "uefi_bios",
        "installed_version": "1.2",
        "observed_at": "2026-02-02T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _replay_up_to(target_case_id: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Replay fixture cases sequentially through target_case_id and return outcome + release map."""
    store = FirmwareCatalogStore()
    releases_by_case: dict[str, str] = {}
    for case in CASES:
        case_id = case["case_id"]
        input_payload = copy.deepcopy(case["input"])
        if "firmware_release_id_case" in input_payload:
            ref_case = input_payload.pop("firmware_release_id_case")
            input_payload["firmware_release_id"] = releases_by_case[ref_case]
        actual = store.apply(input_payload)
        fw = (actual.get("record") or {}).get("firmware_release") or {}
        if fw.get("firmware_release_id"):
            releases_by_case[case_id] = fw["firmware_release_id"]
        if case_id == target_case_id:
            return actual, releases_by_case
    raise AssertionError(f"case_id not found: {target_case_id}")


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
    ):
        assert required_path.is_file(), f"missing artifact: {required_path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (MODULE_PATH.parent / "__init__.py").exists()

    assert FIXTURE["fixture_id"] == "uad.firmware-identification.v1"
    assert FIXTURE["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "synthetic" in FIXTURE["description"].lower()

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case["description"], str) and case["description"]
        assert isinstance(case["input"], dict) and case["input"]
        assert isinstance(case["expected"], dict) and case["expected"]

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert schema["properties"]["contract_version"]["const"] == CONTRACT_VERSION
    assert schema["properties"]["collection"]["const"] == COLLECTION
    fw_props = schema["properties"]["firmware_release"]["properties"]
    assert fw_props["category"]["const"] == "firmware"
    assert fw_props["flash_instruction_issued"]["const"] is False
    assert fw_props["auto_upgrade_recommended"]["const"] is False
    assert set(fw_props["firmware_family"]["enum"]) == VALID_FIRMWARE_FAMILIES
    user_obs = schema["$defs"]["userDataFirmwareObservation"]["properties"]
    assert user_obs["collection"]["const"] == USER_DATA_COLLECTION
    assert user_obs["hardware_catalog_mutated"]["const"] is False
    assert user_obs["flash_instruction_issued"]["const"] is False
    assert user_obs["auto_upgrade_recommended"]["const"] is False
    assert user_obs["upgrade_action"]["const"] == "none"
    assert find_forbidden_keys(schema["properties"]["firmware_release"]) == []
    assert find_device_installed_keys(schema["properties"]["firmware_release"]) == []

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "firmware-identification.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "firmware-identification.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in doc_text, f"{case_id} missing from {DOC_PATH}"


def test_offline_stdlib_only_no_secrets_and_deterministic_digest() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))
    for path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        DOC_PATH,
        PROMPT_PATH,
        MODULE_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"

    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert re.fullmatch(r"[0-9a-f]{64}", digest_1)

    report_1 = replay_fixture(FIXTURE_PATH)
    report_2 = replay_fixture(FIXTURE_PATH)
    assert report_1["fixture_id"] == "uad.firmware-identification.v1"
    assert report_1["fixture_sha256"] == digest_1
    assert report_1["case_count"] == len(EXPECTED_CASE_IDS) == 23
    assert report_1["passed_count"] == 23
    assert report_1["failed_count"] == 0, report_1["unexpected_outputs"]
    assert report_1["unexpected_outputs"] == []
    assert report_2 == report_1


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_individual(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    expected = case["expected"]
    actual, releases_by_case = _replay_up_to(case_id)

    assert actual["disposition"] == expected["disposition"]
    assert actual["reason"] == expected["reason"]
    # Passive invariant holds on every accepted and refused outcome.
    assert actual["flash_instruction_issued"] is False
    assert actual["auto_upgrade_recommended"] is False
    assert actual["upgrade_action"] == "none"

    for flag in (
        "flash_instruction_issued",
        "auto_upgrade_recommended",
        "upgrade_action",
        "hardware_catalog_mutated",
        "installed_version_persisted",
    ):
        if flag in expected:
            assert actual[flag] == expected[flag]

    if "forbidden_fields" in expected:
        assert actual["forbidden_fields"] == expected["forbidden_fields"]

    if actual["disposition"] == "accepted" and "record" in actual:
        fw = actual["record"]["firmware_release"]
        if expected.get("firmware_release_id_present"):
            release_id = fw["firmware_release_id"]
            assert uuid.UUID(release_id).version == 5
        if "distinct_from_case" in expected:
            other_id = releases_by_case[expected["distinct_from_case"]]
            assert fw["firmware_release_id"] != other_id
        if "source_bytes_published" in expected:
            assert fw["licensing"]["source_bytes_published"] is expected["source_bytes_published"]
        if "revision_applicability_state" in expected:
            assert fw["revision_applicability_state"] == expected["revision_applicability_state"]
        assert fw["flash_instruction_issued"] is False
        assert fw["auto_upgrade_recommended"] is False

    if "lookup" in actual:
        lookup = actual["lookup"]
        assert lookup["flash_instruction_issued"] is False
        assert lookup["auto_upgrade_recommended"] is False
        assert lookup["upgrade_action"] == "none"
        for key in ("resolution_status", "collided", "candidate_count", "applicable"):
            if key in expected:
                assert lookup[key] == expected[key]
        if expected.get("resolved_release_id_null"):
            assert lookup["resolved_release_id"] is None
        if "matches_release_case" in expected:
            assert lookup["resolved_release_id"] == releases_by_case[expected["matches_release_case"]]

    if "observation" in actual:
        obs = actual["observation"]
        assert obs["collection"] == USER_DATA_COLLECTION
        assert obs["hardware_catalog_mutated"] is False
        assert obs["flash_instruction_issued"] is False
        assert obs["auto_upgrade_recommended"] is False
        assert obs["upgrade_action"] == "none"
        for key in (
            "identification_status",
            "installed_version",
            "installed_version_state",
            "installed_exceeds_catalog",
            "applicable_to_board_revision",
        ):
            if key in expected:
                assert obs[key] == expected[key]
        if expected.get("catalog_firmware_release_id_null"):
            assert obs["catalog_firmware_release_id"] is None
        if "matches_release_case" in expected:
            assert (
                obs["catalog_firmware_release_id"]
                == releases_by_case[expected["matches_release_case"]]
            )


def test_two_manufacturers_and_multi_board_version_1_2_never_collide() -> None:
    store = FirmwareCatalogStore()
    fw01 = store.apply(copy.deepcopy(CASES_BY_ID["FW-001-REGISTER-MFR-A-VERSION-1-2"]["input"]))
    fw02 = store.apply(copy.deepcopy(CASES_BY_ID["FW-002-REGISTER-MFR-B-VERSION-1-2"]["input"]))
    fw03 = store.apply(
        copy.deepcopy(CASES_BY_ID["FW-003-REGISTER-MFR-A-SECOND-BOARD-VERSION-1-2"]["input"])
    )
    assert all(res["disposition"] == "accepted" for res in (fw01, fw02, fw03))

    id_a1 = fw01["record"]["firmware_release"]["firmware_release_id"]
    id_b1 = fw02["record"]["firmware_release"]["firmware_release_id"]
    id_a2 = fw03["record"]["firmware_release"]["firmware_release_id"]
    assert len({id_a1, id_b1, id_a2}) == 3

    # Distinct firmware_family with same manufacturer, board, and version also gets a distinct ID.
    ec_release = store.apply(
        _base_register_op(
            manufacturer_id="mfr-synth-acme",
            board_model_slug="synthboard-alpha",
            firmware_family="ec",
            firmware_version="1.2",
        )
    )
    assert ec_release["disposition"] == "accepted"
    assert ec_release["record"]["firmware_release"]["firmware_release_id"] not in {
        id_a1,
        id_b1,
        id_a2,
    }

    # Unscoped lookup across version "1.2" returns deterministic sorted candidates with collided=False.
    ambiguous = store.apply(
        copy.deepcopy(CASES_BY_ID["FW-004-LOOKUP-VERSION-1-2-AMBIGUOUS-NO-COLLISION"]["input"])
    )
    assert ambiguous["lookup"]["resolution_status"] == "ambiguous_board_model"
    assert ambiguous["lookup"]["collided"] is False
    assert ambiguous["lookup"]["candidate_count"] == 3
    assert ambiguous["lookup"]["resolved_release_id"] is None
    slugs = [c["board_model_slug"] for c in ambiguous["lookup"]["candidates"]]
    assert slugs == ["synthboard-alpha", "synthboard-pro", "betaboard-z1"]

    # Manufacturer-only lookup with two boards still returns ambiguous_board_model.
    mfr_a_only = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "lookup_firmware_release",
            "manufacturer_id": "mfr-synth-acme",
            "firmware_family": "uefi_bios",
            "firmware_version": "1.2",
        }
    )
    assert mfr_a_only["lookup"]["resolution_status"] == "ambiguous_board_model"
    assert mfr_a_only["lookup"]["candidate_count"] == 2
    assert mfr_a_only["lookup"]["collided"] is False

    # Not-found lookup returns candidate_count=0 without colliding.
    missing = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "lookup_firmware_release",
            "manufacturer_id": "mfr-synth-acme",
            "board_model_slug": "synthboard-alpha",
            "firmware_family": "uefi_bios",
            "firmware_version": "9.9",
        }
    )
    assert missing["disposition"] == "accepted"
    assert missing["lookup"]["resolution_status"] == "not_found"
    assert missing["lookup"]["candidate_count"] == 0
    assert missing["lookup"]["collided"] is False
    assert missing["lookup"]["resolved_release_id"] is None


def test_board_revision_applicability_incompatible_unlisted_and_unknown() -> None:
    store = FirmwareCatalogStore()
    reg_a = store.apply(copy.deepcopy(CASES_BY_ID["FW-001-REGISTER-MFR-A-VERSION-1-2"]["input"]))
    reg_pro = store.apply(
        copy.deepcopy(CASES_BY_ID["FW-003-REGISTER-MFR-A-SECOND-BOARD-VERSION-1-2"]["input"])
    )
    id_a = reg_a["record"]["firmware_release"]["firmware_release_id"]
    id_pro = reg_pro["record"]["firmware_release"]["firmware_release_id"]

    # Unscoped revision on verified release returns matched_unscoped_revision with applicable=None.
    unscoped = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "lookup_firmware_release",
            "manufacturer_id": "mfr-synth-acme",
            "board_model_slug": "synthboard-alpha",
            "firmware_family": "uefi_bios",
            "firmware_version": "1.2",
        }
    )
    assert unscoped["lookup"]["resolution_status"] == "matched_unscoped_revision"
    assert unscoped["lookup"]["applicable"] is None
    assert unscoped["lookup"]["resolved_release_id"] == id_a

    # Explicit incompatible (2.0) and unlisted (3.0) revisions never resolve as applicable.
    for rev in ("2.0", "3.0"):
        res = store.apply(
            {
                "target_collection": COLLECTION,
                "operation": "lookup_firmware_release",
                "manufacturer_id": "mfr-synth-acme",
                "board_model_slug": "synthboard-alpha",
                "firmware_family": "uefi_bios",
                "firmware_version": "1.2",
                "board_revision": rev,
            }
        )
        assert res["lookup"]["resolution_status"] == "incompatible_board_revision"
        assert res["lookup"]["applicable"] is False
        assert res["lookup"]["resolved_release_id"] is None

    # Unknown revision applicability keeps applicable=None and does not reject valid board_revision.
    unk_lookup = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "lookup_firmware_release",
            "manufacturer_id": "mfr-synth-acme",
            "board_model_slug": "synthboard-pro",
            "firmware_family": "uefi_bios",
            "firmware_version": "1.2",
            "board_revision": "1.0",
        }
    )
    assert unk_lookup["lookup"]["resolution_status"] == "revision_applicability_unknown"
    assert unk_lookup["lookup"]["applicable"] is None
    assert unk_lookup["lookup"]["resolved_release_id"] == id_pro

    # Generic wildcard revision tokens and >32 char revisions refused.
    for token in sorted(GENERIC_TOKENS):
        bad_rev = store.apply(
            _base_register_op(
                board_model_slug=f"synth-generic-{len(token)}",
                applicable_hardware_revisions=[token],
            )
        )
        assert bad_rev["disposition"] == "refused"
        assert bad_rev["reason"] == "invalid_applicable_revisions"

    too_long_rev = store.apply(
        _base_register_op(
            board_model_slug="synth-long-rev",
            applicable_hardware_revisions=["r" * (MAX_REVISION_LENGTH + 1)],
        )
    )
    assert too_long_rev["disposition"] == "refused"
    assert too_long_rev["reason"] == "invalid_applicable_revisions"

    # Verified/unverified with empty applicable revisions refused; unknown with non-empty refused.
    assert (
        store.apply(
            _base_register_op(
                board_model_slug="synth-empty-verified",
                applicable_hardware_revisions=[],
                revision_applicability_state="verified",
            )
        )["reason"]
        == "invalid_applicable_revisions"
    )
    assert (
        store.apply(
            _base_register_op(
                board_model_slug="synth-nonempty-unknown",
                applicable_hardware_revisions=["1.0"],
                revision_applicability_state="unknown",
            )
        )["reason"]
        == "invalid_applicable_revisions"
    )

    # Case-insensitive overlap between applicable and incompatible revisions refused.
    conflict = store.apply(
        _base_register_op(
            board_model_slug="synth-overlap-ci",
            applicable_hardware_revisions=["RevA"],
            incompatible_hardware_revisions=["reva"],
        )
    )
    assert conflict["disposition"] == "refused"
    assert conflict["reason"] == "conflicting_revision_applicability"
    assert conflict["conflicting_revisions"] == ["reva"]


def test_user_data_nullable_installed_version_and_overflow_boundaries() -> None:
    store = FirmwareCatalogStore()
    reg = store.apply(_base_register_op())
    assert reg["disposition"] == "accepted"
    release_id = reg["record"]["firmware_release"]["firmware_release_id"]
    releases_snapshot = copy.deepcopy(store.releases)

    # Nullable installed_version=None succeeds in user_data without touching hardware_catalog.
    null_obs = store.apply(_base_identify_op(installed_version=None))
    assert null_obs["disposition"] == "accepted"
    assert null_obs["collection"] == USER_DATA_COLLECTION
    assert null_obs["hardware_catalog_mutated"] is False
    assert null_obs["observation"]["installed_version"] is None
    assert null_obs["observation"]["installed_version_state"] == "unknown"
    assert null_obs["observation"]["identification_status"] == "unknown_installed_version"
    assert null_obs["observation"]["catalog_firmware_release_id"] is None
    assert null_obs["observation"]["installed_exceeds_catalog"] is False

    # Length boundary: 64 chars allowed, 65 chars refused as installed_version_overflow.
    exact_64 = "1.2.3." + "a" * (MAX_VERSION_LENGTH - 6)
    assert len(exact_64) == MAX_VERSION_LENGTH
    ok_64 = store.apply(_base_identify_op(installed_version=exact_64))
    assert ok_64["disposition"] == "accepted"
    assert ok_64["observation"]["identification_status"] == "unmatched_installed_version"

    over_65 = exact_64 + "b"
    assert len(over_65) == MAX_VERSION_LENGTH + 1
    bad_65 = store.apply(_base_identify_op(installed_version=over_65))
    assert bad_65["disposition"] == "refused"
    assert bad_65["reason"] == "installed_version_overflow"
    assert bad_65["installed_version_persisted"] is False
    assert bad_65["hardware_catalog_mutated"] is False

    # Segment count boundary: 8 segments allowed, 9 refused as installed_version_overflow.
    seg_8 = ".".join(["1"] * MAX_VERSION_SEGMENTS)
    assert store.apply(_base_identify_op(installed_version=seg_8))["disposition"] == "accepted"
    seg_9 = ".".join(["1"] * (MAX_VERSION_SEGMENTS + 1))
    bad_seg_9 = store.apply(_base_identify_op(installed_version=seg_9))
    assert bad_seg_9["disposition"] == "refused"
    assert bad_seg_9["reason"] == "installed_version_overflow"
    assert bad_seg_9["installed_version_persisted"] is False

    # 32-bit signed segment boundary: 2147483647 allowed, 2147483648 refused.
    seg_max = f"1.{MAX_VERSION_SEGMENT_VALUE}"
    assert store.apply(_base_identify_op(installed_version=seg_max))["disposition"] == "accepted"
    seg_over = f"1.{MAX_VERSION_SEGMENT_VALUE + 1}"
    bad_num = store.apply(_base_identify_op(installed_version=seg_over))
    assert bad_num["disposition"] == "refused"
    assert bad_num["reason"] == "installed_version_overflow"
    assert bad_num["installed_version_persisted"] is False

    # Invalid / non-string / control-char / generic installed_version refused.
    for bad_ver in ("", "   ", "unknown", "latest", "1.2\x00", 12345, ["1.2"]):
        bad = store.apply(_base_identify_op(installed_version=bad_ver))
        assert bad["disposition"] == "refused"
        assert bad["reason"] == "invalid_installed_version"
        assert bad["installed_version_persisted"] is False

    # Installed version higher than cataloged version sets installed_exceeds_catalog=True without upgrade.
    higher = store.apply(_base_identify_op(installed_version="2.0"))
    assert higher["disposition"] == "accepted"
    assert higher["observation"]["identification_status"] == "unmatched_installed_version"
    assert higher["observation"]["installed_exceeds_catalog"] is True
    assert higher["observation"]["catalog_firmware_release_id"] is None
    assert higher["observation"]["upgrade_action"] == "none"

    # Unscoped board_revision match produces matched_revision_unverified with catalog pointer.
    unscoped_obs = store.apply(_base_identify_op(board_revision=None, installed_version="1.2"))
    assert unscoped_obs["disposition"] == "accepted"
    assert unscoped_obs["observation"]["identification_status"] == "matched_revision_unverified"
    assert unscoped_obs["observation"]["catalog_firmware_release_id"] == release_id
    assert unscoped_obs["observation"]["applicable_to_board_revision"] is None

    assert store.releases == releases_snapshot


def test_collection_boundaries_forbidden_keys_decision_5a_and_flash_prohibition() -> None:
    store = FirmwareCatalogStore()

    # Installed firmware keys at top-level or nested refused in hardware_catalog.
    for bad_payload in (
        _base_register_op(installed_version="1.2"),
        _base_register_op(installed_firmware_version=None),
        _base_register_op(
            spec_claims=[
                {
                    "field": "nested_installed_probe",
                    "value": {"current_firmware_version": "1.2"},
                    "unit": None,
                    "verification_state": "unverified",
                }
            ]
        ),
    ):
        res = store.apply(bad_payload)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_device_installed_firmware"

    # Cross-collection operations refused.
    assert (
        store.apply(_base_register_op(target_collection=USER_DATA_COLLECTION))["reason"]
        == "forbidden_target_collection"
    )
    assert (
        store.apply(_base_identify_op(target_collection=COLLECTION))["reason"]
        == "forbidden_target_collection"
    )

    # Physical serials, asset tags, and tenant/device identifiers refused in hardware_catalog.
    for key, val in (
        ("serial_number", "synthetic-serial-001"),
        ("host_asset_tag", "synthetic-asset-001"),
        ("tenant_id", "tenant-synth-example-01"),
        ("device_id", "device-synth-test-01"),
        ("mac_address", "02:00:00:00:00:01"),
    ):
        res = store.apply(_base_register_op(**{key: val}))
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_unit_or_tenant_identifier"
        assert key in res["forbidden_fields"]

    # Physical serials and raw observations refused even in user_data.
    for key, val in (
        ("board_serial", "synthetic-board-serial-01"),
        ("asset_tag", "synthetic-tag-01"),
        ("raw_observation", "synthetic-raw-blob"),
    ):
        res = store.apply(_base_identify_op(**{key: val}))
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_unit_or_tenant_identifier"
        assert key in res["forbidden_fields"]

    # Decision 5A: unapproved source bytes, unapproved license states, missing terms/evidence refused.
    assert (
        store.apply(_base_register_op(publish_source_bytes=True))["reason"]
        == "unapproved_source_bytes_or_license"
    )
    assert (
        store.apply(_base_register_op(capsule_bytes="synthetic-placeholder-capsule"))["reason"]
        == "unapproved_source_bytes_or_license"
    )
    for bad_state in REJECTED_LICENSE_STATES:
        res = store.apply(
            _base_register_op(
                board_model_slug=f"synth-rej-{bad_state}",
                licensing={"license_state": bad_state, "rights_cleared": False},
            )
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "unapproved_source_bytes_or_license"

    assert (
        store.apply(_base_register_op(licensing=None))["reason"]
        == "missing_licensing"
    )
    assert store.apply(_base_register_op(evidence=[]))["reason"] == "missing_evidence"
    assert (
        store.apply(
            _base_register_op(
                evidence=[
                    {
                        "source_id": "synthetic:cleared-missing-terms",
                        "source_type": "synthetic_open_catalog",
                        "rights": "cleared",
                        "terms": None,
                        "retrieved_at": "2026-02-01T00:00:00Z",
                    }
                ]
            )
        )["reason"]
        == "cleared_rights_require_terms"
    )

    # Automatic flash/upgrade operations or nested keys always refused passively.
    for op in (
        {"target_collection": COLLECTION, "operation": "flash_firmware"},
        {"target_collection": USER_DATA_COLLECTION, "operation": "schedule_firmware_flash"},
        _base_register_op(auto_flash=True),
        _base_identify_op(flash_binary_url="https://example.invalid/synthetic.cap"),
        _base_identify_op(
            nested={"upgrade_command": "synthetic-fwupdmgr-update"}
        ),
    ):
        res = store.apply(op)
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_flash_or_upgrade_instruction"
        assert res["flash_instruction_issued"] is False
        assert res["auto_upgrade_recommended"] is False
        assert res["upgrade_action"] == "none"


def test_append_evidence_preserves_lineage_and_updates_applicability() -> None:
    store = FirmwareCatalogStore()
    reg = store.apply(
        _base_register_op(
            applicable_hardware_revisions=[],
            incompatible_hardware_revisions=[],
            revision_applicability_state="unknown",
        )
    )
    assert reg["disposition"] == "accepted"
    release_id = reg["record"]["firmware_release"]["firmware_release_id"]

    # Appending applicable revisions transitions unknown -> unverified unless explicitly verified.
    appended = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "append_firmware_evidence",
            "firmware_release_id": release_id,
            "applicable_hardware_revisions": ["1.0", "1.1"],
            "licensing": {
                "license_state": next(iter(sorted(APPROVED_LICENSE_STATES))),
                "rights_cleared": True,
            },
            "evidence": [
                {
                    "source_id": "synthetic:corroborating-source",
                    "source_type": "synthetic_advisory",
                    "rights": "cleared",
                    "terms": "CC0-1.0",
                    "retrieved_at": "2026-02-05T00:00:00Z",
                }
            ],
        }
    )
    assert appended["disposition"] == "accepted"
    fw = appended["record"]["firmware_release"]
    assert fw["revision_applicability_state"] == "unverified"
    assert fw["applicable_hardware_revisions"] == ["1.0", "1.1"]
    assert len(fw["evidence"]) == 2

    # Unknown firmware_release_id refused.
    missing = store.apply(
        {
            "target_collection": COLLECTION,
            "operation": "append_firmware_evidence",
            "firmware_release_id": str(uuid.uuid5(FIRMWARE_NAMESPACE, "missing")),
            "licensing": {"license_state": "rights_cleared_synthetic", "rights_cleared": True},
            "evidence": copy.deepcopy(fw["evidence"]),
        }
    )
    assert missing["disposition"] == "refused"
    assert missing["reason"] == "unknown_firmware_release"


def test_negative_controls_catch_weakened_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control 1: if find_device_installed_keys were disabled, FW-015 would not refuse with
    # forbidden_device_installed_firmware.
    fw015_input = copy.deepcopy(
        CASES_BY_ID["FW-015-REFUSE-INSTALLED-VERSION-IN-HARDWARE-CATALOG"]["input"]
    )
    with monkeypatch.context() as mp:
        mp.setattr(_FW_MOD, "find_device_installed_keys", lambda _payload: [])
        res = FirmwareCatalogStore().apply(fw015_input)
        assert res["reason"] != "forbidden_device_installed_firmware"

    # Control 2: if has_flash_or_upgrade_instruction were disabled, FW-023 would not refuse
    # with forbidden_flash_or_upgrade_instruction.
    fw023_input = copy.deepcopy(
        CASES_BY_ID["FW-023-REFUSE-FLASH-OR-UPGRADE-INSTRUCTION"]["input"]
    )
    with monkeypatch.context() as mp:
        mp.setattr(_FW_MOD, "has_flash_or_upgrade_instruction", lambda _payload: False)
        res = FirmwareCatalogStore().apply(fw023_input)
        assert res["reason"] != "forbidden_flash_or_upgrade_instruction"

    # Control 3: if has_unapproved_source_bytes were disabled, FW-020 would not be caught
    # by the source-bytes guard.
    fw020_input = copy.deepcopy(
        CASES_BY_ID["FW-020-REFUSE-UNAPPROVED-SOURCE-BYTES"]["input"]
    )
    with monkeypatch.context() as mp:
        mp.setattr(_FW_MOD, "has_unapproved_source_bytes", lambda _payload: False)
        res = FirmwareCatalogStore().apply(fw020_input)
        assert res["reason"] != "unapproved_source_bytes_or_license"
