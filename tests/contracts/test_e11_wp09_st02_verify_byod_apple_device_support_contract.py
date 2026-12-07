"""Offline contract verification suite for UAD-E11-WP09-T01-ST02 (#804).

Verifies the Apple User Enrollment (BYOD) privacy boundary contract
(``docs/architecture/contracts/e11-09-apple-byod.md``) and parent collector
implementation (``collectors/apple/byod/e11_wp09_apple_byod.py`` and
``collectors/apple/byod/e11_wp09_apple_byod_policy.py``, #780) against the
sibling ST01 synthetic fixtures under ``tests/fixtures/uad/e11/apple/byod/``
(#803) and the parent fixture file ``collectors/apple/byod/e11_wp09_fixtures.json``.

Package-specific invariant:
    Only management-scoped inventory is stored; personal app list and device
    identifiers outside policy are discarded rather than masked after
    persistence.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
BYOD_DIR = ROOT / "collectors" / "apple" / "byod"
POLICY_PATH = BYOD_DIR / "e11_wp09_apple_byod_policy.py"
COLLECTOR_PATH = BYOD_DIR / "e11_wp09_apple_byod.py"
PARENT_FIXTURES_PATH = BYOD_DIR / "e11_wp09_fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "byod"
ST01_FIXTURES_PATH = ST01_FIXTURE_DIR / "fixtures.json"
ST01_EXPECTED_OUTPUTS_PATH = ST01_FIXTURE_DIR / "expected-outputs.json"
ST01_NEGATIVE_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-09-apple-byod.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

INVARIANT_STATEMENT = (
    "Only management-scoped inventory is stored; personal app list and device "
    "identifiers outside policy are discarded rather than masked after persistence."
)

# Explicit record of capabilities intentionally not exercised in this offline
# contract verification suite (aligned with e11-09-apple-byod.md).
UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "live-abm-and-managed-apple-account",
        "capability": "Live Apple Business Manager and Managed Apple Account User Enrollment verification",
        "reason": "Offline verification consumes synthetic JSON fixtures only; no live Apple identity or MDM enrollment traffic is sent.",
        "contract_reference": "Section 9: Live Apple Business Manager / Managed Apple Account replay",
        "doc_keyword": "apple business manager",
    },
    {
        "id": "live-physical-ios-ipados-macos-byod-replay",
        "capability": "Physical iOS, iPadOS, and macOS BYOD User Enrollment device replay",
        "reason": "project/platform-matrix.yaml marks macOS Intel, macOS Apple Silicon, iPhone, and iPad as not-yet-verified with evidence: null.",
        "contract_reference": "Section 2 & Section 9: platform_matrix_status remains not-yet-verified",
        "doc_keyword": "not-yet-verified",
    },
    {
        "id": "live-mdm-push-and-apfs-volume-inspection",
        "capability": "Live MDM APNs push transport and on-device APFS volume separation inspection",
        "reason": "APFS separation and Managed Apple Account flags are asserted from synthetic EnrollmentProof inputs without live device I/O.",
        "contract_reference": "Section 4: Enrollment proof and enrollment-mode gate",
        "doc_keyword": "apfs",
    },
    {
        "id": "live-postgresql-three-collections-persistence",
        "capability": "Live PostgreSQL persistence across user_data, hardware_catalog, and software_catalog schemas",
        "reason": "ByodInventoryStore and catalog_projection() operate strictly in memory without database drivers or live PostgreSQL I/O.",
        "contract_reference": "Section 7: Three-collections isolation verified in memory",
        "doc_keyword": "user_data",
    },
    {
        "id": "volunteer-compute-opt-in-execution",
        "capability": "Volunteer compute workload scheduling and execution after separate opt-in",
        "reason": "ByodQueryScope enforces compute_opt_in_granted=False and refuses compute commands (compute_start, project_attach, run_benchmarks, fold).",
        "contract_reference": "Section 3: Passive discovery and zero device control",
        "doc_keyword": "compute_opt_in_granted",
    },
)

STDLIB_MODULES_ALLOWED = frozenset(
    {
        "__future__",
        "collections.abc",
        "dataclasses",
        "datetime",
        "e11_wp09_apple_byod_policy",
        "hashlib",
        "importlib.util",
        "json",
        "pathlib",
        "re",
        "sys",
        "typing",
    }
)

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "aiohttp",
        "http",
        "httpx",
        "os",
        "plistlib",
        "psycopg",
        "psycopg2",
        "requests",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)

_UUID_LOWER_RX = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_UTC_Z_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_MAC_RX = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")


def _load_module(
    name: str,
    path: Path,
    *,
    temp_aliases: dict[str, ModuleType] | None = None,
) -> ModuleType:
    """Load a module using a per-WP sys.modules key before exec_module."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod

    sentinel = object()
    saved: dict[str, Any] = {}
    if temp_aliases:
        for alias, target in temp_aliases.items():
            saved[alias] = sys.modules.get(alias, sentinel)
            sys.modules[alias] = target
    try:
        spec.loader.exec_module(mod)
    finally:
        for alias, prev in saved.items():
            if prev is sentinel:
                sys.modules.pop(alias, None)
            else:
                sys.modules[alias] = prev
    return mod


policy = _load_module("uad_e11_wp09_st02_apple_byod_policy", POLICY_PATH)
byod = _load_module(
    "uad_e11_wp09_st02_apple_byod",
    COLLECTOR_PATH,
    temp_aliases={"e11_wp09_apple_byod_policy": policy},
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)

ST01_FIXTURE_DOC: dict[str, Any] = byod.load_fixture(ST01_FIXTURES_PATH)
ST01_CASE_BY_ID: dict[str, dict[str, Any]] = {
    case["id"]: case for case in ST01_FIXTURE_DOC["cases"]
}
ST01_EXPECTED_OUTPUTS: dict[str, Any] = json.loads(
    ST01_EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8")
)
ST01_NEGATIVE_CONTROLS: dict[str, Any] = json.loads(
    ST01_NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DOC: dict[str, Any] = byod.load_fixture(PARENT_FIXTURES_PATH)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee all tests remain 100% offline with zero subprocess or network I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: no socket connect"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no urlopen"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocess.run"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocess.Popen"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "call",
            side_effect=AssertionError("offline contract suite: no subprocess.call"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "check_call",
            side_effect=AssertionError("offline contract suite: no subprocess.check_call"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "check_output",
            side_effect=AssertionError("offline contract suite: no subprocess.check_output"),
        ),
    ):
        yield


def _build_scope(doc: dict[str, Any], case: dict[str, Any]) -> Any:
    merged = {**doc["base_scope"], **case["scope"]}
    if merged.get("pagination") is not None:
        merged["pagination"] = byod.Pagination(**merged["pagination"])
    return byod.ByodQueryScope(command=case["command"], **merged)


def _build_proof(doc: dict[str, Any], case: dict[str, Any]) -> Any:
    raw = case["enrollment_proof"]
    if raw is None:
        return None
    merged = {**doc["base_proof"], **raw}
    return byod.EnrollmentProof(**merged)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_meta":
        mutated["apple_byod"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            remaining = [tag for tag in case["tags"] if tag != target]
            case["tags"] = remaining or ["denied"]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


def _extract_marked_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _assert_decision_contract_invariants(
    decision: Any,
    scope: Any,
    case: dict[str, Any],
) -> dict[str, Any]:
    expected = case["expected"]
    cid = case["id"]

    assert decision.status == expected["status"], cid
    assert decision.quality_state == expected["quality_state"], cid
    assert decision.persistence_allowed is expected["persistence_allowed"], cid
    assert decision.enrollment_proof_status == expected["enrollment_proof_status"], cid
    assert list(decision.partial_reasons) == expected["partial_reasons"], cid
    assert dict(decision.enrollment_identifiers) == expected["enrollment_identifiers"], cid
    assert dict(decision.device_information) == expected["device_information"], cid
    assert [dict(a) for a in decision.installed_applications] == expected[
        "installed_applications"
    ], cid
    assert dict(decision.security_info) == expected["security_info"], cid
    assert list(decision.discarded_field_names) == expected["discarded_field_names"], cid
    assert (
        decision.discarded_personal_apps_count
        == expected["discarded_personal_apps_count"]
    ), cid
    assert (
        decision.discarded_device_identifiers_count
        == expected["discarded_device_identifiers_count"]
    ), cid
    assert list(decision.user_data_fields) == expected["user_data_fields"], cid

    dumped = decision.to_dict()
    assert dumped["source"] == byod.SOURCE, cid
    assert dumped["collection"] == "user_data", cid
    assert dumped["status"] in byod.STATUSES, cid
    assert dumped["post_persistence_masking_used"] is False, cid
    assert dumped["zero_device_control_commands"] is True, cid
    assert dumped["passive_discovery_only"] is True, cid
    assert dumped["compute_opt_in_granted"] is False, cid

    max_len = OBSERVATION_SCHEMA["properties"]["source_record_id"]["maxLength"]
    assert dumped["source_record_id"].startswith(f"apple-byod:{scope.command}:"), cid
    assert 1 <= len(dumped["source_record_id"]) <= max_len, cid
    assert _UUID_LOWER_RX.fullmatch(dumped["query_scope"]["tenant_id"]), cid
    assert _UUID_LOWER_RX.fullmatch(dumped["query_scope"]["device_id"]), cid
    assert _UTC_Z_RX.fullmatch(dumped["query_scope"]["queried_at"]), cid

    assert set(dumped["unverified_fields"]) >= {
        "device_hardware_identifiers",
        "personal_applications",
        "whole_device_app_inventory",
        "platform_matrix_verification",
    }, cid

    if decision.persistence_allowed:
        assert decision.storage_stage == "pre_persistence_filtered", cid
        assert decision.persisted_record is not None, cid
        rec = decision.persisted_record
        assert rec["collection"] == "user_data", cid
        assert rec["storage_stage"] == "pre_persistence_filtered", cid
        assert rec["post_persistence_masking_used"] is False, cid
        assert rec["platform_matrix_status"] == "not-yet-verified", cid
        assert rec["catalog_id"] is None, cid
        assert rec["match_confidence"] is None, cid
        assert rec["zero_device_control_commands"] is True, cid
        assert rec["passive_discovery_only"] is True, cid
        assert rec["compute_opt_in_granted"] is False, cid
        norm = rec["normalized_value"]
        assert norm["personal_apps_visibility"] == "not_collected_out_of_policy", cid
        assert norm["whole_device_app_inventory_claimed"] is False, cid
        assert norm["uninstall_inferred"] is False, cid
        byod.verify_no_post_persistence_masking(rec)
    else:
        assert decision.storage_stage == "rejected_no_persistence", cid
        assert decision.persisted_record is None, cid
        assert dumped["device_information"] == {}, cid
        assert dumped["installed_applications"] == [], cid
        assert dumped["security_info"] == {}, cid
        assert dumped["enrollment_identifiers"] == {}, cid

    return dumped


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E11-WP09-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP09-T01-ST02",
        "issue": 804,
        "parent_issue": 780,
        "sibling_fixture_issue": 803,
        "contract": "uad.e11.apple.byod",
        "schema_version": byod.SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "approved_commands": list(policy.INVENTORY_COMMANDS),
        "project_platforms": sorted(policy.PROJECT_PLATFORMS),
        "enrollment_modes": sorted(policy.ALLOWED_ENROLLMENT_MODES),
        "exercised": {
            "st01_cases": len(ST01_FIXTURE_DOC["cases"]),
            "parent_cases": len(PARENT_FIXTURE_DOC["cases"]),
            "st01_persisted_invariant_cases": len(
                ST01_EXPECTED_OUTPUTS["expected_persisted_invariants_by_case_id"]
            ),
            "st01_profile_removal_variants": len(
                ST01_FIXTURE_DOC["removal_scenarios"][
                    "profile_removal_and_revocation_variants"
                ]
            ),
            "invalid_scopes": len(ST01_NEGATIVE_CONTROLS["invalid_scopes"]),
            "invalid_proofs": len(ST01_NEGATIVE_CONTROLS["invalid_proofs"]),
            "rejected_proof_gates": len(ST01_NEGATIVE_CONTROLS["rejected_proof_gates"]),
            "invalid_fixtures": len(ST01_NEGATIVE_CONTROLS["invalid_fixtures"]),
            "refused_commands": len(ST01_NEGATIVE_CONTROLS["refused_commands"]),
            "malformed_and_error_responses": len(
                ST01_NEGATIVE_CONTROLS["malformed_and_error_responses"]
            ),
            "post_persistence_masking_controls": len(
                ST01_NEGATIVE_CONTROLS["post_persistence_masking_controls"]
            ),
        },
        "offline_only": True,
        "live_network_used": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, offline AST safety, and doc/matrix alignment -------


def test_per_wp_sys_modules_registration_and_policy_binding() -> None:
    assert sys.modules["uad_e11_wp09_st02_apple_byod_policy"] is policy
    assert sys.modules["uad_e11_wp09_st02_apple_byod"] is byod
    assert byod.policy is policy
    assert policy.__file__ == str(POLICY_PATH)
    assert byod.__file__ == str(COLLECTOR_PATH)


def test_collector_modules_are_stdlib_only_and_free_of_io_or_control_dispatch() -> None:
    for path in (POLICY_PATH, COLLECTOR_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".", 1)[0]
                    assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (
                        path.name,
                        alias.name,
                    )
                    assert alias.name in STDLIB_MODULES_ALLOWED, (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                assert node.module is not None
                root_pkg = node.module.split(".", 1)[0]
                assert root_pkg not in FORBIDDEN_RUNTIME_IMPORTS, (
                    path.name,
                    node.module,
                )
                assert node.module in STDLIB_MODULES_ALLOWED, (path.name, node.module)

    assert policy.INVENTORY_COMMANDS == (
        "DeviceInformation",
        "InstalledApplicationList",
        "SecurityInfo",
    )


def test_contract_doc_hygiene_and_platform_matrix_alignment() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (BYOD_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert "UAD-E11-WP09-T01" in CONTRACT_DOC
    assert "#780" in CONTRACT_DOC
    assert "#803" in CONTRACT_DOC
    assert "#804" in CONTRACT_DOC
    assert policy.APPLE_MDM_DOCUMENTATION_ROOT in CONTRACT_DOC
    assert policy.USER_ENROLLMENT_GUIDE in CONTRACT_DOC

    assert _extract_marked_block(CONTRACT_DOC, "BYOD FIELD POLICY TABLE") == (
        policy.render_byod_field_policy_table()
    )
    assert _extract_marked_block(CONTRACT_DOC, "BYOD CASE TABLE") == (
        byod.render_byod_case_table(PARENT_FIXTURE_DOC)
    )

    assert "## 1. User Data Collection" in THREE_COLLECTIONS_DOC
    assert "## 2. Universal Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "## 3. Universal Software Catalog" in THREE_COLLECTIONS_DOC

    by_platform = {entry["platform"]: entry for entry in PLATFORM_MATRIX["platforms"]}
    for name in ("macOS Intel", "macOS Apple Silicon", "iPhone", "iPad"):
        assert by_platform[name]["status"] == "not-yet-verified", name
        assert by_platform[name]["evidence"] is None, name


# --- 2. ST01 & parent fixture bundles and replay contract ------------------


def test_st01_and_parent_fixtures_are_synthetic_pinned_and_1_to_1_covered() -> None:
    for doc in (ST01_FIXTURE_DOC, PARENT_FIXTURE_DOC):
        assert doc["synthetic"] is True
        assert doc["work_item"] == "UAD-E11-WP09-T01"
        meta = doc["apple_byod"]
        assert meta["documentation_root"] == policy.APPLE_MDM_DOCUMENTATION_ROOT
        assert meta["user_enrollment_guide"] == policy.USER_ENROLLMENT_GUIDE
        assert meta["read_at"] == policy.DOCUMENTATION_READ_AT
        assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
        assert meta["platform_matrix_status"] == "not-yet-verified"
        commands = {case["command"] for case in doc["cases"]}
        assert set(policy.INVENTORY_COMMANDS) <= commands
        tags = {tag for case in doc["cases"] for tag in case["tags"]}
        assert byod.REQUIRED_TAGS <= tags

    st01_tags = {tag for case in ST01_FIXTURE_DOC["cases"] for tag in case["tags"]}
    assert {"denied", "deferred", "malformed", "partial", "pagination", "redacted"} <= st01_tags

    for path in (
        ST01_FIXTURES_PATH,
        ST01_EXPECTED_OUTPUTS_PATH,
        ST01_NEGATIVE_CONTROLS_PATH,
    ):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw, path.name
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), path.name
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), path.name
        for mac in _MAC_RX.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    raw_st01 = ST01_FIXTURES_PATH.read_text(encoding="utf-8")
    assert ".example.invalid" in raw_st01
    assert "SYNTH-" in raw_st01
    assert "EXAMPLE-" in raw_st01

    assert ST01_EXPECTED_OUTPUTS["synthetic"] is True
    assert ST01_EXPECTED_OUTPUTS["contains_real_pii_or_serials"] is False
    assert ST01_NEGATIVE_CONTROLS["synthetic"] is True
    assert ST01_NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False

    fixture_ids = [case["id"] for case in ST01_FIXTURE_DOC["cases"]]
    expected_proj_ids = list(
        ST01_EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"]
    )
    assert set(fixture_ids) == set(expected_proj_ids)
    assert len(fixture_ids) == len(expected_proj_ids)


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in ST01_FIXTURE_DOC["cases"]],
)
def test_st01_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = _build_scope(ST01_FIXTURE_DOC, case)
    proof = _build_proof(ST01_FIXTURE_DOC, case)
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], scope, enrollment_proof=proof
    )
    _assert_decision_contract_invariants(decision, scope, case)

    expected_proj = ST01_EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"][
        case["id"]
    ]
    assert byod.catalog_projection(decision) == expected_proj

    # Deterministic source_record_id across fresh deepcopy evaluation.
    replay = byod.enforce_byod_privacy_boundary(
        copy.deepcopy(case["response"]), scope, enrollment_proof=proof
    )
    assert decision.source_record_id == replay.source_record_id
    assert decision.raw_payload_sha256 == replay.raw_payload_sha256


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DOC["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE_DOC["cases"]],
)
def test_parent_fixture_case_matches_collector_contract(case: dict[str, Any]) -> None:
    scope = _build_scope(PARENT_FIXTURE_DOC, case)
    proof = _build_proof(PARENT_FIXTURE_DOC, case)
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], scope, enrollment_proof=proof
    )
    _assert_decision_contract_invariants(decision, scope, case)


# --- 3. Package-specific invariant, pre-persistence discard, and removal ---


@pytest.mark.parametrize(
    "case_id,invariants",
    sorted(ST01_EXPECTED_OUTPUTS["expected_persisted_invariants_by_case_id"].items()),
)
def test_package_invariant_pre_persistence_discard_never_post_masked(
    case_id: str, invariants: dict[str, Any]
) -> None:
    case = ST01_CASE_BY_ID[case_id]
    store = byod.ByodInventoryStore()
    decision = store.ingest(
        case["response"],
        _build_scope(ST01_FIXTURE_DOC, case),
        enrollment_proof=_build_proof(ST01_FIXTURE_DOC, case),
    )

    assert decision.persistence_allowed is True
    assert decision.storage_stage == invariants["storage_stage"]
    assert (
        decision.post_persistence_masking_used
        is invariants["post_persistence_masking_used"]
    )
    assert decision.persisted_record is not None
    assert decision.persisted_record["collection"] == invariants["collection"]

    forbidden = tuple(invariants["forbidden_markers"])
    byod.verify_no_post_persistence_masking(
        decision.persisted_record, forbidden_values=forbidden
    )
    stored = store.records_for_enrollment(
        ST01_FIXTURE_DOC["base_scope"]["tenant_id"],
        ST01_FIXTURE_DOC["base_proof"]["enrollment_id"],
    )
    assert len(stored) == 1
    byod.verify_no_post_persistence_masking(stored[0], forbidden_values=forbidden)


def test_extra_and_only_personal_apps_discarded_pre_persistence() -> None:
    extra_case = ST01_CASE_BY_ID["st01-byod-installed-apps-extra-personal-apps-discarded"]
    extra_dec = byod.enforce_byod_privacy_boundary(
        extra_case["response"],
        _build_scope(ST01_FIXTURE_DOC, extra_case),
        enrollment_proof=_build_proof(ST01_FIXTURE_DOC, extra_case),
    )
    assert extra_dec.status == byod.STATUS_PARTIAL
    assert [app["Identifier"] for app in extra_dec.installed_applications] == [
        "com.example.managed.mail",
        "com.example.managed.vpn",
    ]
    assert extra_dec.discarded_personal_apps_count == 7
    assert extra_dec.discarded_device_identifiers_count == 1
    assert extra_dec.persisted_record is not None
    for app in extra_dec.installed_applications:
        assert app["IsManaged"] is True
        assert "UDID" not in app

    only_personal = ST01_CASE_BY_ID["st01-byod-installed-apps-only-personal-apps-discarded"]
    only_dec = byod.enforce_byod_privacy_boundary(
        only_personal["response"],
        _build_scope(ST01_FIXTURE_DOC, only_personal),
        enrollment_proof=_build_proof(ST01_FIXTURE_DOC, only_personal),
    )
    assert only_dec.status == byod.STATUS_PARTIAL
    assert only_dec.installed_applications == ()
    assert only_dec.discarded_personal_apps_count == 2
    assert only_dec.persisted_record is not None
    norm = only_dec.persisted_record["normalized_value"]
    assert norm["personal_apps_visibility"] == "not_collected_out_of_policy"
    assert norm["whole_device_app_inventory_claimed"] is False
    assert norm["uninstall_inferred"] is False


def test_leaked_device_identifiers_discarded_pre_persistence() -> None:
    case = ST01_CASE_BY_ID["st01-byod-device-info-leaked-identifiers-discarded"]
    decision = byod.enforce_byod_privacy_boundary(
        case["response"],
        _build_scope(ST01_FIXTURE_DOC, case),
        enrollment_proof=_build_proof(ST01_FIXTURE_DOC, case),
    )
    assert decision.persistence_allowed is True
    assert decision.discarded_device_identifiers_count == 14
    for disallowed in (
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "ICCID",
        "EID",
        "HardwareUUID",
        "PersonalAppleID",
        "UserLongName",
    ):
        assert disallowed not in decision.device_information
        assert disallowed not in decision.enrollment_identifiers
        assert disallowed in decision.discarded_field_names


def test_managed_enrollment_removal_purges_and_blocks_subsequent_ingest() -> None:
    scenario = ST01_FIXTURE_DOC["removal_scenarios"]["enrollment_removal_purge"]
    expected = ST01_EXPECTED_OUTPUTS["expected_removal_outcomes"][
        "enrollment_removal_purge"
    ]
    store = byod.ByodInventoryStore()
    tenant_id = scenario["tenant_id"]
    other_tenant = scenario["other_tenant_id"]
    enrollment_id = scenario["enrollment_id"]

    dev_case = ST01_CASE_BY_ID["st01-byod-device-info-valid-ipad"]
    app_case = ST01_CASE_BY_ID["st01-byod-installed-apps-managed-only-clean"]
    sec_case = ST01_CASE_BY_ID["st01-byod-security-info-redacts-secrets"]
    proof = _build_proof(ST01_FIXTURE_DOC, dev_case)

    for case in (dev_case, app_case, sec_case):
        dec = store.ingest(
            case["response"],
            _build_scope(ST01_FIXTURE_DOC, case),
            enrollment_proof=proof,
        )
        assert dec.persistence_allowed is True

    assert len(store.records_for_enrollment(tenant_id, enrollment_id)) == 3

    other_scope = byod.ByodQueryScope(
        tenant_id=other_tenant,
        device_id=scenario["device_id"],
        enrollment_mode=policy.BYOD_USER_ENROLLMENT,
        command="DeviceInformation",
        queried_at=ST01_FIXTURE_DOC["base_scope"]["queried_at"],
    )
    store.ingest(dev_case["response"], other_scope, enrollment_proof=proof)
    assert len(store.records_for_tenant(other_tenant)) == 1

    receipt = store.apply_managed_removal(
        tenant_id=tenant_id,
        enrollment_id=enrollment_id,
        event_type=scenario["event_type"],
        removed_at=scenario["removed_at"],
        reason=scenario["reason"],
    )
    assert receipt.purged_records_count == expected["purged_records_count"]
    assert (
        receipt.persisted_inventory_count_after
        == expected["persisted_inventory_count_after"]
    )
    assert receipt.personal_data_touched is expected["personal_data_touched"]
    assert (
        receipt.whole_device_uninstall_inferred
        is expected["whole_device_uninstall_inferred"]
    )
    assert (
        receipt.zero_device_control_commands is expected["zero_device_control_commands"]
    )
    assert store.records_for_enrollment(tenant_id, enrollment_id) == ()
    assert len(store.removal_receipts) == 1

    blocked = store.ingest(
        app_case["response"],
        _build_scope(ST01_FIXTURE_DOC, app_case),
        enrollment_proof=proof,
    )
    assert blocked.status == expected["post_removal_ingest_status"]
    assert blocked.persistence_allowed is False
    assert blocked.persisted_record is None
    assert blocked.partial_reasons == (expected["post_removal_ingest_reason"],)
    assert len(store.records_for_tenant(other_tenant)) == 1


@pytest.mark.parametrize(
    "variant",
    ST01_FIXTURE_DOC["removal_scenarios"]["profile_removal_and_revocation_variants"],
    ids=[
        v["id"]
        for v in ST01_FIXTURE_DOC["removal_scenarios"][
            "profile_removal_and_revocation_variants"
        ]
    ],
)
def test_profile_removal_and_revocation_variants_purge_and_block(
    variant: dict[str, Any],
) -> None:
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        tenant_id=variant["tenant_id"],
        device_id=variant["device_id"],
        enrollment_mode=policy.BYOD_USER_ENROLLMENT,
        command="DeviceInformation",
        queried_at=ST01_FIXTURE_DOC["base_scope"]["queried_at"],
    )
    proof = byod.EnrollmentProof(
        **{**ST01_FIXTURE_DOC["base_proof"], "enrollment_id": variant["enrollment_id"]}
    )
    response = {
        "Status": "Acknowledged",
        "EnrollmentID": variant["enrollment_id"],
        "QueryResponses": {
            "DeviceName": "Example BYOD Removal Variant",
            "ModelName": "iPad14,5",
            "OSVersion": "18.2",
        },
    }
    first = store.ingest(response, scope, enrollment_proof=proof)
    assert first.persistence_allowed is True

    receipt = store.apply_managed_removal(
        tenant_id=variant["tenant_id"],
        enrollment_id=variant["enrollment_id"],
        event_type=variant["event_type"],
        removed_at=variant["removed_at"],
        reason=variant["reason"],
    )
    assert receipt.purged_records_count == variant["expected_purged_records_count"]
    assert (
        receipt.persisted_inventory_count_after
        == variant["expected_persisted_inventory_count_after"]
    )
    assert receipt.personal_data_touched is False
    assert receipt.zero_device_control_commands is True

    after = store.ingest(response, scope, enrollment_proof=proof)
    assert after.status == byod.STATUS_DENIED
    assert after.persistence_allowed is False
    assert after.partial_reasons == (byod.REASON_REMOVED_ENROLLMENT,)


def test_managed_app_scope_removal_updates_without_whole_device_uninstall() -> None:
    scenario = ST01_FIXTURE_DOC["removal_scenarios"]["managed_app_scope_removal"]
    expected = ST01_EXPECTED_OUTPUTS["expected_removal_outcomes"][
        "managed_app_scope_removal"
    ]
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        tenant_id=scenario["tenant_id"],
        device_id=scenario["device_id"],
        enrollment_mode=policy.BYOD_USER_ENROLLMENT,
        command="InstalledApplicationList",
        queried_at=ST01_FIXTURE_DOC["base_scope"]["queried_at"],
        managed_apps_only=True,
    )
    proof = byod.EnrollmentProof(
        **{**ST01_FIXTURE_DOC["base_proof"], "enrollment_id": scenario["enrollment_id"]}
    )

    def _app_payload(ids: list[str], *, include_personal: bool = False) -> dict[str, Any]:
        items = [
            {
                "Identifier": app_id,
                "Name": f"Example {app_id}",
                "Version": "1.0.0",
                "IsManaged": True,
            }
            for app_id in ids
        ]
        if include_personal:
            items.append(
                {
                    "Identifier": "com.example.personal.untouched",
                    "Name": "Example Personal Untouched",
                    "Version": "1.0.0",
                    "IsManaged": False,
                }
            )
        return {
            "Status": "Acknowledged",
            "EnrollmentID": scenario["enrollment_id"],
            "InstalledApplicationList": items,
        }

    r1 = store.ingest(
        _app_payload(scenario["initial_managed_app_ids"], include_personal=True),
        scope,
        enrollment_proof=proof,
    )
    assert r1.persistence_allowed is True
    assert len(r1.installed_applications) == expected["initial_managed_count"]
    assert r1.persisted_record is not None
    byod.verify_no_post_persistence_masking(
        r1.persisted_record, forbidden_values=("com.example.personal.untouched",)
    )

    r2 = store.ingest(
        _app_payload(scenario["after_removal_managed_app_ids"]),
        scope,
        enrollment_proof=proof,
    )
    assert r2.status == byod.STATUS_COMPLETE
    assert len(r2.installed_applications) == expected["after_removal_managed_count"]
    assert r2.persisted_record is not None
    norm = r2.persisted_record["normalized_value"]
    assert norm["personal_apps_visibility"] == expected["personal_apps_visibility"]
    assert (
        norm["whole_device_app_inventory_claimed"]
        is expected["whole_device_app_inventory_claimed"]
    )
    assert norm["uninstall_inferred"] is expected["uninstall_inferred"]

    r3 = store.ingest(
        _app_payload(scenario["after_all_removed_managed_app_ids"]),
        scope,
        enrollment_proof=proof,
    )
    assert r3.status == byod.STATUS_COMPLETE
    assert (
        len(r3.installed_applications) == expected["after_all_removed_managed_count"]
    )


# --- 4. Explicit unknown/unsupported vs denied separation & device-control -


def test_explicit_unknown_vs_denied_separation_and_zero_device_control() -> None:
    # Unknown enrollment mode, supervised mode, and device-control commands fail closed as
    # 'unsupported' with quality_state='unknown' and proof_status='not_evaluated' (never 'denied').
    for case_id, expected_reason in (
        (
            "st01-byod-supervised-mode-rejected",
            byod.REASON_SUPERVISED_OUTSIDE_BYOD,
        ),
        (
            "st01-byod-unknown-enrollment-mode-rejected",
            byod.REASON_UNSUPPORTED_ENROLLMENT,
        ),
        (
            "st01-byod-device-control-command-refused",
            byod.REASON_DEVICE_CONTROL,
        ),
    ):
        case = ST01_CASE_BY_ID[case_id]
        dec = byod.enforce_byod_privacy_boundary(
            case["response"],
            _build_scope(ST01_FIXTURE_DOC, case),
            enrollment_proof=_build_proof(ST01_FIXTURE_DOC, case),
        )
        assert dec.status == byod.STATUS_UNSUPPORTED, case_id
        assert dec.status != byod.STATUS_DENIED, case_id
        assert dec.quality_state == byod.QUALITY_UNKNOWN, case_id
        assert dec.enrollment_proof_status == "not_evaluated", case_id
        assert dec.persistence_allowed is False, case_id
        assert dec.persisted_record is None, case_id
        assert dec.partial_reasons == (expected_reason,), case_id
        assert dec.zero_device_control_commands is True, case_id

    # Absent, unverified, expired, missing-APFS, unverified-Managed-Apple-Account, mismatched,
    # removed proofs, missing managed_apps_only, and ErrorChain fail closed as 'denied'
    # (never 'unsupported').
    for case_id, expected_reason in (
        ("st01-byod-absent-enrollment-proof", byod.REASON_ABSENT_PROOF),
        ("st01-byod-unverified-enrollment-proof", byod.REASON_UNVERIFIED_PROOF),
        ("st01-byod-expired-enrollment-proof", byod.REASON_EXPIRED_PROOF),
        ("st01-byod-missing-apfs-separation-denied", byod.REASON_MISSING_APFS_SEPARATION),
        (
            "st01-byod-unverified-managed-apple-account-denied",
            byod.REASON_UNVERIFIED_MANAGED_APPLE_ACCOUNT,
        ),
        ("st01-byod-mismatched-enrollment-proof", byod.REASON_PROOF_MISMATCH),
        ("st01-byod-removed-enrollment-proof", byod.REASON_REMOVED_ENROLLMENT),
        ("st01-byod-response-enrollment-status-removed", byod.REASON_REMOVED_ENROLLMENT),
        (
            "st01-byod-installed-apps-missing-managed-apps-only-denied",
            byod.REASON_MANAGED_APPS_ONLY,
        ),
        ("st01-byod-error-chain-denied", byod.REASON_ERROR_CHAIN),
    ):
        case = ST01_CASE_BY_ID[case_id]
        dec = byod.enforce_byod_privacy_boundary(
            case["response"],
            _build_scope(ST01_FIXTURE_DOC, case),
            enrollment_proof=_build_proof(ST01_FIXTURE_DOC, case),
        )
        assert dec.status == byod.STATUS_DENIED, case_id
        assert dec.status != byod.STATUS_UNSUPPORTED, case_id
        assert dec.quality_state == byod.QUALITY_UNKNOWN, case_id
        assert dec.persistence_allowed is False, case_id
        assert dec.persisted_record is None, case_id
        assert dec.partial_reasons == (expected_reason,), case_id
        assert dec.zero_device_control_commands is True, case_id


# --- 5. All ST01 negative controls, catalog isolation, and boundaries ------


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    payload = {
        **ST01_FIXTURE_DOC["base_scope"],
        "command": "DeviceInformation",
        **case["override"],
    }
    if isinstance(payload.get("pagination"), dict):
        with pytest.raises(byod.ByodContractError) as exc_info:
            payload["pagination"] = byod.Pagination(**payload["pagination"])
            byod.ByodQueryScope(**payload)
    else:
        with pytest.raises(byod.ByodContractError) as exc_info:
            byod.ByodQueryScope(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_proofs"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_proofs"]],
)
def test_negative_control_invalid_proof_fails_closed(case: dict[str, Any]) -> None:
    payload = {**ST01_FIXTURE_DOC["base_proof"], **case["override"]}
    with pytest.raises(byod.ByodContractError) as exc_info:
        byod.EnrollmentProof(**payload)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["rejected_proof_gates"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["rejected_proof_gates"]],
)
def test_negative_control_rejected_proof_gate_never_persists(
    case: dict[str, Any],
) -> None:
    store = byod.ByodInventoryStore()
    scope = byod.ByodQueryScope(
        command="InstalledApplicationList",
        **{**ST01_FIXTURE_DOC["base_scope"], "managed_apps_only": True},
    )
    if case["proof_override"] is None:
        proof = None
    else:
        proof = byod.EnrollmentProof(
            **{**ST01_FIXTURE_DOC["base_proof"], **case["proof_override"]}
        )
    response = case["response_override"] or {
        "Status": "Acknowledged",
        "EnrollmentID": ST01_FIXTURE_DOC["base_proof"]["enrollment_id"],
        "InstalledApplicationList": [
            {
                "Identifier": "com.example.managed.mail",
                "Name": "Example Managed Mail",
                "Version": "3.5.0",
                "IsManaged": True,
            }
        ],
    }
    decision = store.ingest(response, scope, enrollment_proof=proof)
    assert decision.status == byod.STATUS_DENIED
    assert decision.persistence_allowed is False
    assert decision.persisted_record is None
    assert decision.enrollment_proof_status == case["expected_proof_status"]
    assert case["expected_reason"] in decision.partial_reasons
    assert store.records_for_tenant(ST01_FIXTURE_DOC["base_scope"]["tenant_id"]) == ()


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_rejected(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(ST01_FIXTURE_DOC, case["mutation"])
    with pytest.raises(byod.ByodContractError) as exc_info:
        byod.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("command", ST01_NEGATIVE_CONTROLS["refused_commands"])
def test_negative_control_refused_command_zero_device_control(command: str) -> None:
    assert policy.classify_command(command) == "refused"
    scope = byod.ByodQueryScope(command=command, **ST01_FIXTURE_DOC["base_scope"])
    proof = byod.EnrollmentProof(**ST01_FIXTURE_DOC["base_proof"])
    decision = byod.enforce_byod_privacy_boundary(
        {"Status": "Acknowledged", "EnrollmentID": proof.enrollment_id},
        scope,
        enrollment_proof=proof,
    )
    assert decision.status == byod.STATUS_UNSUPPORTED
    assert decision.quality_state == byod.QUALITY_UNKNOWN
    assert decision.enrollment_proof_status == "not_evaluated"
    assert decision.persistence_allowed is False
    assert decision.persisted_record is None
    assert decision.partial_reasons == (byod.REASON_DEVICE_CONTROL,)
    assert decision.zero_device_control_commands is True


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["malformed_and_error_responses"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["malformed_and_error_responses"]],
)
def test_negative_control_malformed_and_error_responses(case: dict[str, Any]) -> None:
    scope = byod.ByodQueryScope(
        command=case["command"],
        **{
            **ST01_FIXTURE_DOC["base_scope"],
            "managed_apps_only": case["managed_apps_only"],
        },
    )
    proof = byod.EnrollmentProof(**ST01_FIXTURE_DOC["base_proof"])
    decision = byod.enforce_byod_privacy_boundary(
        case["response"], scope, enrollment_proof=proof
    )
    assert decision.status == case["expected_status"]
    assert decision.persistence_allowed is False
    assert decision.persisted_record is None
    assert decision.partial_reasons == (case["expected_reason"],)
    assert decision.zero_device_control_commands is True


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVE_CONTROLS["post_persistence_masking_controls"],
    ids=[case["id"] for case in ST01_NEGATIVE_CONTROLS["post_persistence_masking_controls"]],
)
def test_negative_control_post_persistence_masking_rejected(
    case: dict[str, Any],
) -> None:
    base_case = ST01_CASE_BY_ID["st01-byod-device-info-valid-ipad"]
    decision = byod.enforce_byod_privacy_boundary(
        base_case["response"],
        _build_scope(ST01_FIXTURE_DOC, base_case),
        enrollment_proof=_build_proof(ST01_FIXTURE_DOC, base_case),
    )
    assert decision.persisted_record is not None
    tampered = copy.deepcopy(dict(decision.persisted_record))
    target = case["patch_target"]
    if target == "top_level":
        tampered.update(case["patch"])
    elif target == "installed_applications":
        tampered["installed_applications"] = case["patch"]
    else:
        tampered[target].update(case["patch"])

    with pytest.raises(byod.ByodContractError) as exc_info:
        byod.verify_no_post_persistence_masking(tampered)
    assert case["expected_error"] in str(exc_info.value)


def test_negative_control_catalog_isolation_and_admission_policies() -> None:
    controls = ST01_NEGATIVE_CONTROLS["catalog_admission_controls"]
    for field in controls["discard_before_persistence_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "discard_before_persistence", field
    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    forbidden = controls["forbidden_in_catalog_projection"]
    for case in ST01_FIXTURE_DOC["cases"]:
        decision = byod.enforce_byod_privacy_boundary(
            case["response"],
            _build_scope(ST01_FIXTURE_DOC, case),
            enrollment_proof=_build_proof(ST01_FIXTURE_DOC, case),
        )
        projection = byod.catalog_projection(decision)
        assert projection["catalog_id"] is None
        assert projection["match_confidence"] is None
        serialized = json.dumps(projection)
        for token in forbidden:
            assert token not in serialized, (case["id"], token)


def test_boundary_error_sanitization_app_limits_and_type_guards() -> None:
    scope = byod.ByodQueryScope(command="DeviceInformation", **ST01_FIXTURE_DOC["base_scope"])
    proof = byod.EnrollmentProof(**ST01_FIXTURE_DOC["base_proof"])

    overlong = "line1\n\t" + ("x" * (policy.MAX_ERROR_DESCRIPTION + 50))
    err_dec = byod.enforce_byod_privacy_boundary(
        {
            "Status": "Error",
            "EnrollmentID": proof.enrollment_id,
            "ErrorChain": [
                "ignored-non-mapping",
                {
                    "ErrorCode": True,
                    "ErrorDomain": "  EXAMPLE   BYOD  ",
                    "USEnglishDescription": overlong,
                },
            ],
        },
        scope,
        enrollment_proof=proof,
    )
    assert err_dec.status == byod.STATUS_DENIED
    assert err_dec.partial_reasons == (byod.REASON_ERROR_CHAIN,)
    assert len(err_dec.errors) == 1
    assert err_dec.errors[0]["error_code"] is None
    assert err_dec.errors[0]["error_domain"] == "EXAMPLE BYOD"
    assert len(err_dec.errors[0]["description"]) == policy.MAX_ERROR_DESCRIPTION

    app_scope = byod.ByodQueryScope(
        command="InstalledApplicationList",
        **{**ST01_FIXTURE_DOC["base_scope"], "managed_apps_only": True},
    )
    too_many = [
        {"Identifier": f"com.example.managed.app{i}", "Name": "App", "IsManaged": True}
        for i in range(policy.MAX_APPLICATIONS + 3)
    ]
    bounded = byod.enforce_byod_privacy_boundary(
        {
            "Status": "Acknowledged",
            "EnrollmentID": proof.enrollment_id,
            "InstalledApplicationList": too_many,
        },
        app_scope,
        enrollment_proof=proof,
    )
    assert bounded.status == byod.STATUS_PARTIAL
    assert bounded.partial_reasons == (byod.REASON_APPLICATION_LIMIT,)
    assert len(bounded.installed_applications) == policy.MAX_APPLICATIONS

    with pytest.raises(byod.ByodContractError, match="ByodQueryScope"):
        byod.enforce_byod_privacy_boundary({}, "not-a-scope")  # type: ignore[arg-type]
    with pytest.raises(byod.ByodContractError, match="EnrollmentProof"):
        byod.enforce_byod_privacy_boundary({}, scope, enrollment_proof="bad")  # type: ignore[arg-type]
    with pytest.raises(byod.ByodContractError, match="ByodBoundaryDecision"):
        byod.catalog_projection({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="field_path"):
        policy.catalog_admission("")

    store = byod.ByodInventoryStore()
    with pytest.raises(byod.ByodContractError, match="unsupported removal event_type"):
        store.apply_managed_removal(
            tenant_id=ST01_FIXTURE_DOC["base_scope"]["tenant_id"],
            enrollment_id=proof.enrollment_id,
            event_type="invalid_event",
            removed_at="2026-12-06T12:30:00Z",
            reason="invalid event test",
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(byod.ByodContractError, match="invalid JSON"):
            byod.load_fixture(bad_json)
        with pytest.raises(byod.ByodContractError, match="cannot read fixture"):
            byod.load_fixture(Path(tmpdir) / "missing.json")


# --- 6. Scoped verification report & explicit unexercised capabilities -----


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP09-T01-ST02"
    assert report["issue"] == 804
    assert report["parent_issue"] == 780
    assert report["sibling_fixture_issue"] == 803
    assert report["schema_version"] == byod.SCHEMA_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert report["approved_commands"] == [
        "DeviceInformation",
        "InstalledApplicationList",
        "SecurityInfo",
    ]
    assert report["project_platforms"] == ["ios", "ipados", "macos"]
    assert report["exercised"] == {
        "st01_cases": 22,
        "parent_cases": 17,
        "st01_persisted_invariant_cases": 7,
        "st01_profile_removal_variants": 2,
        "invalid_scopes": 10,
        "invalid_proofs": 6,
        "rejected_proof_gates": 13,
        "invalid_fixtures": 15,
        "refused_commands": 16,
        "malformed_and_error_responses": 9,
        "post_persistence_masking_controls": 5,
    }

    doc_lower = CONTRACT_DOC.lower()
    deferred_section = _extract_section(
        CONTRACT_DOC, "9. Verification and deferred scope"
    ).lower()
    assert "not-yet-verified" in deferred_section

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_reference"]
        assert item["doc_keyword"] in doc_lower
