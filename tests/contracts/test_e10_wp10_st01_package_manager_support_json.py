"""Offline contract tests for UAD-E10-WP10-T01-ST01 (#740).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/package-manager-support.json`` against
``schemas/software-catalog/package-manager-support/package_manager_support.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero secrets, and
  deterministic SHA-256 fixture digest.
- Replays all 9 documented ST01 cases (``dpkg_read``, ``rpm_read``,
  ``winget_recorded_metadata``, ``brew_recorded_metadata``,
  ``unavailable_executable``, ``partial_list``, ``denied_permission``,
  ``unknown_manager``, ``unsupported_os``) under offline socket guards and
  verifies exact expected dispositions, refusal reasons, statuses, formats,
  and JSON schema conformance.
- Verifies the full supported manager/OS matrix, pinned snapshot & edition
  recording, distinct ``submitted`` / ``observed`` / ``inferred`` claim origins,
  read-only non-mutation invariants (never triggers install/update/remove),
  three-collection isolation, recursive forbidden key refusal, and every
  documented refusal reason.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

PKG_MGR_DIR = ROOT / "schemas" / "software-catalog" / "package-manager-support"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "package-manager-support.json"
MODULE_PATH = PKG_MGR_DIR / "package_manager_support.py"
SCHEMA_PATH = PKG_MGR_DIR / "package-manager-support.schema.json"
PARENT_TEST_PATH = PKG_MGR_DIR / "test_package_manager_support.py"
README_PATH = PKG_MGR_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "package-manager-support.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP10-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP10-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


_PM_MOD = _load_module("uad_e10_wp10_package_manager_support", MODULE_PATH)

COLLECTION: str = _PM_MOD.COLLECTION
CONTRACT_VERSION: str = _PM_MOD.CONTRACT_VERSION
FORBIDDEN_ACTIONS: set[str] = _PM_MOD.FORBIDDEN_ACTIONS
FORBIDDEN_KEYS: set[str] = _PM_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _PM_MOD.FORBIDDEN_KEY_SUBSTRINGS
SUPPORTED_MANAGERS: dict[str, dict[str, Any]] = _PM_MOD.SUPPORTED_MANAGERS
VALID_CLAIM_ORIGINS: set[str] = _PM_MOD.VALID_CLAIM_ORIGINS
VALID_STATUSES: set[str] = _PM_MOD.VALID_STATUSES
PackageManagerSupportStore = _PM_MOD.PackageManagerSupportStore
find_forbidden_keys = _PM_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "dpkg_read",
    "rpm_read",
    "winget_recorded_metadata",
    "brew_recorded_metadata",
    "unavailable_executable",
    "partial_list",
    "denied_permission",
    "unknown_manager",
    "unsupported_os",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_operation(case: dict[str, Any] | None = None, **overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "record_inventory",
        "target_collection": "software_catalog",
        "manager": "dpkg",
        "os": "linux",
        "edition": "synthetic-edition-lts",
        "permission": "read_only",
        "status": "ok",
        "snapshot": "snap-synthetic-pinned-001",
        "recorded_at": "2026-01-15T10:00:00Z",
        "claim_origin": "observed",
        "evidence": [
            {
                "source_id": "synthetic:example-package-manager-source",
                "source_type": "catalog_entry",
                "recorded_at": "2026-01-15T10:00:00Z",
            }
        ],
        "packages": [
            {
                "name": "synthetic-example-pkg",
                "version": "1.2.3",
                "architecture": "amd64",
            }
        ],
    }
    if case is not None:
        op["manager"] = case["manager"]
        op["os"] = case["os"]
        op["status"] = case["status"]
        op["snapshot"] = f"snap-synthetic-{case['case_id']}"
        if case["status"] in {"unavailable", "permission_denied"}:
            op["packages"] = []
    op.update(overrides)
    return op


def _apply_offline(store: PackageManagerSupportStore, operation: dict[str, Any]) -> dict[str, Any]:
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected network socket call")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network create_connection call"),
        ),
    ):
        return store.apply(copy.deepcopy(operation))


def _assert_record_conforms_to_schema(record: dict[str, Any]) -> None:
    """Validate an accepted inventory record against package-manager-support.schema.json."""
    envelope = {
        "contract_version": CONTRACT_VERSION,
        "collection": COLLECTION,
        "inventory": record,
    }
    assert set(envelope.keys()) == set(SCHEMA["required"])
    assert envelope["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert envelope["collection"] == SCHEMA["properties"]["collection"]["const"]

    inv_schema = SCHEMA["properties"]["inventory"]
    inv_props = inv_schema["properties"]
    allowed_inv_keys = set(inv_props.keys())
    required_inv_keys = set(inv_schema["required"])
    assert required_inv_keys.issubset(record.keys())
    assert set(record.keys()).issubset(allowed_inv_keys)

    assert record["manager"] in inv_props["manager"]["enum"]
    assert record["os"] in inv_props["os"]["enum"]

    edition = record.get("edition")
    assert edition is None or (isinstance(edition, str) and len(edition) >= 1)

    assert record["permission"] == inv_props["permission"]["const"]
    assert record["status"] in inv_props["status"]["enum"]
    assert isinstance(record["snapshot"], str) and len(record["snapshot"]) >= 1
    assert ISO_DT_RE.fullmatch(record["recorded_at"])
    datetime.fromisoformat(record["recorded_at"].replace("Z", "+00:00"))

    formats = record["formats"]
    assert isinstance(formats, list) and len(formats) >= inv_props["formats"]["minItems"]
    assert all(isinstance(fmt, str) for fmt in formats)

    packages = record["packages"]
    assert isinstance(packages, list)
    assert all(isinstance(pkg, dict) for pkg in packages)

    assert record["claim_origin"] in inv_props["claim_origin"]["enum"]

    ev_schema = inv_props["evidence"]["items"]
    ev_required = set(ev_schema["required"])
    evidence = record["evidence"]
    assert isinstance(evidence, list) and len(evidence) >= inv_props["evidence"]["minItems"]
    for item in evidence:
        assert set(item.keys()) == ev_required
        assert isinstance(item["source_id"], str) and len(item["source_id"]) >= 1
        assert isinstance(item["source_type"], str) and len(item["source_type"]) >= 1
        assert ISO_DT_RE.fullmatch(item["recorded_at"])
        datetime.fromisoformat(item["recorded_at"].replace("Z", "+00:00"))

    assert find_forbidden_keys(record) == []


def _assert_case_outcome(case: dict[str, Any], result: dict[str, Any]) -> None:
    case_id = case["case_id"]
    expected = case["expected"]
    assert result["disposition"] == expected["disposition"], case_id

    if expected["disposition"] == "refused":
        assert result["reason"] == expected["reason"], case_id
        assert "record" not in result, case_id
        return

    assert result["reason"] == "ok", case_id
    record = result["record"]
    _assert_record_conforms_to_schema(record)

    expected_status = expected.get("status", case["status"])
    assert record["status"] == expected_status, case_id
    assert record["manager"] == case["manager"], case_id
    assert record["os"] == case["os"], case_id
    assert record["permission"] == "read_only", case_id
    assert record["formats"] == list(SUPPORTED_MANAGERS[case["manager"]]["formats"]), case_id


# ---------------------------------------------------------------------------
# 1. Deliverable structure, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_structure_and_unique_test_basename() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_no_network_imports() -> None:
    stdlib_names = sys.stdlib_module_names
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"non-stdlib import {alias.name} in {MODULE_PATH}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden network import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"non-stdlib import {node.module} in {MODULE_PATH}"
            assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden network import {node.module}"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, Path(__file__).resolve()):
        text = text_path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern} matched {text_path}"

    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b

    for case in CASES:
        assert find_forbidden_keys(case) == [], case["case_id"]


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"

    inv_props = SCHEMA["properties"]["inventory"]["properties"]
    assert set(inv_props["manager"]["enum"]) == set(SUPPORTED_MANAGERS.keys())
    assert set(inv_props["os"]["enum"]) == {"linux", "windows", "macos"}
    assert inv_props["permission"]["const"] == "read_only"
    assert set(inv_props["status"]["enum"]) == VALID_STATUSES
    assert set(inv_props["claim_origin"]["enum"]) == VALID_CLAIM_ORIGINS
    assert inv_props["formats"]["minItems"] == 1
    assert inv_props["evidence"]["minItems"] == 1


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS) == 9

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "package-manager-support.json" in prompt_text
    assert "package-manager-support.json" in parent_prompt_text
    assert "package-manager-support.json" in doc_text


def test_fixture_replay_all_cases_offline_with_state_invariants() -> None:
    store = PackageManagerSupportStore()
    replayed_states: dict[str, tuple[str, str]] = {}

    for case in CASES:
        case_id = case["case_id"]
        before_records = copy.deepcopy(store.records)
        result = _apply_offline(store, _make_operation(case))
        _assert_case_outcome(case, result)

        if case["expected"]["disposition"] == "refused":
            assert store.records == before_records, f"{case_id}: refused op mutated store"
        else:
            assert len(store.records) == len(before_records) + 1, case_id

        replayed_states[case_id] = (result["disposition"], result["reason"])

    assert len(replayed_states) == 9
    accepted = [cid for cid, (disp, _) in replayed_states.items() if disp == "accepted"]
    refused = [cid for cid, (disp, _) in replayed_states.items() if disp == "refused"]
    assert len(accepted) == 7
    assert len(refused) == 2

    # Replay determinism check.
    store_b = PackageManagerSupportStore()
    results_a = [_apply_offline(PackageManagerSupportStore(), _make_operation(c)) for c in CASES]
    results_b = [_apply_offline(store_b, _make_operation(c)) for c in CASES]
    assert results_a == results_b


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    store = PackageManagerSupportStore()
    case = CASES_BY_ID[case_id]
    before_records = copy.deepcopy(store.records)
    result = _apply_offline(store, _make_operation(case))
    _assert_case_outcome(case, result)

    if case["expected"]["disposition"] == "refused":
        assert store.records == before_records
    else:
        assert len(store.records) == 1


# ---------------------------------------------------------------------------
# 3. Supported manager/OS matrix, formats, snapshots, and claim origins
# ---------------------------------------------------------------------------


def test_manager_os_matrix_and_expected_formats() -> None:
    expected_formats = {
        "dpkg": ["dpkg-status"],
        "rpm": ["rpm-qa"],
        "winget": ["winget-list"],
        "brew": ["brew-list"],
    }
    valid_pairs = {
        ("dpkg", "linux"),
        ("rpm", "linux"),
        ("winget", "windows"),
        ("brew", "macos"),
    }

    store = PackageManagerSupportStore()
    for manager in ("dpkg", "rpm", "winget", "brew"):
        for os_name in ("linux", "windows", "macos"):
            before = copy.deepcopy(store.records)
            res = _apply_offline(store, _make_operation(manager=manager, os=os_name))
            if (manager, os_name) in valid_pairs:
                assert res["disposition"] == "accepted", (manager, os_name)
                assert res["reason"] == "ok", (manager, os_name)
                assert res["record"]["formats"] == expected_formats[manager]
                _assert_record_conforms_to_schema(res["record"])
                assert len(store.records) == len(before) + 1
            else:
                assert res == {"disposition": "refused", "reason": "unsupported_os"}, (manager, os_name)
                assert store.records == before


def test_manager_os_normalization_editions_pinned_snapshots_and_claim_origins() -> None:
    store = PackageManagerSupportStore()

    # Case-insensitive & whitespace-trimmed manager/os normalization, fractional UTC timestamp,
    # explicit edition preservation, and default source_type in evidence.
    res = _apply_offline(
        store,
        _make_operation(
            manager="  DPKG ",
            os=" Linux ",
            edition="24.04-synthetic-lts",
            recorded_at="2026-01-15T10:00:00.123456Z",
            evidence=[
                {
                    "source_id": "synthetic:dpkg-snapshot-file",
                    "recorded_at": "2026-01-15T10:00:00.123456Z",
                }
            ],
        ),
    )
    assert res["disposition"] == "accepted"
    rec = res["record"]
    assert rec["manager"] == "dpkg"
    assert rec["os"] == "linux"
    assert rec["edition"] == "24.04-synthetic-lts"
    assert rec["permission"] == "read_only"
    assert rec["formats"] == ["dpkg-status"]
    assert rec["evidence"] == [
        {
            "source_id": "synthetic:dpkg-snapshot-file",
            "source_type": "catalog_entry",
            "recorded_at": "2026-01-15T10:00:00.123456Z",
        }
    ]
    _assert_record_conforms_to_schema(rec)

    # Omitted edition defaults to None and omitted permission defaults to read_only.
    omitted_op = _make_operation(manager="brew", os="macos")
    omitted_op.pop("edition")
    omitted_op.pop("permission")
    res_omitted = _apply_offline(store, omitted_op)
    assert res_omitted["disposition"] == "accepted"
    assert res_omitted["record"]["edition"] is None
    assert res_omitted["record"]["permission"] == "read_only"
    _assert_record_conforms_to_schema(res_omitted["record"])

    # Submitted, observed, and inferred claim origins stay distinct per pinned snapshot.
    for idx, origin in enumerate(("submitted", "observed", "inferred")):
        claim_res = _apply_offline(
            store,
            _make_operation(
                manager="rpm",
                os="linux",
                snapshot=f"snap-synthetic-claim-{idx}",
                claim_origin=origin,
            ),
        )
        assert claim_res["disposition"] == "accepted"
        assert claim_res["record"]["claim_origin"] == origin
        _assert_record_conforms_to_schema(claim_res["record"])

    # All VALID_STATUSES are preserved accurately.
    for status in sorted(VALID_STATUSES):
        status_res = _apply_offline(
            store,
            _make_operation(
                manager="winget",
                os="windows",
                status=status,
                snapshot=f"snap-synthetic-status-{status}",
                packages=[] if status in {"unavailable", "permission_denied"} else [{"name": "pkg-synth", "version": "2.0.0"}],
            ),
        )
        assert status_res["disposition"] == "accepted"
        assert status_res["record"]["status"] == status
        _assert_record_conforms_to_schema(status_res["record"])


# ---------------------------------------------------------------------------
# 4. Read-only mutation refusal, three-collection isolation & refusal matrix
# ---------------------------------------------------------------------------


def test_read_only_never_triggers_install_update_or_mutation_actions() -> None:
    store = PackageManagerSupportStore()
    before = copy.deepcopy(store.records)

    for action in sorted(FORBIDDEN_ACTIONS):
        res = _apply_offline(store, _make_operation(action=action))
        assert res == {"disposition": "refused", "reason": "mutation_forbidden"}, action
        assert store.records == before

    # Unknown manager and unsupported OS are checked before action/status.
    assert _apply_offline(
        store, _make_operation(manager="unknown-pm", os="linux", action="install")
    ) == {"disposition": "refused", "reason": "unknown_manager"}
    assert _apply_offline(
        store, _make_operation(manager="winget", os="linux", action="install")
    ) == {"disposition": "refused", "reason": "unsupported_os"}
    assert store.records == before


def test_refusal_reasons_and_three_collection_boundary_controls() -> None:
    store = PackageManagerSupportStore()

    # forbidden_target_collection
    for target in ("user_data", "hardware_catalog", "other_collection", ""):
        res = _apply_offline(store, _make_operation(target_collection=target))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}, target

    # forbidden_installation_or_tenant_data (all FORBIDDEN_KEYS + nested substring matches)
    for key in sorted(FORBIDDEN_KEYS):
        res = _apply_offline(store, _make_operation(**{key: "synthetic-forbidden-placeholder"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    nested_res = _apply_offline(
        store,
        _make_operation(
            packages=[
                {
                    "name": "pkg-example",
                    "version": "1.0.0",
                    "nested": {
                        "custom_install_path": "/opt/synthetic",
                        "unit_serial_ref": "placeholder-serial-001",
                    },
                }
            ]
        ),
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": ["custom_install_path", "unit_serial_ref"],
    }

    # Explicit None for a forbidden key is ignored and accepted.
    null_res = _apply_offline(store, _make_operation(device_id=None, installation_id=None))
    assert null_res["disposition"] == "accepted"

    before = copy.deepcopy(store.records)

    # unknown_manager
    for bad_mgr in ("nix", "apt", "choco", "", "   ", None):
        assert _apply_offline(store, _make_operation(manager=bad_mgr)) == {
            "disposition": "refused",
            "reason": "unknown_manager",
        }

    # unsupported_os
    for bad_os in ("", "   ", None, "bsd", "solaris"):
        assert _apply_offline(store, _make_operation(manager="dpkg", os=bad_os)) == {
            "disposition": "refused",
            "reason": "unsupported_os",
        }

    # invalid_status
    for bad_status in ("error", "failed", "unknown", "", None):
        assert _apply_offline(store, _make_operation(status=bad_status)) == {
            "disposition": "refused",
            "reason": "invalid_status",
        }

    # invalid_claim_origin
    for bad_origin in ("verified", "assumed", "", None):
        assert _apply_offline(store, _make_operation(claim_origin=bad_origin)) == {
            "disposition": "refused",
            "reason": "invalid_claim_origin",
        }

    # invalid_inventory_shape
    for bad_op in (
        _make_operation(snapshot=""),
        _make_operation(snapshot="   "),
        _make_operation(snapshot=None),
        _make_operation(recorded_at="2026-01-15"),
        _make_operation(recorded_at="2026-01-15T10:00:00+00:00"),
        _make_operation(recorded_at=None),
        _make_operation(packages="not-a-list"),
        _make_operation(packages={"name": "pkg"}),
    ):
        assert _apply_offline(store, bad_op) == {
            "disposition": "refused",
            "reason": "invalid_inventory_shape",
        }

    # missing_evidence
    for missing_ev in ([], None, "not-a-list"):
        assert _apply_offline(store, _make_operation(evidence=missing_ev)) == {
            "disposition": "refused",
            "reason": "missing_evidence",
        }

    # invalid_evidence_shape
    for bad_ev in (
        ["not-a-dict"],
        [{"source_id": "", "recorded_at": "2026-01-15T10:00:00Z"}],
        [{"source_id": "   ", "recorded_at": "2026-01-15T10:00:00Z"}],
        [{"source_id": "synthetic:src", "recorded_at": "not-a-timestamp"}],
        [{"recorded_at": "2026-01-15T10:00:00Z"}],
    ):
        assert _apply_offline(store, _make_operation(evidence=bad_ev)) == {
            "disposition": "refused",
            "reason": "invalid_evidence_shape",
        }

    # unknown_operation
    for bad_op_name in ("install_package", "discover_devices", "", None):
        assert _apply_offline(store, _make_operation(operation=bad_op_name)) == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }

    assert store.records == before
