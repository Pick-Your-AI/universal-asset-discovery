"""Offline contract tests for UAD-E11-WP14-T01 (#785): FreeBSD discovery.

Verifies parsing of authorized FreeBSD package and hardware snapshots:
- Distinguishes ``pkg`` product, version, and origin from base-system
  kernel and userland versions/revisions.
- Distinguishes ``host`` vs ``jail`` execution contexts and prevents jails
  from claiming physical host hardware ownership.
- Preserves unknown hardware, kernel/userland, and package revisions/origins
  without inference (``inferred: false``).
- Enforces PostgreSQL three-collection separation, raw lineage preservation,
  unit-identifier suppression, explicit authorization, and passive Phase 1
  fail-closed behavior.

Python 3.12+ standard library + pytest only; 100% offline.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_DIR = ROOT / "collectors" / "bsd" / "freebsd"
MODULE_PATH = COLLECTOR_DIR / "e11_wp14_freebsd_collector.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "freebsd"
CASES_PATH = FIXTURES_DIR / "cases.json"
EXPECTED_PATH = FIXTURES_DIR / "expected_output.json"
NEGATIVES_PATH = FIXTURES_DIR / "negative_controls.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-14-bsd-freebsd.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp14_freebsd_collector", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

APPROVED_FREEBSD_RELEASES = _MOD.APPROVED_FREEBSD_RELEASES
APPROVED_HARDWARE_PROFILES = _MOD.APPROVED_HARDWARE_PROFILES
DEFAULT_SOURCE_ID = _MOD.DEFAULT_SOURCE_ID
FreeBSDContractError = _MOD.FreeBSDContractError
PASSIVE_VIOLATION_KEYS = _MOD.PASSIVE_VIOLATION_KEYS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
PLACEHOLDER_REVISIONS = _MOD.PLACEHOLDER_REVISIONS
SECRET_KEYS = _MOD.SECRET_KEYS
lookup_approved_hardware = _MOD.lookup_approved_hardware
parse_freebsd_release = _MOD.parse_freebsd_release
parse_freebsd_snapshot = _MOD.parse_freebsd_snapshot
parse_pkg_entries = _MOD.parse_pkg_entries
parse_pkg_origin = _MOD.parse_pkg_origin
parse_pkg_version = _MOD.parse_pkg_version
resolve_execution_context = _MOD.resolve_execution_context

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "authorized": True,
        "source_id": DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111111499",
        "observation_id": "22222222-2222-4222-8222-222222221499",
        "observed_at": "2026-12-07T12:00:00Z",
        "ingested_at": "2026-12-07T12:00:05Z",
        "execution_context": {"jailed": False},
        "sysctl": {
            "kern.ostype": "FreeBSD",
            "kern.osrelease": "14.2-RELEASE-p1",
            "kern.osrevision": 199506,
            "hw.machine": "amd64",
            "hw.machine_arch": "amd64",
            "hw.model": "Synthetic EPYC-Example CPU",
            "hw.ncpu": 8,
            "hw.physmem": 17179869184,
            "security.jail.jailed": 0,
            "smbios.system.maker": "FreeBSD-Synth-Vendor",
            "smbios.system.product": "Synth-Rack-Server-G2",
            "smbios.system.version": "rev-2.1",
        },
        "base_system": {
            "kernel": {"version": "14.2-RELEASE-p1", "revision": "199506"},
            "userland": {"version": "14.2-RELEASE-p1", "revision": "1402000"},
            "uname_m": "amd64",
            "uname_p": "amd64",
        },
        "pkg_abi": "FreeBSD:14:amd64",
        "packages": [
            {
                "name": "nginx",
                "version": "1.26.2_1,3",
                "origin": "www/nginx",
                "abi": "FreeBSD:14:amd64",
            }
        ],
    }
    payload.update(overrides)
    return payload


def _assert_observation_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    required = set(schema["required"])
    assert required <= set(obs)
    assert set(obs) <= set(schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def _assert_subset_matches(expected: Any, actual: Any, path: str = "$") -> None:
    if isinstance(expected, dict):
        assert isinstance(actual, dict), f"{path}: expected dict, got {type(actual).__name__}"
        for key, exp_val in expected.items():
            assert key in actual, f"{path}.{key} missing"
            _assert_subset_matches(exp_val, actual[key], f"{path}.{key}")
    elif isinstance(expected, list):
        assert isinstance(actual, list), f"{path}: expected list, got {type(actual).__name__}"
        assert len(actual) == len(expected), f"{path}: len {len(actual)} != {len(expected)}"
        for idx, (exp_item, act_item) in enumerate(zip(expected, actual)):
            _assert_subset_matches(exp_item, act_item, f"{path}[{idx}]")
    else:
        assert actual == expected, f"{path}: {actual!r} != {expected!r}"


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_layout_no_init_py_and_no_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert CASES_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert NEGATIVES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
    for forbidden in ("socket", "urllib", "requests", "subprocess", "http", "pathlib", "os"):
        assert forbidden not in imported_modules, forbidden


def test_contract_doc_and_platform_matrix_align() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in doc_text, ref_url
    for release in APPROVED_FREEBSD_RELEASES:
        assert f"`{release}`" in doc_text, release

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    freebsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "FreeBSD")
    assert freebsd_entry["status"] == "not-yet-verified"
    assert freebsd_entry["evidence"] is None
    assert "not-yet-verified" in doc_text


_CASES_DOC = _load_json(CASES_PATH)
_EXPECTED_DOC = _load_json(EXPECTED_PATH)
_NEGATIVES_DOC = _load_json(NEGATIVES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def test_fixture_bundles_are_synthetic_and_complete() -> None:
    for doc in (_CASES_DOC, _EXPECTED_DOC, _NEGATIVES_DOC):
        assert doc["synthetic"] is True
        assert doc["work_item"] == "UAD-E11-WP14-T01"

    categories = {case["category"] for case in _CASES_DOC["cases"]}
    assert {
        "host_complete",
        "kernel_userland_distinction",
        "jail_vs_host",
        "unknown_package_origin",
        "unknown_revision",
        "conflict",
        "unapproved_os",
    } <= categories

    all_ids = [c["id"] for c in _CASES_DOC["cases"]] + [c["id"] for c in _NEGATIVES_DOC["cases"]]
    assert len(all_ids) == len(set(all_ids))
    for case in _CASES_DOC["cases"] + _NEGATIVES_DOC["cases"]:
        assert case.get("synthetic") is True, case["id"]


@pytest.mark.parametrize(
    "case",
    _CASES_DOC["cases"],
    ids=[case["id"] for case in _CASES_DOC["cases"]],
)
def test_authorized_fixture_cases(case: dict[str, Any], offline_guard: None) -> None:
    before = copy.deepcopy(case["payload"])
    result = parse_freebsd_snapshot(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    norm = obs["normalized_value"]
    assert norm["execution_context"]["context_type"] == expect["context_type"]
    assert norm["hardware"]["revision_status"] == expect["hardware_revision_status"]
    assert norm["hardware"]["inferred"] is False
    assert norm["base_system"]["kernel"]["collection_surface"] == "base_system_kernel"
    assert norm["base_system"]["userland"]["collection_surface"] == "base_system_userland"
    assert norm["base_system"]["kernel"]["release"] == expect["kernel_release"]
    assert norm["base_system"]["userland"]["release"] == expect["userland_release"]
    assert norm["base_system"]["kernel_userland_skew"] is expect["kernel_userland_skew"]
    assert norm["package_summary"]["total_count"] == expect["package_count"]
    assert norm["package_summary"]["unknown_origin_count"] == expect["unknown_origin_count"]
    for pkg in norm["packages"]:
        assert pkg["collection_surface"] == "pkg"
        assert pkg["inferred"] is False

    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]
    assert proj["software_catalog"]["os_admissible"] is expect["os_admissible"]
    assert proj["software_catalog"]["packages_all_verified"] is expect["packages_all_verified"]

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    # Unit and jail instance identifiers must never enter catalog projections.
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    jail_name = norm["execution_context"]["jail_name"]
    if jail_name:
        assert jail_name not in proj_dump


def test_expected_output_matches_cases_exactly(offline_guard: None) -> None:
    cases_by_id = {case["id"]: case for case in _CASES_DOC["cases"]}
    for case_id, expected_slice in _EXPECTED_DOC["expected_by_case_id"].items():
        result = parse_freebsd_snapshot(cases_by_id[case_id]["payload"])
        assert result["valid"] is True
        obs = result["observation"]
        proj = result["catalog_projection"]
        actual = {
            "status": result["status"],
            "quality": obs["quality"],
            "execution_context": obs["normalized_value"]["execution_context"],
            "base_system": obs["normalized_value"]["base_system"],
            "hardware_catalog": proj["hardware_catalog"],
            "software_catalog": proj["software_catalog"],
        }
        _assert_subset_matches(expected_slice, actual, path=case_id)


@pytest.mark.parametrize(
    "case",
    _NEGATIVES_DOC["cases"],
    ids=[case["id"] for case in _NEGATIVES_DOC["cases"]],
)
def test_negative_control_cases(case: dict[str, Any], offline_guard: None) -> None:
    before = copy.deepcopy(case["payload"])
    result = parse_freebsd_snapshot(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]
    assert result["observation"] is None
    assert result["catalog_projection"] is None
    actual_codes = [err["code"] for err in result["errors"]]
    for code in expect["error_codes"]:
        assert code in actual_codes, f"{case['id']}: expected {code!r} in {actual_codes}"

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped


def test_distinguish_pkg_from_kernel_userland_including_pkgbase(offline_guard: None) -> None:
    payload = _base_payload(
        packages=[
            {
                "name": "FreeBSD-kernel-generic",
                "version": "14.2p1",
                "origin": "base/FreeBSD-kernel-generic",
                "abi": "FreeBSD:14:amd64",
            },
            {
                "name": "nginx",
                "version": "1.26.2_1,3",
                "origin": "www/nginx",
                "abi": "FreeBSD:14:amd64",
            },
        ]
    )
    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is True
    norm = res["observation"]["normalized_value"]
    assert norm["base_system"]["kernel"]["release"] == "14.2-RELEASE-p1"
    assert norm["base_system"]["kernel"]["collection_surface"] == "base_system_kernel"
    assert norm["base_system"]["userland"]["release"] == "14.2-RELEASE-p1"
    assert norm["base_system"]["userland"]["collection_surface"] == "base_system_userland"
    assert len(norm["packages"]) == 2
    assert all(p["collection_surface"] == "pkg" for p in norm["packages"])


def test_pkg_version_and_origin_parsing_preserves_unknowns(offline_guard: None) -> None:
    v_full = parse_pkg_version("1.26.2_1,3")
    assert v_full["upstream_version"] == "1.26.2"
    assert v_full["port_revision"] == 1
    assert v_full["port_epoch"] == 3
    assert v_full["version_status"] == "known"

    v_plain = parse_pkg_version("3.11.10")
    assert v_plain["upstream_version"] == "3.11.10"
    assert v_plain["port_revision"] is None
    assert v_plain["port_epoch"] is None

    assert parse_pkg_version("unknown")["version_status"] == "unknown"
    assert parse_pkg_version(None)["version_status"] == "missing"

    assert parse_pkg_origin("www/nginx")["origin_status"] == "known"
    for unk in (None, "", "unknown", "N/A"):
        parsed = parse_pkg_origin(unk)
        assert parsed["origin"] is None
        assert parsed["origin_status"] == "unknown_origin"
        assert parsed["inferred"] is False

    for bad in ("nginx", "WWW/nginx", "www/nginx/extra", 123):
        parsed = parse_pkg_origin(bad)
        assert parsed["origin"] is None
        assert parsed["origin_status"] == "malformed_origin"
        assert parsed["inferred"] is False

    entries, _, errs = parse_pkg_entries("nginx\t1.26.2\twww/nginx\ncustom-bin\t1.0.0\t\n")
    assert errs == []
    assert entries[0]["origin"] == "www/nginx"
    assert entries[1]["origin"] is None
    assert entries[1]["origin_status"] == "unknown_origin"
    assert entries[1]["catalog_admissible"] is False


def test_release_and_hardware_revision_preserve_unknowns(offline_guard: None) -> None:
    rel = parse_freebsd_release("14.2-RELEASE-p1")
    assert rel["release_train"] == "14.2-RELEASE"
    assert rel["patch_level"] == "p1"
    assert rel["approved"] is True

    rel_no_patch = parse_freebsd_release("14.2-RELEASE")
    assert rel_no_patch["patch_level"] is None
    assert rel_no_patch["approved"] is True

    assert parse_freebsd_release("14.2-STABLE")["approved"] is False
    assert parse_freebsd_release(None)["release_status"] == "missing"
    assert parse_freebsd_release("unknown")["release_status"] == "unknown"

    approved = lookup_approved_hardware("FreeBSD-Synth-Vendor", "Synth-Rack-Server-G2", "rev-2.1", "host")
    assert approved["approved"] is True
    assert approved["revision"] == "rev-2.1"

    blocked_jail = lookup_approved_hardware("FreeBSD-Synth-Vendor", "Synth-Rack-Server-G2", "rev-2.1", "jail")
    assert blocked_jail["approved"] is False
    assert blocked_jail["hardware_status"] == "restricted_in_jail"

    for placeholder in sorted(PLACEHOLDER_REVISIONS):
        res = lookup_approved_hardware("FreeBSD-Synth-Vendor", "Synth-Rack-Server-G2", placeholder, "host")
        assert res["approved"] is False
        assert res["revision"] is None
        assert res["revision_status"] == "unknown_revision"
        assert res["inferred"] is False


def test_execution_context_host_jail_unknown_and_conflicts(offline_guard: None) -> None:
    host_ctx, _, errs = resolve_execution_context({"jailed": False}, {"security.jail.jailed": 0})
    assert errs == [] and host_ctx["context_type"] == "host"

    jail_ctx, _, errs = resolve_execution_context({"jailed": True, "jid": 7}, {"security.jail.jailed": 1})
    assert errs == [] and jail_ctx["context_type"] == "jail"

    unk_ctx, _, errs = resolve_execution_context(None, {})
    assert errs == [] and unk_ctx["context_type"] == "unknown"

    mismatch_ctx, _, _ = resolve_execution_context({"jailed": False}, {"security.jail.jailed": 1})
    assert mismatch_ctx["context_type"] == "conflicting"

    bad_jid_ctx, _, _ = resolve_execution_context({"jailed": True, "jid": 0}, {})
    assert bad_jid_ctx["context_type"] == "conflicting"


def test_forward_userland_skew_and_unsupported_arch(offline_guard: None) -> None:
    skew_res = parse_freebsd_snapshot(
        _base_payload(
            base_system={
                "kernel": {"version": "13.4-RELEASE", "revision": "199506"},
                "userland": {"version": "14.2-RELEASE"},
                "uname_m": "amd64",
                "uname_p": "amd64",
            }
        )
    )
    assert skew_res["valid"] is True
    assert skew_res["status"] == "conflicting"
    assert "unsupported_userland_newer_than_kernel" in skew_res["observation"]["quality"]["reasons"]

    bad_arch = parse_freebsd_snapshot(
        _base_payload(
            sysctl={"kern.osrelease": "14.2-RELEASE", "hw.machine": "x86_64", "hw.machine_arch": "x86_64", "security.jail.jailed": 0},
            base_system={"kernel": "14.2-RELEASE", "userland": "14.2-RELEASE", "uname_m": "x86_64", "uname_p": "x86_64"},
        )
    )
    assert bad_arch["valid"] is True
    assert bad_arch["status"] == "unsupported"
    assert bad_arch["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert bad_arch["catalog_projection"]["software_catalog"]["admissible"] is False


def test_raw_lineage_and_unit_identifier_suppression(offline_guard: None) -> None:
    sensitive = [
        "SYNTH-TEST-TOP-SERIAL",
        "SYNTH-TEST-HOSTUUID",
        "SYNTH-TEST-SMBIOS-SERIAL",
        "02:00:00:aa:bb:14",
        "synth-host-secret.example.invalid",
    ]
    payload = _base_payload(
        serial_number=sensitive[0],
        network_interfaces=[{"name": "ix0", "mac_address": sensitive[3]}],
    )
    payload["sysctl"]["kern.hostuuid"] = sensitive[1]
    payload["sysctl"]["smbios.system.serial"] = sensitive[2]
    payload["sysctl"]["kern.hostname"] = sensitive[4]

    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is True
    assert res["raw_lineage"]["raw_payload_sha256"] == expected_sha
    dumped = json.dumps(res, sort_keys=True)
    for item in sensitive:
        assert item not in dumped, f"leaked {item!r}"


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_passive_discovery_rejects_all_control_and_compute_keys(
    control_key: str, offline_guard: None
) -> None:
    payload = _base_payload()
    payload[control_key] = True
    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(
    secret_key: str, offline_guard: None
) -> None:
    secret_val = "synthetic-example-test-secret-do-not-echo"
    payload = _base_payload()
    payload["hardware"] = {secret_key: secret_val}
    res = parse_freebsd_snapshot(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert secret_val not in json.dumps(res, sort_keys=True)


def test_malformed_envelopes_and_catalog_guard(offline_guard: None) -> None:
    assert parse_freebsd_snapshot(["not-an-object"])["errors"][0]["code"] == "invalid_type"
    assert parse_freebsd_snapshot(_base_payload(schema_version="2.0.0"))["errors"][0]["code"] == "unsupported_schema_version"
    assert parse_freebsd_snapshot(_base_payload(device_id="not-a-uuid"))["errors"][0]["code"] == "invalid_uuid"
    assert parse_freebsd_snapshot(_base_payload(unexpected_ext="x"))["errors"][0]["code"] == "unknown_extension"
    assert parse_freebsd_snapshot(_base_payload(observed_at="2026-12-07T12:00:00"))["errors"][0]["code"] == "invalid_timestamp"

    with pytest.raises(FreeBSDContractError):
        _MOD._assert_no_unit_identifiers({"software_catalog": {"jail_name": "synth_jail"}})
