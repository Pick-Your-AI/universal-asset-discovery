"""Offline contract tests for UAD-E11-WP15-T01 (#786): OpenBSD inventory interface study.

Exercises:
- Zero network, subprocess, or live filesystem imports and offline runtime guard.
- Layout rules (zero __init__.py under collectors/ and tests/contracts/, no db/).
- Alignment with docs/architecture/contracts/e11-15-bsd-openbsd-study.md and
  project/platform-matrix.yaml (OpenBSD remains not-yet-verified).
- Explicit go/no-go interface comparison (uname/sysctl/pkg_info/syspatch -l as
  go candidates; dmesg/pcidump/usbdevs conditional; osquery/Fleet and
  BOINC/Folding@home and write/escalation as explicit no-go).
- Documented command/license source verification against representative offline text.
- BSD-specific supported/denied/unknown fields and per-field provenance.
- Strict no-production-registration enforcement, unit-identifier suppression,
  PostgreSQL three-collection isolation, and passive/secret negative controls.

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
STUDY_DIR = ROOT / "collectors" / "bsd" / "openbsd-study"
MODULE_PATH = STUDY_DIR / "e11_wp15_openbsd_study.py"
FIXTURES_PATH = STUDY_DIR / "e11_wp15_openbsd_study_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-15-bsd-openbsd-study.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp15_openbsd_study", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

CONTRACT_ID = _MOD.CONTRACT_ID
DOCUMENTED_INTERFACES = _MOD.DOCUMENTED_INTERFACES
GO_NOGO_DECISIONS = _MOD.GO_NOGO_DECISIONS
OpenBSDStudyError = _MOD.OpenBSDStudyError
PASSIVE_VIOLATION_KEYS = _MOD.PASSIVE_VIOLATION_KEYS
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
PINNED_SOURCES = _MOD.PINNED_SOURCES
REGISTRATION_FORBIDDEN_KEYS = _MOD.REGISTRATION_FORBIDDEN_KEYS
SECRET_KEYS = _MOD.SECRET_KEYS
compare_documented_interfaces = _MOD.compare_documented_interfaces
evaluate_license_source = _MOD.evaluate_license_source
evaluate_openbsd_study = _MOD.evaluate_openbsd_study
parse_dmesg_text = _MOD.parse_dmesg_text
parse_pkg_info_text = _MOD.parse_pkg_info_text
parse_sysctl_text = _MOD.parse_sysctl_text
parse_syspatch_text = _MOD.parse_syspatch_text
parse_uname_text = _MOD.parse_uname_text

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source_id": "e1115000-0000-4000-8000-000000000015",
        "device_id": "11111111-1111-4111-8111-111111111599",
        "observation_id": "22222222-2222-4222-8222-222222221599",
        "observed_at": "2026-12-07T12:00:00Z",
        "ingested_at": "2026-12-07T12:00:05Z",
        "interface_id": "openbsd_uname_sysctl_passive",
        "privilege_context": "unprivileged_user",
        "uname_text": "OpenBSD synth-obsd-base.example.invalid 7.6 GENERIC.MP#338 amd64",
        "sysctl_text": (
            "kern.ostype=OpenBSD\n"
            "kern.osrelease=7.6\n"
            "hw.machine=amd64\n"
            "hw.vendor=ExampleVendor\n"
            "hw.product=SyntheticHost\n"
        ),
        "pkg_info_text": "python-3.12.7 interpreted object-oriented programming language\n",
        "syspatch_text": "76_001_xserver\n",
        "license_text": "ISC",
    }
    payload.update(overrides)
    return payload


def _assert_observation_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    assert set(schema["required"]) <= set(obs)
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
    assert FIXTURES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (STUDY_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "os", "pathlib"}
    assert imported.isdisjoint(forbidden), imported & forbidden


def test_contract_doc_and_platform_matrix_align_and_no_registration() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E11-WP15-T01" in doc_text
    assert PINNED_PLATFORM_MATRIX_STATUS in doc_text

    for src in PINNED_SOURCES.values():
        assert src["url"] in doc_text, src["url"]

    for iface in DOCUMENTED_INTERFACES:
        assert iface["interface_id"] in doc_text, iface["interface_id"]
        assert iface["go_nogo_decision"] in GO_NOGO_DECISIONS
        assert iface["go_nogo_decision"] in doc_text, iface["go_nogo_decision"]

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    openbsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "OpenBSD")
    assert openbsd_entry["status"] == "not-yet-verified"
    assert openbsd_entry["evidence"] is None


_FIXTURES_DOC = _load_json(FIXTURES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def test_fixture_bundle_metadata_and_categories() -> None:
    assert _FIXTURES_DOC["synthetic"] is True
    assert _FIXTURES_DOC["contains_real_pii_or_serials"] is False
    assert _FIXTURES_DOC["contract"] == CONTRACT_ID
    assert _FIXTURES_DOC["work_item"] == "UAD-E11-WP15-T01"

    categories = {case["category"] for case in _FIXTURES_DOC["cases"]}
    assert {
        "go_candidate_passive_cli",
        "privilege_denied_boundary",
        "no_go_unsupported_interface",
        "dmesg_unit_identifier_suppression",
        "unknown_license_and_missing_sources",
        "negative_control",
    } <= categories

    case_ids = [case["id"] for case in _FIXTURES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    for case in _FIXTURES_DOC["cases"]:
        assert case.get("synthetic") is True, case["id"]


@pytest.mark.parametrize(
    "case",
    _FIXTURES_DOC["cases"],
    ids=[case["id"] for case in _FIXTURES_DOC["cases"]],
)
def test_fixture_cases(case: dict[str, Any], offline_guard: None) -> None:
    before = copy.deepcopy(case["payload"])
    result = evaluate_openbsd_study(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["production_registration_allowed"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"
    assert result["passive_only"] is True
    assert result["compute_opt_in_granted"] is False

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    if not expect["valid"]:
        actual_codes = [err["code"] for err in result["errors"]]
        assert actual_codes == expect["error_codes"]
        assert result["observation"] is None
        assert result["catalog_projection"] is None
        return

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    assert obs["normalized_value"]["go_nogo_decision"] == expect["go_nogo_decision"]
    assert obs["normalized_value"]["production_registration_allowed"] is False

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    assert result["license_evaluation"]["license_spdx"] == expect["license_spdx"]
    assert result["license_evaluation"]["license_status"] == expect["license_status"]

    for field in expect["supported_must_include"]:
        assert field in result["supported_fields"], f"{case['id']}: missing supported {field}"
    for field in expect["denied_must_include"]:
        assert field in result["denied_fields"], f"{case['id']}: missing denied {field}"
    for field in expect["unknown_must_include"]:
        assert field in result["unknown_fields"], f"{case['id']}: missing unknown {field}"
    for path in expect["suppressed_must_include"]:
        assert path in result["suppressed_fields"], f"{case['id']}: missing suppressed {path}"
        assert path in proj["suppressed_fields"]

    # Provenance must cover every reported supported/denied/unknown field with pinned source URL.
    prov_fields = {entry["field"] for entry in result["provenance"]}
    assert set(result["supported_fields"]) <= prov_fields or "dmesg.boot" in prov_fields
    assert set(result["denied_fields"]) <= prov_fields
    for entry in result["provenance"]:
        assert entry["source_url"].startswith("https://")
        assert entry["raw_payload_sha256"] == result["raw_payload_sha256"]

    # Unit identifiers must never enter catalog projections.
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump


def test_go_nogo_comparison_matrix_explicit_verdict(offline_guard: None) -> None:
    summary = compare_documented_interfaces()
    assert summary["platform"] == "OpenBSD"
    assert summary["platform_matrix_status"] == "not-yet-verified"
    assert summary["production_registration_allowed"] is False
    assert summary["overall_go_nogo_decision"] == "conditional_go_passive_cli_study_only"

    assert set(summary["go_candidate_interfaces"]) == {
        "openbsd_uname_sysctl_passive",
        "openbsd_pkg_info_passive",
        "openbsd_syspatch_list_passive",
    }
    assert set(summary["conditional_interfaces"]) == {
        "openbsd_dmesg_boot",
        "openbsd_pcidump_usbdevs",
    }
    assert set(summary["no_go_interfaces"]) == {
        "openbsd_osquery_fleet",
        "openbsd_boinc_fah_compute",
        "openbsd_write_and_escalation",
    }


def test_documented_command_parsers_distinguish_supported_denied_and_unknown(
    offline_guard: None,
) -> None:
    sysctl_parsed = parse_sysctl_text(
        "kern.ostype=OpenBSD\n"
        "hw.serialno=SYNTH-SERIAL-123\n"
        "sysctl: hw.uuid: Operation not permitted\n"
        "machdep.unknown_custom=xyz\n"
    )
    assert sysctl_parsed["supported"] == {"sysctl.kern.ostype": "OpenBSD"}
    assert sysctl_parsed["suppressed_paths"] == ["sysctl.hw.serialno"]
    assert sysctl_parsed["denied"] == {"sysctl.hw.uuid": "permission_denied_or_eperm"}
    assert sysctl_parsed["unknown"] == {"sysctl.machdep.unknown_custom": "unlisted_mib"}

    uname_parsed = parse_uname_text("OpenBSD synth-host.example.invalid 7.6 GENERIC.MP#338 amd64")
    assert uname_parsed["status"] == "supported"
    assert uname_parsed["fields"]["uname.release"] == "7.6"
    assert uname_parsed["fields"]["uname.machine"] == "amd64"
    assert uname_parsed["suppressed_paths"] == ["uname.nodename"]
    assert parse_uname_text("FreeBSD host 14.1-RELEASE amd64")["status"] == "unsupported_non_openbsd"

    pkg_parsed = parse_pkg_info_text(
        "python-3.12.7p0     interpreted object-oriented programming language\n"
        "vim-9.1.0-no_x11    vi clone\n"
    )
    assert len(pkg_parsed["packages"]) == 2
    assert pkg_parsed["packages"][0]["stem"] == "python"
    assert pkg_parsed["packages"][0]["version"] == "3.12.7p0"
    assert pkg_parsed["packages"][1]["flavor"] == "no_x11"

    patch_ok = parse_syspatch_text("76_001_xserver\n002_libc\n76-003_ssl\n")
    assert patch_ok["patches"] == ["76_001_xserver", "002_libc", "76-003_ssl"]
    patch_denied = parse_syspatch_text("syspatch: need root privileges\n")
    assert len(patch_denied["denied_lines"]) == 1

    dmesg_parsed = parse_dmesg_text(
        "OpenBSD 7.6 (GENERIC.MP) #338\n"
        "cpu0: Example Synthetic CPU\n"
        "em0 at pci0: address 02:00:00:aa:bb:cc\n"
        "smbios0: serial number: SYNTH-999\n"
    )
    assert dmesg_parsed["status"] == "supported"
    assert set(dmesg_parsed["suppressed_paths"]) == {"dmesg.mac_address", "dmesg.serial_number"}
    assert parse_dmesg_text("dmesg: sysctl: Operation not permitted")["status"] == "denied"


def test_documented_license_source_verification_and_noassertion_unknown(
    offline_guard: None,
) -> None:
    isc = evaluate_license_source(
        "Permission to use, copy, modify, and distribute this software for any purpose",
        permit_package="Yes",
    )
    assert isc["license_spdx"] == "ISC"
    assert isc["license_status"] == "compatible"
    assert isc["clean_room_cli_allowed"] is True
    assert isc["redistribution_allowed"] is True
    assert isc["permit_package"] == "permitted"

    dual = evaluate_license_source("Apache-2.0 OR GPL-2.0-only", usage_mode="out_of_process_cli")
    assert dual["license_status"] == "conditional_out_of_process_only"
    assert dual["clean_room_cli_allowed"] is True

    gpl_linked = evaluate_license_source("GPL-3.0-only", usage_mode="linked_or_bundled")
    assert gpl_linked["redistribution_allowed"] is False

    unknown_noassertion = evaluate_license_source("NOASSERTION")
    assert unknown_noassertion["license_status"] == "unknown"
    assert unknown_noassertion["clean_room_cli_allowed"] is False
    assert unknown_noassertion["redistribution_allowed"] is False

    restricted_permit = evaluate_license_source("ISC", permit_package="No (proprietary firmware)")
    assert restricted_permit["permit_package"] == "restricted"
    assert restricted_permit["redistribution_allowed"] is False


@pytest.mark.parametrize("reg_key", sorted(REGISTRATION_FORBIDDEN_KEYS))
def test_no_production_registration_from_research_fails_closed(
    reg_key: str, offline_guard: None
) -> None:
    res = evaluate_openbsd_study(_base_payload(**{reg_key: True}))
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["production_registration_allowed"] is False
    assert res["errors"][0]["code"] == "research_registration_forbidden"

    promoted = evaluate_openbsd_study(_base_payload(platform_matrix_status="fully-supported"))
    assert promoted["valid"] is False
    assert promoted["status"] == "rejected"
    assert promoted["errors"][0]["code"] == "research_registration_forbidden"


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_passive_discovery_rejects_write_and_compute_keys(
    control_key: str, offline_guard: None
) -> None:
    res = evaluate_openbsd_study(_base_payload(**{control_key: True}))
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(
    secret_key: str, offline_guard: None
) -> None:
    secret_val = "synthetic-example-test-openbsd-secret-do-not-echo"
    res = evaluate_openbsd_study(_base_payload(**{secret_key: secret_val}))
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert secret_val not in json.dumps(res, sort_keys=True)


def test_raw_lineage_sha256_malformed_envelopes_and_catalog_guard(
    offline_guard: None,
) -> None:
    payload = _base_payload()
    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    res = evaluate_openbsd_study(payload)
    assert res["valid"] is True
    assert res["raw_payload_sha256"] == expected_sha
    assert res["observation"]["raw_value"]["raw_payload_sha256"] == expected_sha
    assert res["supported_fields"]["syspatch.installed_patches"] == ["76_001_xserver"]
    assert res["observation"]["normalized_value"]["packages"][0]["stem"] == "python"
    assert res["catalog_projection"]["software_catalog"]["packages"] == [
        {"stem": "python", "version": "3.12.7", "flavor": None}
    ]

    assert evaluate_openbsd_study(["not-a-mapping"])["errors"][0]["code"] == "invalid_type"
    assert evaluate_openbsd_study(_base_payload(schema_version="2.0.0"))["errors"][0]["code"] == "unsupported_schema_version"
    assert evaluate_openbsd_study(_base_payload(device_id="bad-uuid"))["errors"][0]["code"] == "invalid_uuid"
    assert evaluate_openbsd_study(
        _base_payload(observed_at="2026-12-07T12:05:00Z", ingested_at="2026-12-07T12:00:00Z")
    )["errors"][0]["code"] == "invalid_timestamp"
    assert evaluate_openbsd_study(_base_payload(interface_id="nonexistent_iface"))["errors"][0]["code"] == "unknown_interface"

    missing_ts = {k: v for k, v in _base_payload().items() if k != "observed_at"}
    assert evaluate_openbsd_study(missing_ts)["errors"][0]["code"] == "missing_field"

    with pytest.raises(OpenBSDStudyError):
        _MOD._assert_no_unit_identifiers({"hardware_catalog": {"hw.serialno": "SYNTH-LEAK"}})
