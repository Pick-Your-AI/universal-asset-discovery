"""Offline contract tests for UAD-E11-WP16-T01 (#787): NetBSD pkgsrc & kernel study.

Exercises NetBSD kernel, hardware, base-set, and pkgsrc visibility independently
of FreeBSD/OpenBSD/Linux across tested release/architecture targets, keeping
missing or permission-denied sources explicitly ``unknown``, preserving raw
payload lineage, suppressing unit identifiers, enforcing PostgreSQL
three-collection separation, and failing closed on passive-discovery violations
and secret-bearing payloads.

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
STUDY_DIR = ROOT / "collectors" / "bsd" / "netbsd-study"
MODULE_PATH = STUDY_DIR / "e11_wp16_netbsd_study.py"
FIXTURES_PATH = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "netbsd-study" / "cases.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-16-bsd-netbsd-study.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp16_netbsd_study", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

CAPABILITY_SPECS = _MOD.CAPABILITY_SPECS
DEFAULT_SOURCE_ID = _MOD.DEFAULT_SOURCE_ID
NetBSDStudyError = _MOD.NetBSDStudyError
OTHER_BSD_OS_NAMES = _MOD.OTHER_BSD_OS_NAMES
PASSIVE_VIOLATION_KEYS = _MOD.PASSIVE_VIOLATION_KEYS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
SECRET_KEYS = _MOD.SECRET_KEYS
TESTED_RELEASE_ARCH_MATRIX = _MOD.TESTED_RELEASE_ARCH_MATRIX
build_coverage_chart = _MOD.build_coverage_chart
evaluate_netbsd_inventory = _MOD.evaluate_netbsd_inventory
parse_pkg_info_summary = _MOD.parse_pkg_info_summary
parse_sysctl_text = _MOD.parse_sysctl_text

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "synthetic": True,
        "schema_version": "1.0.0",
        "source_id": DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111111099",
        "observation_id": "22222222-2222-4222-8222-222222222099",
        "observed_at": "2026-12-07T12:00:00Z",
        "ingested_at": "2026-12-07T12:00:05Z",
        "consent_active": True,
        "sysctl": {
            "kern.ostype": "NetBSD",
            "kern.osrelease": "10.0",
            "kern.version": "NetBSD 10.0 (GENERIC) #0: synthetic",
            "hw.machine": "amd64",
            "hw.machine_arch": "x86_64",
            "hw.model": "Synthetic NetBSD CPU",
            "hw.ncpu": 4,
            "hw.ncpuonline": 4,
            "hw.physmem64": 8589934592,
            "hw.usermem64": 8300000000,
            "hw.pagesize": 4096,
            "machdep.dmi.system-vendor": "Synthetic Vendor",
            "machdep.dmi.system-product": "SynthNode 100",
        },
        "drvctl": {"status": "observed", "devices": ["mainbus0", "pci0"]},
        "pci": {"status": "observed", "devices": [{"bus": 0, "device": 0, "description": "Synthetic Host"}]},
        "usb": {"status": "observed", "devices": []},
        "pkgsrc": {
            "status": "observed",
            "pkgdb_dir": "/usr/pkg/pkgdb",
            "packages": [{"pkgname": "curl-8.10.1", "pkgpath": "www/curl", "license": "curl"}],
        },
        "pkgin": {"status": "observed", "packages": ["curl-8.10.1"]},
        "base_sets": {"status": "observed", "sets": ["base", "etc"]},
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


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


_FIXTURES_DOC = _load_json(FIXTURES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def test_layout_no_init_py_and_no_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert FIXTURES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (STUDY_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURES_PATH.parent / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
    for forbidden in ("socket", "urllib", "requests", "httpx", "subprocess", "http", "pathlib", "os"):
        assert forbidden not in imported_modules, forbidden


def test_contract_doc_pinned_pairs_and_platform_matrix_align() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in doc_text, ref_url

    for rel, port, arch in TESTED_RELEASE_ARCH_MATRIX:
        assert f"`{rel}`" in doc_text, rel
        assert f"`{port}`" in doc_text, port
        assert f"`{arch}`" in doc_text, arch

    cases_by_id = {case["id"]: case for case in _FIXTURES_DOC["cases"]}
    pinned_ids = [spec["pinned_fixture_id"] for spec in CAPABILITY_SPECS.values()]
    assert len(pinned_ids) == len(set(pinned_ids)), "each proposed capability must have a distinct pinned fixture"
    for cap_id, spec in CAPABILITY_SPECS.items():
        assert cap_id in doc_text, cap_id
        assert spec["doc_anchor"] in doc_text, spec["doc_anchor"]
        pinned_id = spec["pinned_fixture_id"]
        assert pinned_id in cases_by_id, f"missing pinned fixture {pinned_id!r} for {cap_id}"
        assert pinned_id in doc_text, pinned_id
        assert cases_by_id[pinned_id]["doc_ref"].endswith(f"#{spec['doc_anchor']}")

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    netbsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "NetBSD")
    assert netbsd_entry["status"] == "not-yet-verified"
    assert netbsd_entry["evidence"] is None
    assert "not-yet-verified" in doc_text


def test_fixture_bundle_metadata_and_categories() -> None:
    assert _FIXTURES_DOC["synthetic"] is True
    assert _FIXTURES_DOC["contract"] == "uad.e11.bsd.netbsd_study"
    assert _FIXTURES_DOC["work_item"] == "UAD-E11-WP16-T01"

    categories = {case["category"] for case in _FIXTURES_DOC["cases"]}
    assert {
        "tested_release_arch_full",
        "dmi_and_suppression",
        "missing_pkgin_optional",
        "tested_release_arch_legacy_pkgdb",
        "permission_limited_hardware",
        "missing_source_unknown",
        "untested_release_arch",
        "conflict",
        "negative_control",
    } <= categories

    case_ids = [case["id"] for case in _FIXTURES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    for case in _FIXTURES_DOC["cases"]:
        assert case.get("synthetic") is True, case["id"]
        assert case.get("doc_ref", "").startswith("docs/architecture/contracts/e11-16-bsd-netbsd-study.md#")


@pytest.mark.parametrize(
    "case",
    _FIXTURES_DOC["cases"],
    ids=[case["id"] for case in _FIXTURES_DOC["cases"]],
)
def test_fixture_cases(case: dict[str, Any], offline_guard: None) -> None:
    before = copy.deepcopy(case["payload"])
    result = evaluate_netbsd_inventory(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    if not expect["valid"]:
        assert [err["code"] for err in result["errors"]] == expect["error_codes"]
        assert result["observation"] is None
        assert result["catalog_projection"] is None
        return

    obs = result["observation"]
    proj = result["catalog_projection"]
    cov = result["coverage_row"]
    assert obs is not None and proj is not None and cov is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    norm = obs["normalized_value"]
    assert norm["independent_from_other_bsds"] is True
    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["osquery_parity_assumed"] is False
    assert norm["release_arch_tested"] is expect["release_arch_tested"]
    assert norm["kernel"]["osrelease"] == expect["osrelease"]
    assert norm["kernel"]["machine_port"] == expect["machine_port"]
    assert norm["kernel"]["machine_arch"] == expect["machine_arch"]
    assert norm["hardware"]["visibility"] == expect["hardware_visibility"]
    assert norm["hardware"]["inferred"] is False
    assert norm["pkgsrc"]["pkgsrc_visibility"] == expect["pkgsrc_visibility"]
    assert norm["pkgsrc"]["pkgin_visibility"] == expect["pkgin_visibility"]
    assert norm["pkgsrc"]["base_sets_visibility"] == expect["base_sets_visibility"]
    assert norm["pkgsrc"]["pkgsrc_package_count"] == expect["pkgsrc_package_count"]
    assert norm["pkgsrc"]["pkgdb_matches_release_default"] == expect["pkgdb_matches_release_default"]
    assert norm["pkgsrc"]["inferred"] is False

    for cap_id, cap_state in expect.get("expected_capabilities", {}).items():
        assert result["capability_visibility"][cap_id] == cap_state, f"{case['id']}: {cap_id}"

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump


def test_coverage_chart_by_release_arch_and_missing_targets(offline_guard: None) -> None:
    baseline_ids = {
        "netbsd-10-0-amd64-full-baseline",
        "netbsd-10-1-evbarm-aarch64-fdt",
        "netbsd-10-0-evbarm-earmv7hf-missing-pkgin",
        "netbsd-9-4-amd64-legacy-var-db-pkg",
    }
    cases = [c for c in _FIXTURES_DOC["cases"] if c["id"] in baseline_ids]
    evals = [evaluate_netbsd_inventory(c["payload"]) for c in cases]
    chart = build_coverage_chart(evals)

    assert chart["platform"] == "NetBSD"
    assert chart["independent_from_other_bsds"] is True
    assert len(chart["rows"]) == 4
    assert chart["missing_tested_targets"] == []

    # Removing one release/arch leaves it explicitly charted as missing/unknown.
    partial_chart = build_coverage_chart(evals[:-1])
    assert len(partial_chart["missing_tested_targets"]) == 1
    missing = partial_chart["missing_tested_targets"][0]
    assert missing["hardware_visibility"] == "unknown"
    assert missing["pkgsrc_visibility"] == "unknown"


def test_raw_lineage_and_suppression_across_all_surfaces(offline_guard: None) -> None:
    sensitive = [
        "SYNTH-TEST-ROOT-SERIAL",
        "SYNTH-TEST-DMI-SERIAL",
        "33333333-3333-4333-8333-333333333999",
        "02:00:00:aa:bb:99",
        "synth-netbsd-host.example.invalid",
        "synth-sysctl-host.example.invalid",
        "synth-hostid-99",
    ]
    payload = _base_payload(
        serial_number=sensitive[0],
        hostname=sensitive[4],
        extra_unlisted_field="ignored-synthetic-extra",
        network_interfaces=[{"name": "wm0", "lladdr": sensitive[3]}],
        dmi={
            "system-vendor": "Synthetic Vendor",
            "system-product": "SynthNode 100",
            "system-serial": sensitive[1],
            "system-uuid": sensitive[2],
            "unknown-dmi-key": "dropped-synthetic",
        },
        sysctl={
            "kern.ostype": "NetBSD",
            "kern.osrelease": "10.0",
            "hw.machine": "amd64",
            "hw.machine_arch": "x86_64",
            "kern.hostname": sensitive[5],
            "kern.hostid": sensitive[6],
            "vm.anonmax": "80",
        },
    )
    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    result = evaluate_netbsd_inventory(payload)
    assert result["valid"] is True
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert "extra_unlisted_field" in result["raw_lineage"]["dropped_fields"]
    assert "dmi.unknown-dmi-key" in result["raw_lineage"]["dropped_fields"]
    assert "sysctl.vm.anonmax" in result["raw_lineage"]["dropped_fields"]

    dumped = json.dumps(result, sort_keys=True)
    for item in sensitive:
        assert item not in dumped, f"leaked sensitive value {item!r}"


def test_parsers_and_missing_sources_stay_unknown(offline_guard: None) -> None:
    raw_summary = (
        "PKGNAME=rsync-3.3.0\n"
        "PKGPATH=net/rsync\n"
        "OPSYS=NetBSD\n"
        "OS_VERSION=10.0\n"
        "MACHINE_ARCH=x86_64\n"
        "LICENSE=gnu-gpl-v3\n\n"
        "PKGNAME=tmux-3.5a\n"
        "PKGPATH=misc/tmux\n"
    )
    parsed_pkgs = parse_pkg_info_summary(raw_summary)
    assert len(parsed_pkgs) == 2
    assert parsed_pkgs[0]["package_name"] == "rsync"
    assert parsed_pkgs[0]["package_version"] == "3.3.0"
    assert parsed_pkgs[1]["pkgpath"] == "misc/tmux"

    parsed_sysctl = parse_sysctl_text("# comment\nkern.ostype = NetBSD\nhw.machine=evbarm\n")
    assert parsed_sysctl == {"kern.ostype": "NetBSD", "hw.machine": "evbarm"}

    # Missing pkgsrc payload object never coerces to 0 packages.
    res = evaluate_netbsd_inventory(_base_payload(pkgsrc={"status": "missing"}))
    assert res["valid"] is True
    assert res["observation"]["normalized_value"]["pkgsrc"]["pkgsrc_visibility"] == "unknown"
    assert res["observation"]["normalized_value"]["pkgsrc"]["pkgsrc_package_count"] is None
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False


@pytest.mark.parametrize("other_bsd", sorted(OTHER_BSD_OS_NAMES))
def test_other_bsds_rejected_independently(other_bsd: str, offline_guard: None) -> None:
    res = evaluate_netbsd_inventory(
        _base_payload(sysctl={"kern.ostype": other_bsd, "kern.osrelease": "1.0", "hw.machine": "amd64", "hw.machine_arch": "amd64"})
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "cross_bsd_parity_rejected"


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_passive_discovery_rejects_all_control_keys(control_key: str, offline_guard: None) -> None:
    payload = _base_payload()
    payload[control_key] = True
    res = evaluate_netbsd_inventory(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(secret_key: str, offline_guard: None) -> None:
    secret_val = "synthetic-example-test-secret-do-not-echo"
    payload = _base_payload()
    payload["sysctl"][secret_key] = secret_val
    res = evaluate_netbsd_inventory(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert secret_val not in json.dumps(res, sort_keys=True)


def test_malformed_envelopes_and_catalog_guard(offline_guard: None) -> None:
    assert evaluate_netbsd_inventory(["not-an-object"])["errors"][0]["code"] == "invalid_type"

    bad_ver = evaluate_netbsd_inventory(_base_payload(schema_version="2.0.0"))
    assert bad_ver["valid"] is False
    assert bad_ver["errors"][0]["code"] == "unsupported_schema_version"

    bad_uuid = evaluate_netbsd_inventory(_base_payload(device_id="not-a-uuid"))
    assert bad_uuid["valid"] is False
    assert bad_uuid["errors"][0]["code"] == "invalid_uuid"

    bad_ts = evaluate_netbsd_inventory(
        _base_payload(observed_at="2026-12-07T12:05:00Z", ingested_at="2026-12-07T12:00:00Z")
    )
    assert bad_ts["valid"] is False
    assert bad_ts["errors"][0]["code"] == "invalid_timestamp_order"

    non_bsd = evaluate_netbsd_inventory(
        _base_payload(sysctl={"kern.ostype": "Linux", "kern.osrelease": "6.8", "hw.machine": "x86_64", "hw.machine_arch": "x86_64"})
    )
    assert non_bsd["valid"] is False
    assert non_bsd["errors"][0]["code"] == "unsupported_os"

    with pytest.raises(NetBSDStudyError):
        _MOD._assert_no_unit_identifiers({"hardware_catalog": {"serial": "SYNTH-LEAK"}})
