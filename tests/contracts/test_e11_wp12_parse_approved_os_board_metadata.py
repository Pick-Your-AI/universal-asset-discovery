"""Offline contract tests for UAD-E11-WP12-T01 (#783): Raspberry Pi OS & board metadata.

Exercises approved board revision lookup (strictly no speculative bitwise
decoding of unlisted codes), raw lineage preservation, serial/MAC suppression,
missing/conflicting device tree, approved vs unapproved OS release, mixed
kernel/userspace architecture, PostgreSQL three-collection separation, and
passive-only fail-closed negative controls.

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
COLLECTOR_DIR = ROOT / "collectors" / "rpi" / "collector"
MODULE_PATH = COLLECTOR_DIR / "e11_wp12_rpi_collector.py"
FIXTURES_PATH = COLLECTOR_DIR / "e11_wp12_rpi_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-12-rpi-collector.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp12_rpi_collector", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

APPROVED_OS_ALLOWLIST = _MOD.APPROVED_OS_ALLOWLIST
APPROVED_REVISION_TABLE = _MOD.APPROVED_REVISION_TABLE
DEFAULT_SOURCE_ID = _MOD.DEFAULT_SOURCE_ID
PASSIVE_VIOLATION_KEYS = _MOD.PASSIVE_VIOLATION_KEYS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
RpiContractError = _MOD.RpiContractError
SECRET_KEYS = _MOD.SECRET_KEYS
classify_architecture = _MOD.classify_architecture
lookup_approved_revision = _MOD.lookup_approved_revision
normalize_revision_code = _MOD.normalize_revision_code
parse_rpi_metadata = _MOD.parse_rpi_metadata

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source_id": DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111111199",
        "observation_id": "22222222-2222-4222-8222-222222222299",
        "observed_at": "2026-12-07T12:00:00Z",
        "ingested_at": "2026-12-07T12:00:05Z",
        "cpuinfo": {
            "Hardware": "BCM2711",
            "Revision": "c03114",
            "Model": "Raspberry Pi 4 Model B Rev 1.4",
        },
        "device_tree": {
            "model": "Raspberry Pi 4 Model B Rev 1.4\x00",
            "compatible": ["raspberrypi,4-model-b", "brcm,bcm2711"],
        },
        "os_release": {
            "ID": "debian",
            "NAME": "Debian GNU/Linux",
            "VERSION_ID": "12",
            "VERSION_CODENAME": "bookworm",
            "PRETTY_NAME": "Debian GNU/Linux 12 (bookworm)",
        },
        "architecture": {
            "kernel_arch": "aarch64",
            "userspace_arch": "arm64",
        },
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


def test_layout_no_init_py_and_no_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert FIXTURES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "rpi" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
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
    for rev_code in APPROVED_REVISION_TABLE:
        assert f"`{rev_code}`" in doc_text, rev_code
    for os_id in APPROVED_OS_ALLOWLIST:
        assert f"`{os_id}`" in doc_text, os_id

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    rpi_entry = next(p for p in matrix["platforms"] if p["platform"] == "Raspberry Pi")
    assert rpi_entry["status"] == "not-yet-verified"
    assert rpi_entry["evidence"] is None
    assert "not-yet-verified" in doc_text


_FIXTURES_DOC = _load_json(FIXTURES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def test_fixture_bundle_metadata_and_categories() -> None:
    assert _FIXTURES_DOC["synthetic"] is True
    assert _FIXTURES_DOC["contract"] == "uad.e11.rpi.collector"
    assert _FIXTURES_DOC["work_item"] == "UAD-E11-WP12-T01"

    categories = {case["category"] for case in _FIXTURES_DOC["cases"]}
    assert {
        "known_revision",
        "unknown_revision",
        "missing_device_tree",
        "mixed_architecture",
        "conflict",
        "unapproved_os",
        "unsupported_architecture",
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
    result = parse_rpi_metadata(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"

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
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    board = obs["normalized_value"]["board"]
    os_norm = obs["normalized_value"]["os"]
    arch = obs["normalized_value"]["architecture"]

    assert board["revision_status"] == expect["revision_status"]
    assert board["revision_code"] == expect["normalized_code"]
    assert board["model"] == expect["model"]
    assert board["inferred"] is False
    assert board["device_tree_status"] == expect["device_tree_status"]
    assert board["device_tree_board_match"] == expect["device_tree_board_match"]
    assert os_norm["os_approval_status"] == expect["os_approval_status"]
    assert arch["mixed_architecture"] is expect["mixed_architecture"]
    assert arch["architecture_status"] == expect["architecture_status"]

    assert obs["normalized_value"]["passive_only"] is True
    assert obs["normalized_value"]["compute_opt_in_granted"] is False

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    # Unit identifiers like device_id/source_id must never enter catalog projections.
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump


def test_approved_revision_table_lookup_and_no_speculative_decoding(offline_guard: None) -> None:
    for code, expected in APPROVED_REVISION_TABLE.items():
        res = lookup_approved_revision(code)
        assert res["approved"] is True
        assert res["revision_status"] == "approved"
        assert res["inferred"] is False
        assert res["normalized_code"] == code
        assert res["board"]["model"] == expected["model"]

    # Formatting variants map cleanly to approved entry while preserving raw input.
    for variant in ("0xC03114", " 00c03114 ", "C03114"):
        res = lookup_approved_revision(variant)
        assert res["approved"] is True
        assert res["raw_revision"] == variant
        assert res["normalized_code"] == "c03114"

    # Unlisted codes that match the 32-bit RPi bit layout MUST NOT be bit-decoded.
    for unlisted in ("e04170", "c03119", "f03114", "deadbeef", "0099"):
        res = lookup_approved_revision(unlisted)
        assert res["approved"] is False
        assert res["revision_status"] == "unknown_revision"
        assert res["inferred"] is False
        assert res["board"] is None
        assert res["normalized_code"] == unlisted

    assert normalize_revision_code(None) == (None, "missing")
    assert normalize_revision_code("   ") == (None, "missing")
    assert normalize_revision_code("0000") == (None, "malformed")
    assert normalize_revision_code("not-hex") == (None, "malformed")
    assert normalize_revision_code(12345) == (None, "malformed")


def test_raw_lineage_preserved_and_serial_mac_suppressed_across_all_surfaces(
    offline_guard: None,
) -> None:
    sensitive_values = [
        "SYNTH-TOP-SERIAL-01",
        "SYNTH-CPU-SERIAL-02",
        "SYNTH-DT-SERIAL-03",
        "02:00:00:aa:bb:01",
        "02:00:00:aa:bb:02",
        "02:00:00:aa:bb:03",
        "synthetic-machine-id-999",
        "synth-rpi-node-01.example.invalid",
    ]
    payload = _base_payload(
        cpuinfo={
            "Hardware": "BCM2711",
            "Revision": "0xC03114",
            "Serial": sensitive_values[1],
            "BogoMIPS": "108.00",
        },
        device_tree={
            "model": "Raspberry Pi 4 Model B Rev 1.4\x00",
            "compatible": ["raspberrypi,4-model-b", "brcm,bcm2711"],
            "serial-number": sensitive_values[2],
            "extra_dt_node": "ignored-synthetic",
        },
        serial_number=sensitive_values[0],
        mac_address=sensitive_values[3],
        mac_addresses=[sensitive_values[4]],
        machine_id=sensitive_values[6],
        hostname=sensitive_values[7],
        network_interfaces=[{"name": "wlan0", "hwaddr": sensitive_values[5]}],
    )

    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    result = parse_rpi_metadata(payload)
    assert result["valid"] is True
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert result["raw_lineage"]["board_raw"]["revision_raw"] == "0xC03114"
    assert "cpuinfo.BogoMIPS" in result["raw_lineage"]["dropped_fields"]
    assert "device_tree.extra_dt_node" in result["raw_lineage"]["dropped_fields"]

    expected_suppressed = {
        "cpuinfo.Serial",
        "device_tree.serial-number",
        "hostname",
        "mac_address",
        "mac_addresses",
        "machine_id",
        "network_interfaces[0].hwaddr",
        "serial_number",
    }
    assert expected_suppressed <= set(result["suppressed_fields"])

    dumped = json.dumps(result, sort_keys=True)
    for sensitive in sensitive_values:
        assert sensitive not in dumped, f"leaked {sensitive!r}"


def test_missing_empty_and_malformed_device_tree_handling(offline_guard: None) -> None:
    for dt_val in (None, {}):
        res = parse_rpi_metadata(_base_payload(device_tree=dt_val))
        assert res["valid"] is True
        assert res["status"] == "partial"
        board = res["observation"]["normalized_value"]["board"]
        assert board["device_tree_status"] == "missing"
        assert board["device_tree_model"] is None
        assert board["device_tree_compatible"] == []
        assert board["device_tree_board_match"] == "unverified"
        assert "missing_device_tree" in res["observation"]["quality"]["reasons"]

    bad_dt = parse_rpi_metadata(_base_payload(device_tree="not-an-object"))
    assert bad_dt["valid"] is False
    assert bad_dt["status"] == "malformed"
    assert bad_dt["errors"][0]["code"] == "invalid_type"


def test_mixed_architecture_and_board_arch_mismatch(offline_guard: None) -> None:
    mixed = classify_architecture("aarch64", "armhf")
    assert mixed["mixed_architecture"] is True
    assert mixed["kernel_bits"] == 64
    assert mixed["userspace_bits"] == 32
    assert mixed["architecture_status"] == "mixed_64_kernel_32_userspace"

    reverse_invalid = classify_architecture("armv7l", "arm64")
    assert reverse_invalid["mixed_architecture"] is True
    assert reverse_invalid["architecture_status"] == "unsupported"

    missing_arch = classify_architecture(None, "armhf")
    assert missing_arch["architecture_status"] == "unknown"

    # Pi 1 Model B+ (BCM2835 ARMv6) cannot run aarch64 kernel -> conflicting.
    pi1_bad_arch = parse_rpi_metadata(
        _base_payload(
            cpuinfo={"Hardware": "BCM2835", "Revision": "0010"},
            device_tree={"model": "Raspberry Pi Model B Plus", "compatible": ["raspberrypi,model-b-plus"]},
            architecture={"kernel_arch": "aarch64", "userspace_arch": "arm64"},
        )
    )
    assert pi1_bad_arch["valid"] is True
    assert pi1_bad_arch["status"] == "conflicting"
    assert "board_architecture_mismatch" in pi1_bad_arch["observation"]["quality"]["reasons"]


def test_os_release_missing_malformed_and_text_parsing(offline_guard: None) -> None:
    missing_os = parse_rpi_metadata(_base_payload(os_release=None))
    assert missing_os["valid"] is True
    assert missing_os["status"] == "partial"
    assert missing_os["observation"]["normalized_value"]["os"]["os_approval_status"] == "missing"
    assert missing_os["catalog_projection"]["software_catalog"]["admissible"] is False

    malformed_os = parse_rpi_metadata(_base_payload(os_release={"NAME": "Debian GNU/Linux"}))
    assert malformed_os["valid"] is True
    assert malformed_os["observation"]["normalized_value"]["os"]["os_approval_status"] == "malformed"
    assert "malformed_os_release" in malformed_os["observation"]["quality"]["reasons"]

    text_os = parse_rpi_metadata(
        _base_payload(
            os_release=(
                "# synthetic os-release\n"
                "ID=ubuntu\n"
                "NAME=\"Ubuntu\"\n"
                "VERSION_ID=\"24.04\"\n"
                "VERSION_CODENAME=noble\n"
                "SUPPORT_URL=\"https://ubuntu.com/\"\n"
            )
        )
    )
    assert text_os["valid"] is True
    assert text_os["status"] == "complete"
    assert text_os["observation"]["normalized_value"]["os"]["os_id"] == "ubuntu"
    assert "os_release.SUPPORT_URL" in text_os["raw_lineage"]["dropped_fields"]


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_passive_discovery_rejects_all_control_and_compute_keys(
    control_key: str, offline_guard: None
) -> None:
    payload = _base_payload()
    payload[control_key] = True
    res = parse_rpi_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(
    secret_key: str, offline_guard: None
) -> None:
    secret_val = "synthetic-example-test-secret-do-not-echo"
    payload = _base_payload()
    payload["os_release"][secret_key] = secret_val
    res = parse_rpi_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert secret_val not in json.dumps(res, sort_keys=True)


def test_malformed_envelopes_and_catalog_guard(offline_guard: None) -> None:
    assert parse_rpi_metadata(["not-an-object"])["errors"][0]["code"] == "invalid_type"

    bad_ver = parse_rpi_metadata(_base_payload(schema_version="2.0.0"))
    assert bad_ver["valid"] is False
    assert bad_ver["errors"][0]["code"] == "unsupported_schema_version"

    bad_uuid = parse_rpi_metadata(_base_payload(device_id="not-a-uuid"))
    assert bad_uuid["valid"] is False
    assert bad_uuid["errors"][0]["code"] == "invalid_uuid"

    missing_ts = parse_rpi_metadata({k: v for k, v in _base_payload().items() if k != "observed_at"})
    assert missing_ts["valid"] is False
    assert any(e["code"] == "missing_field" for e in missing_ts["errors"])

    with pytest.raises(RpiContractError):
        _MOD._assert_no_unit_identifiers({"hardware_catalog": {"serial": "SYNTH-LEAK"}})
