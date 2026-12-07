"""Offline contract tests for UAD-E11-WP13-T01 (#784): ARM embedded adapter profiles.

Exercises:
- Channel separation: board, CPU ABI (ARM32 vs ARM64), and firmware/software
  stay strictly independent with zero cross-channel inference.
- No universal package probe: raw firmware without a package manager preserves
  firmware metadata and marks package inventory unavailable; universal probe
  flags fail closed.
- Unsupported distributions emit an explicit capability-only result while
  preserving independent board and CPU ABI evaluations.
- Ambiguous board fixtures (generic SoC compatibles, multiple board matches,
  and declared-vs-devicetree conflicts) stay explicitly ambiguous without guessing.
- Serial/MAC/chip-ID suppression, raw lineage preservation, three-collection
  isolation, and passive Phase 1 negative controls.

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
COLLECTOR_DIR = ROOT / "collectors" / "arm" / "embedded"
MODULE_PATH = COLLECTOR_DIR / "e11_wp13_arm_embedded.py"
FIXTURES_PATH = COLLECTOR_DIR / "e11_wp13_arm_embedded_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-13-arm-embedded.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp13_arm_embedded", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

APPROVED_ADAPTER_PROFILES = _MOD.APPROVED_ADAPTER_PROFILES
APPROVED_BOARD_PROFILES = _MOD.APPROVED_BOARD_PROFILES
APPROVED_CPU_ABIS = _MOD.APPROVED_CPU_ABIS
ArmEmbeddedContractError = _MOD.ArmEmbeddedContractError
CAPABILITY_ONLY_PROFILE_ID = _MOD.CAPABILITY_ONLY_PROFILE_ID
DEFAULT_SOURCE_ID = _MOD.DEFAULT_SOURCE_ID
PASSIVE_VIOLATION_KEYS = _MOD.PASSIVE_VIOLATION_KEYS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
SECRET_KEYS = _MOD.SECRET_KEYS
UNIVERSAL_PROBE_KEYS = _MOD.UNIVERSAL_PROBE_KEYS
classify_cpu_abi = _MOD.classify_cpu_abi
parse_arm_embedded_metadata = _MOD.parse_arm_embedded_metadata
resolve_board_channel = _MOD.resolve_board_channel

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _base_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source_id": DEFAULT_SOURCE_ID,
        "device_id": "11111111-1111-4111-8111-111111111399",
        "observation_id": "22222222-2222-4222-8222-222222221399",
        "observed_at": "2026-12-07T12:00:00Z",
        "ingested_at": "2026-12-07T12:00:05Z",
        "board": {
            "board_id": "nxp-imx8mp-evk",
            "device_tree": {
                "model": "NXP i.MX8MPlus EVK board\x00",
                "compatible": ["fsl,imx8mp-evk", "fsl,imx8mp"],
            },
        },
        "cpu_abi": {
            "kernel_arch": "aarch64",
            "userspace_arch": "arm64",
        },
        "firmware": {
            "firmware_format": "u-boot",
            "firmware_version": "2024.04-synth",
        },
        "software": {
            "distribution": "debian",
            "version_id": "12",
            "package_manager": "dpkg",
            "packages": [],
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
    assert not (ROOT / "collectors" / "arm" / "__init__.py").exists()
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
    for board_id in APPROVED_BOARD_PROFILES:
        assert f"`{board_id}`" in doc_text, board_id
    for profile_id in APPROVED_ADAPTER_PROFILES:
        assert f"`{profile_id}`" in doc_text, profile_id
    assert f"`{CAPABILITY_ONLY_PROFILE_ID}`" in doc_text

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    emb_entry = next(p for p in matrix["platforms"] if p["platform"] == "Embedded devices")
    assert emb_entry["status"] == "not-yet-verified"
    assert emb_entry["evidence"] is None
    assert "not-yet-verified" in doc_text


_FIXTURES_DOC = _load_json(FIXTURES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def test_fixture_bundle_metadata_and_categories() -> None:
    assert _FIXTURES_DOC["synthetic"] is True
    assert _FIXTURES_DOC["contract"] == "uad.e11.arm.embedded"
    assert _FIXTURES_DOC["work_item"] == "UAD-E11-WP13-T01"

    categories = {case["category"] for case in _FIXTURES_DOC["cases"]}
    assert {
        "arm64_profile",
        "arm32_profile",
        "mixed_abi",
        "raw_firmware_no_pkg_mgr",
        "unsupported_distribution",
        "ambiguous_board",
        "conflict",
        "unsupported_cpu_abi",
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
    result = parse_arm_embedded_metadata(case["payload"])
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

    norm = obs["normalized_value"]
    board = norm["board"]
    cpu_abi = norm["cpu_abi"]
    fw_sw = norm["firmware_software"]

    assert norm["collection_mode"] == expect["collection_mode"]
    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["capabilities"]["universal_package_probe"] is False

    assert board["board_status"] == expect["board_status"]
    assert board["board_id"] == expect["board_id"]
    assert board["inferred"] is False
    if "candidate_board_ids" in expect:
        assert board["candidate_board_ids"] == expect["candidate_board_ids"]

    assert cpu_abi["cpu_abi_status"] == expect["cpu_abi_status"]
    assert cpu_abi["arch_family"] == expect["arch_family"]
    assert cpu_abi["bitness"] == expect["bitness"]
    assert cpu_abi["mixed_abi"] is expect["mixed_abi"]
    assert cpu_abi["cross_abi_parity"] is False
    assert cpu_abi["inferred"] is False

    assert fw_sw["adapter_profile"]["profile_id"] == expect["adapter_profile_id"]
    assert fw_sw["adapter_profile"]["universal_package_probe"] is False
    assert fw_sw["adapter_profile"]["package_probe_attempted"] is False
    assert fw_sw["software"]["distribution_status"] == expect["distribution_status"]
    assert fw_sw["software"]["package_inventory_status"] == expect["package_inventory_status"]
    assert fw_sw["software"]["packages_count"] == expect["packages_count"]

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]
    assert proj["software_catalog"]["universal_package_probe"] is False

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump


def test_arm32_vs_arm64_cpu_abi_separation(offline_guard: None) -> None:
    arm64_tokens = ("aarch64", "arm64", "aarch64-linux-gnu", "aarch64-linux-musl", "aarch64-none-elf", "aarch64_be")
    for tok in arm64_tokens:
        res, _, errs = classify_cpu_abi(tok)
        assert not errs
        assert res["cpu_abi_status"] == "arm64"
        assert res["arch_family"] == "arm64"
        assert res["bitness"] == 64
        assert res["execution_state"] == "AArch64"
        assert res["cross_abi_parity"] is False
        assert res["inferred"] is False

    arm32_tokens = (
        "armhf",
        "armv7l-eabihf",
        "arm-linux-gnueabihf",
        "armv7hl",
        "armel",
        "armv7l-eabi",
        "armv7l",
        "arm-linux-gnueabi",
        "armv6l",
        "armv6l-eabihf",
        "arm-none-eabi",
        "arm-none-eabihf",
    )
    for tok in arm32_tokens:
        res, _, errs = classify_cpu_abi(tok)
        assert not errs
        assert res["cpu_abi_status"] == "arm32"
        assert res["arch_family"] == "arm32"
        assert res["bitness"] == 32
        assert res["execution_state"] == "AArch32"
        assert res["cross_abi_parity"] is False
        assert res["inferred"] is False

    assert set(arm64_tokens) | set(arm32_tokens) == set(APPROVED_CPU_ABIS)

    # Contradictory bitness / float_abi / endianness fail explicitly as conflicting.
    conflict_bitness, _, _ = classify_cpu_abi({"abi": "aarch64", "bitness": 32})
    assert conflict_bitness["cpu_abi_status"] == "conflicting"

    conflict_float, _, _ = classify_cpu_abi({"abi": "armel", "float_abi": "hard"})
    assert conflict_float["cpu_abi_status"] == "conflicting"

    conflict_endian, _, _ = classify_cpu_abi({"abi": "aarch64", "endianness": "big"})
    assert conflict_endian["cpu_abi_status"] == "conflicting"

    # Reverse 32-bit kernel + 64-bit userspace is unsupported.
    reverse_mixed, _, _ = classify_cpu_abi({"kernel_arch": "armv7l", "userspace_arch": "arm64"})
    assert reverse_mixed["mixed_abi"] is True
    assert reverse_mixed["cpu_abi_status"] == "unsupported"


def test_channels_stay_separate_with_zero_cross_channel_inference(offline_guard: None) -> None:
    # Known ARM64 CPU ABI + missing board + missing software must NOT infer board or OS.
    res_abi_only = parse_arm_embedded_metadata(
        _base_payload(board=None, cpu_abi="aarch64", firmware=None, software=None)
    )
    assert res_abi_only["valid"] is True
    assert res_abi_only["status"] == "capability_only"
    norm = res_abi_only["observation"]["normalized_value"]
    assert norm["board"]["board_status"] == "missing"
    assert norm["board"]["board_id"] is None
    assert norm["cpu_abi"]["cpu_abi_status"] == "arm64"
    assert norm["firmware_software"]["software"]["distribution_status"] == "missing"

    # Known board + missing CPU ABI must NOT infer CPU ABI from board profile.
    res_board_only = parse_arm_embedded_metadata(
        _base_payload(cpu_abi=None, firmware=None, software=None)
    )
    assert res_board_only["valid"] is True
    norm2 = res_board_only["observation"]["normalized_value"]
    assert norm2["board"]["board_status"] == "resolved"
    assert norm2["board"]["board_id"] == "nxp-imx8mp-evk"
    assert norm2["cpu_abi"]["cpu_abi_status"] == "missing"
    assert norm2["cpu_abi"]["arch_family"] is None
    assert norm2["cpu_abi"]["inferred"] is False
    assert res_board_only["catalog_projection"]["hardware_catalog"]["admissible"] is False


def test_raw_firmware_without_package_manager_and_contradictory_packages(offline_guard: None) -> None:
    # FreeRTOS ARM32 raw firmware without package manager or os_release.
    freertos_res = parse_arm_embedded_metadata(
        _base_payload(
            board={"board_id": "nrf52840-dk"},
            cpu_abi="arm-none-eabihf",
            firmware={
                "firmware_format": "freertos",
                "firmware_version": "11.1.0-synth",
                "rtos": "freertos",
            },
            software=None,
        )
    )
    assert freertos_res["valid"] is True
    assert freertos_res["status"] == "complete"
    norm = freertos_res["observation"]["normalized_value"]
    assert norm["collection_mode"] == "firmware_only"
    assert norm["firmware_software"]["adapter_profile"]["profile_id"] == "arm-raw-firmware-only"
    assert norm["firmware_software"]["software"]["package_manager"] == "none"
    assert norm["firmware_software"]["software"]["package_inventory_status"] == "unavailable"
    assert norm["capabilities"]["firmware_metadata"] == "available"
    assert norm["capabilities"]["package_inventory"] == "unavailable"
    assert norm["capabilities"]["universal_package_probe"] is False

    # Contradiction: package_manager="none" yet non-empty packages claimed -> conflicting & dropped.
    contradiction = parse_arm_embedded_metadata(
        _base_payload(
            board={"board_id": "nrf52840-dk"},
            cpu_abi="arm-none-eabi",
            firmware={"firmware_format": "zephyr", "firmware_version": "3.7.0-synth"},
            software={
                "package_manager": "none",
                "packages": [{"name": "unexpected-pkg", "version": "0.1"}],
            },
        )
    )
    assert contradiction["valid"] is True
    assert contradiction["status"] == "conflicting"
    assert contradiction["observation"]["normalized_value"]["firmware_software"]["software"]["packages"] == []
    assert contradiction["catalog_projection"]["software_catalog"]["admissible"] is False


def test_ambiguous_board_variants(offline_guard: None) -> None:
    # 1. Generic TI AM33xx compatible without board_id matches multiple boards -> ambiguous.
    ti_generic, _, _, ti_errs = resolve_board_channel(
        {"device_tree": {"model": "Generic AM33xx", "compatible": ["ti,am335x-bone", "ti,am33xx"]}}
    )
    assert not ti_errs
    assert ti_generic["board_status"] == "ambiguous"
    assert ti_generic["board_id"] is None
    assert ti_generic["inferred"] is False
    assert ti_generic["candidate_board_ids"] == ["beaglebone-black", "beaglebone-green"]

    # 2. Multiple specific board compatibles in one DT array -> ambiguous.
    multi_dt, _, _, multi_errs = resolve_board_channel(
        {"device_tree": {"compatible": ["fsl,imx8mp-evk", "variscite,imx8mp-var-dart"]}}
    )
    assert not multi_errs
    assert multi_dt["board_status"] == "ambiguous"
    assert multi_dt["candidate_board_ids"] == ["nxp-imx8mp-evk", "nxp-imx8mp-var-dart"]

    # 3. Unlisted custom board stays unknown with inferred=False.
    unknown_board, _, _, unk_errs = resolve_board_channel(
        {"board_id": "vendor-custom-board-99", "device_tree": {"compatible": ["vendor,custom-99"]}}
    )
    assert not unk_errs
    assert unknown_board["board_status"] == "unknown"
    assert unknown_board["board_id"] is None
    assert unknown_board["inferred"] is False


def test_raw_lineage_and_unit_identifier_suppression(offline_guard: None) -> None:
    sensitive = [
        "SYNTH-TOP-SERIAL-1399",
        "SYNTH-DT-SERIAL-1399",
        "SYNTH-CHIP-ID-1399",
        "02:00:00:bb:cc:01",
        "02:00:00:bb:cc:02",
        "synthetic-machine-id-1399",
        "synth-embedded-1399.example.invalid",
    ]
    payload = _base_payload(
        board={
            "board_id": "nxp-imx8mp-evk",
            "device_tree": {
                "model": "NXP i.MX8MPlus EVK board\x00",
                "compatible": ["fsl,imx8mp-evk"],
                "serial-number": sensitive[1],
                "extra_node": "dropped-synthetic",
            },
        },
        serial_number=sensitive[0],
        chip_id=sensitive[2],
        mac_address=sensitive[3],
        machine_id=sensitive[5],
        hostname=sensitive[6],
        network_interfaces=[{"name": "eth0", "address": sensitive[4]}],
    )
    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    result = parse_arm_embedded_metadata(payload)
    assert result["valid"] is True
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert "board.device_tree.extra_node" in result["raw_lineage"]["dropped_fields"]

    expected_suppressed = {
        "board.device_tree.serial-number",
        "chip_id",
        "hostname",
        "mac_address",
        "machine_id",
        "network_interfaces[0].address",
        "serial_number",
    }
    assert expected_suppressed <= set(result["suppressed_fields"])

    dumped = json.dumps(result, sort_keys=True)
    for item in sensitive:
        assert item not in dumped, f"leaked {item!r}"


@pytest.mark.parametrize("probe_key", sorted(UNIVERSAL_PROBE_KEYS))
def test_universal_package_probe_keys_rejected(probe_key: str, offline_guard: None) -> None:
    payload = _base_payload()
    payload["software"][probe_key] = True
    res = parse_arm_embedded_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "universal_package_probe_prohibited" for e in res["errors"])


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_passive_discovery_rejects_control_and_write_keys(
    control_key: str, offline_guard: None
) -> None:
    payload = _base_payload()
    payload[control_key] = True
    res = parse_arm_embedded_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "passive_discovery_violation" for e in res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed(
    secret_key: str, offline_guard: None
) -> None:
    secret_val = "synthetic-example-test-secret-do-not-echo"
    payload = _base_payload()
    payload["firmware"][secret_key] = secret_val
    res = parse_arm_embedded_metadata(payload)
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert secret_val not in json.dumps(res, sort_keys=True)


def test_malformed_envelopes_and_catalog_boundary_guard(offline_guard: None) -> None:
    assert parse_arm_embedded_metadata(["not-an-object"])["errors"][0]["code"] == "invalid_type"

    bad_ver = parse_arm_embedded_metadata(_base_payload(schema_version="2.0.0"))
    assert bad_ver["valid"] is False
    assert bad_ver["errors"][0]["code"] == "unsupported_schema_version"

    bad_uuid = parse_arm_embedded_metadata(_base_payload(device_id="not-a-uuid"))
    assert bad_uuid["valid"] is False
    assert bad_uuid["errors"][0]["code"] == "invalid_uuid"

    skewed = parse_arm_embedded_metadata(
        _base_payload(observed_at="2026-12-07T12:05:00Z", ingested_at="2026-12-07T12:00:00Z")
    )
    assert skewed["valid"] is False
    assert any(e["code"] == "timestamp_skew" for e in skewed["errors"])

    unknown_ext = parse_arm_embedded_metadata(_base_payload(unexpected_top_field=True))
    assert unknown_ext["valid"] is False
    assert any(e["code"] == "unknown_extension" for e in unknown_ext["errors"])

    with pytest.raises(ArmEmbeddedContractError):
        _MOD._assert_no_unit_identifiers({"hardware_catalog": {"chip_id": "SYNTH-LEAK"}})
