"""Contract tests for UAD-E11-WP13-T01-ST01 (#811): offline ARM embedded fixtures.

Stdlib-only (plus pytest runner); 100% offline with synthetic data only.
Exercises every scenario, expected output, and negative control in
``tests/fixtures/uad/e11/arm/embedded/`` against the parent collector at
``collectors/arm/embedded/e11_wp13_arm_embedded.py``.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_PATH = ROOT / "collectors" / "arm" / "embedded" / "e11_wp13_arm_embedded.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "arm" / "embedded"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


arm_embedded = _load_module("uad_e11_wp13_st01_arm_embedded", COLLECTOR_PATH)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


_CASES_DOC = _load_json(CASES_PATH)
_EXPECTED_DOC = _load_json(EXPECTED_PATH)
_NEGATIVE_CONTROLS = _load_json(NEGATIVE_CONTROLS_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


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


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline-violation call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixture_bundle_layout_synthetic_markers_and_hygiene() -> None:
    assert COLLECTOR_PATH.is_file()
    assert CASES_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()
    assert not (COLLECTOR_PATH.parent / "__init__.py").exists()

    for doc in (_CASES_DOC, _EXPECTED_DOC, _NEGATIVE_CONTROLS):
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["work_item"] == "UAD-E11-WP13-T01"
        assert doc["subtask"] == "UAD-E11-WP13-T01-ST01"
        assert doc["issue"] == 811

    assert _CASES_DOC["contract"] == "uad.e11.arm.embedded"
    assert _EXPECTED_DOC["contract"] == "uad.e11.arm.embedded.expected_output"
    assert _NEGATIVE_CONTROLS["contract"] == "uad.e11.arm.embedded.negative_controls"

    categories = {case["category"] for case in _CASES_DOC["cases"]}
    assert {
        "arm64_profile",
        "arm32_profile",
        "mixed_abi",
        "raw_firmware_no_pkg_mgr",
        "unsupported_distribution",
        "channel_separation",
        "ambiguous_board",
        "unknown_state",
        "conflict",
        "unsupported_cpu_abi",
    } <= categories

    case_ids = [case["id"] for case in _CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    for case in _CASES_DOC["cases"]:
        assert case.get("synthetic") is True, case["id"]

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    emb_rows = [row for row in matrix["platforms"] if row["platform"] == "Embedded devices"]
    assert len(emb_rows) == 1
    assert emb_rows[0]["status"] == "not-yet-verified"
    assert emb_rows[0]["evidence"] is None

    for path in (CASES_PATH, EXPECTED_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
        for mac in _MAC_RE.findall(raw):
            assert mac.startswith("02:00:00:"), (path.name, mac)

    for case in _CASES_DOC["cases"]:
        payload = case["payload"]
        if isinstance(payload.get("hostname"), str):
            assert payload["hostname"].endswith(".example.invalid"), case["id"]
        for key in ("serial_number", "chip_id", "machine_id"):
            if isinstance(payload.get(key), str):
                assert payload[key].startswith(("SYNTH-", "EXAMPLE-")), (case["id"], key)


def test_expected_outputs_cover_every_case_1_to_1() -> None:
    case_ids = [case["id"] for case in _CASES_DOC["cases"]]
    expected_ids = list(_EXPECTED_DOC["expected_by_case_id"])
    assert len(case_ids) == len(expected_ids)
    assert set(case_ids) == set(expected_ids)


@pytest.mark.parametrize(
    "case",
    _CASES_DOC["cases"],
    ids=[case["id"] for case in _CASES_DOC["cases"]],
)
def test_fixture_case_matches_expected_output_and_three_collections(case: dict[str, Any]) -> None:
    before = copy.deepcopy(case["payload"])
    result = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert case["payload"] == before

    expected = _EXPECTED_DOC["expected_by_case_id"][case["id"]]
    assert result["valid"] is expected["valid"] is True
    assert result["status"] == expected["status"]

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"] == expected["quality"]

    norm = obs["normalized_value"]
    assert norm["collection_mode"] == expected["collection_mode"]
    assert norm["passive_only"] is expected["passive_only"] is True
    assert norm["compute_opt_in_granted"] is expected["compute_opt_in_granted"] is False
    assert norm["board"] == expected["board"]
    assert norm["board"]["inferred"] is False
    assert norm["cpu_abi"] == expected["cpu_abi"]
    assert norm["cpu_abi"]["cross_abi_parity"] is False
    assert norm["cpu_abi"]["inferred"] is False
    assert norm["firmware_software"] == expected["firmware_software"]
    assert norm["firmware_software"]["adapter_profile"]["universal_package_probe"] is False
    assert norm["firmware_software"]["adapter_profile"]["package_probe_attempted"] is False
    assert norm["capabilities"] == expected["capabilities"]
    assert norm["capabilities"]["universal_package_probe"] is False
    assert result["suppressed_fields"] == expected["suppressed_fields"]
    assert proj == expected["catalog_projection"]

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha
    assert obs["source_record_id"] == f"arm-embedded:{expected_sha[:16]}"

    replay = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert replay["observation"]["source_record_id"] == obs["source_record_id"]
    assert replay["raw_lineage"]["raw_payload_sha256"] == expected_sha

    for suppressed_path in case.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    full_dump = json.dumps(result, sort_keys=True)
    for forbidden_val in case.get("must_not_contain", []):
        assert forbidden_val not in full_dump, f"{case['id']}: leaked {forbidden_val!r}"

    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert case["payload"]["observation_id"] not in proj_dump
    for token in _NEGATIVE_CONTROLS["catalog_isolation_controls"]["forbidden_tokens_in_catalog_projection"]:
        assert token not in proj_dump, (case["id"], token)


def test_arm32_vs_arm64_raw_firmware_and_ambiguous_board_invariants() -> None:
    by_id = {case["id"]: case for case in _CASES_DOC["cases"]}

    arm64_res = arm_embedded.parse_arm_embedded_metadata(by_id["arm64-jetson-orin-ubuntu-dpkg"]["payload"])
    arm32_res = arm_embedded.parse_arm_embedded_metadata(by_id["arm32-beaglebone-black-debian-dpkg"]["payload"])
    assert arm64_res["observation"]["normalized_value"]["cpu_abi"]["bitness"] == 64
    assert arm32_res["observation"]["normalized_value"]["cpu_abi"]["bitness"] == 32
    assert arm64_res["observation"]["normalized_value"]["cpu_abi"]["arch_family"] == "arm64"
    assert arm32_res["observation"]["normalized_value"]["cpu_abi"]["arch_family"] == "arm32"

    for raw_id in (
        "raw-firmware-zephyr-arm32-no-package-manager",
        "raw-firmware-freertos-arm32-no-software-block",
        "raw-firmware-yocto-arm64-no-package-manager",
        "raw-firmware-buildroot-arm64-no-package-manager",
    ):
        res = arm_embedded.parse_arm_embedded_metadata(by_id[raw_id]["payload"])
        norm = res["observation"]["normalized_value"]
        assert norm["collection_mode"] == "firmware_only"
        assert norm["firmware_software"]["software"]["package_manager"] == "none"
        assert norm["firmware_software"]["software"]["package_inventory_status"] == "unavailable"
        assert norm["firmware_software"]["software"]["packages"] == []
        assert "no_package_manager" in res["observation"]["quality"]["reasons"]
        assert norm["capabilities"]["package_inventory"] == "unavailable"
        assert norm["capabilities"]["universal_package_probe"] is False

    cap_only = arm_embedded.parse_arm_embedded_metadata(
        by_id["unsupported-distribution-emits-capability-only"]["payload"]
    )
    assert cap_only["status"] == "capability_only"
    assert cap_only["observation"]["normalized_value"]["collection_mode"] == "capability_only"
    assert cap_only["observation"]["normalized_value"]["firmware_software"]["software"]["packages"] == []
    assert cap_only["catalog_projection"]["hardware_catalog"]["admissible"] is True
    assert cap_only["catalog_projection"]["software_catalog"]["admissible"] is False

    for amb_id in (
        "ambiguous-board-generic-soc-compatible-imx8mp",
        "ambiguous-board-generic-soc-compatible-am33xx",
        "ambiguous-board-declared-vs-devicetree-conflict",
        "ambiguous-board-multiple-specific-compatibles",
    ):
        amb_res = arm_embedded.parse_arm_embedded_metadata(by_id[amb_id]["payload"])
        board = amb_res["observation"]["normalized_value"]["board"]
        assert amb_res["status"] == "conflicting"
        assert board["board_status"] == "ambiguous"
        assert board["board_id"] is None
        assert board["inferred"] is False
        assert len(board["candidate_board_ids"]) >= 2
        assert amb_res["catalog_projection"]["hardware_catalog"]["admissible"] is False

    unk_res = arm_embedded.parse_arm_embedded_metadata(by_id["unknown-unlisted-board-no-speculation"]["payload"])
    assert unk_res["observation"]["normalized_value"]["board"]["board_status"] == "unknown"
    assert unk_res["observation"]["normalized_value"]["board"]["board_id"] is None
    assert unk_res["observation"]["normalized_value"]["board"]["inferred"] is False
    assert unk_res["catalog_projection"]["hardware_catalog"]["admissible"] is False


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["rejected_payloads"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["rejected_payloads"]],
)
def test_negative_control_rejected_payloads_fail_closed(case: dict[str, Any]) -> None:
    res = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert res["valid"] is case["expect"]["valid"] is False
    assert res["status"] == case["expect"]["status"] == "rejected"
    assert [err["code"] for err in res["errors"]] == case["expect"]["error_codes"]
    assert res["observation"] is None
    assert res["catalog_projection"] is None

    dumped = json.dumps(res, sort_keys=True)
    for forbidden_val in case["expect"].get("must_not_contain", []):
        assert forbidden_val not in dumped


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["malformed_payloads"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["malformed_payloads"]],
)
def test_negative_control_malformed_payloads_fail_closed(case: dict[str, Any]) -> None:
    res = arm_embedded.parse_arm_embedded_metadata(case["payload"])
    assert res["valid"] is case["expect"]["valid"] is False
    assert res["status"] == case["expect"]["status"] == "malformed"
    assert [err["code"] for err in res["errors"]] == case["expect"]["error_codes"]
    assert res["observation"] is None
    assert res["catalog_projection"] is None


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["cpu_abi_negative_controls"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["cpu_abi_negative_controls"]],
)
def test_negative_control_cpu_abi_rejects_contradictions_and_non_arm(case: dict[str, Any]) -> None:
    res, _, errs = arm_embedded.classify_cpu_abi(case["input"])
    assert not errs
    assert res["cpu_abi_status"] == case["expected_cpu_abi_status"]
    assert res["mixed_abi"] is case["expected_mixed_abi"]
    assert res["cross_abi_parity"] is False
    assert res["inferred"] is False


@pytest.mark.parametrize(
    "probe",
    _NEGATIVE_CONTROLS["catalog_isolation_controls"]["unit_identifier_leak_probes"],
    ids=[probe["id"] for probe in _NEGATIVE_CONTROLS["catalog_isolation_controls"]["unit_identifier_leak_probes"]],
)
def test_negative_control_catalog_isolation_guard(probe: dict[str, Any]) -> None:
    with pytest.raises(arm_embedded.ArmEmbeddedContractError):
        arm_embedded._assert_no_unit_identifiers(probe["projection"])
