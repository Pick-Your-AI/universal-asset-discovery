"""Offline contract tests for UAD-E11-WP12-T01-ST01 (#809): Raspberry Pi fixtures.

Loads the synthetic Raspberry Pi collector fixture bundle at:
  - ``tests/fixtures/uad/e11/rpi/collector/cases.json``
  - ``tests/fixtures/uad/e11/rpi/collector/expected_output.json``
  - ``tests/fixtures/uad/e11/rpi/collector/negative_controls.json``

and verifies every case, expected output, and negative control against
``collectors/rpi/collector/e11_wp12_rpi_collector.py``.

Covers:
  - Synthetic known and unknown board revisions (strictly no bitwise decoding
    or inference for unlisted codes)
  - Missing device tree (``null`` and ``{}``) and conflicting device tree
  - Mixed 64-bit kernel / 32-bit userspace architecture vs unsupported arches
  - Approved vs unapproved OS release metadata and raw lineage SHA-256
  - Serial, MAC, hostname, and machine-ID suppression across all outputs
  - Synthetic fixture hygiene (``synthetic: true``,
    ``contains_real_pii_or_serials: false``, ``02:00:00:*`` locally
    administered MACs, ``.example.invalid`` hostnames, ``EXAMPLE-*`` /
    ``SYNTH-*`` serial placeholders, zero secrets or local machine paths)
  - Strict three-collection isolation (``user_data`` vs ``hardware_catalog`` and
    ``software_catalog``)

Python 3.12+ standard library + pytest only; 100% offline.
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
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "rpi" / "collector"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"

COLLECTOR_PATH = ROOT / "collectors" / "rpi" / "collector" / "e11_wp12_rpi_collector.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-12-rpi-collector.md"
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_module(module_name: str, path: Path) -> Any:
    """Load module with per-WP sys.modules key registered before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name=module_name, location=path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


collector = _load_module("uad_e11_wp12_st01_rpi_collector", COLLECTOR_PATH)

CASES_DOC: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEGATIVE_DOC: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
V1_SCHEMA: dict[str, Any] = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))

EXPECTED_BY_ID: dict[str, Any] = EXPECTED_DOC["expected_by_case_id"]
PAYLOAD_NEG_CONTROLS = [c for c in NEGATIVE_DOC["cases"] if c["kind"] == "payload_rejection"]
CATALOG_NEG_CONTROLS = [c for c in NEGATIVE_DOC["cases"] if c["kind"] == "catalog_boundary"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network or subprocess execution."""

    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline contract test attempted network or subprocess call")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny)


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(V1_SCHEMA["required"])
    allowed = set(V1_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected top-level keys: {set(envelope) - allowed}"

    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert _UUID_RE.fullmatch(envelope[uuid_field]), uuid_field

    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(envelope["observed_at"])
    assert _UTC_RE.fullmatch(envelope["ingested_at"])
    assert envelope["schema_version"] == "1.0.0"
    assert isinstance(envelope["collector_version"], str) and envelope["collector_version"]
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None

    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in {"observed", "partial", "unknown", "conflicting"}
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def test_layout_and_fixture_bundle_metadata_and_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert EXPECTED_OUTPUT_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert COLLECTOR_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for doc in (CASES_DOC, EXPECTED_DOC, NEGATIVE_DOC):
        assert doc["work_item"] == "UAD-E11-WP12-T01-ST01"
        assert doc["issue"] == 809
        assert doc["parent_work_item"] == "UAD-E11-WP12-T01"
        assert doc["parent_issue"] == 783
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["platform_matrix_status"] == "not-yet-verified"

    assert CASES_DOC["pinned_references"] == collector.PINNED_REFERENCES

    case_ids = [case["id"] for case in CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)

    neg_ids = [case["id"] for case in NEGATIVE_DOC["cases"]]
    assert len(neg_ids) == len(set(neg_ids))

    categories = {case["category"] for case in CASES_DOC["cases"]}
    assert {
        "known_revision",
        "unknown_revision",
        "missing_device_tree",
        "mixed_architecture",
        "conflict",
        "unapproved_os",
        "unsupported_architecture",
    } <= categories

    cases_text = CASES_PATH.read_text(encoding="utf-8")
    macs = _MAC_RE.findall(cases_text)
    assert macs, "expected synthetic locally administered MAC addresses"
    assert all(mac.lower().startswith("02:00:00:") for mac in macs), macs
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text and "SYNTH-" in cases_text

    for path in (CASES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)


@pytest.mark.parametrize(
    "case",
    CASES_DOC["cases"],
    ids=[case["id"] for case in CASES_DOC["cases"]],
)
def test_fixture_cases_match_expected_outputs_and_invariants(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]

    payload = case["payload"]
    before = copy.deepcopy(payload)
    result = collector.parse_rpi_metadata(payload)
    assert payload == before, "collector must not mutate input payload"

    assert result["valid"] is expected["valid"] is True
    assert result["status"] == expected["status"]
    assert result["errors"] == []

    obs = result["observation"]
    proj = result["catalog_projection"]
    lineage = result["raw_lineage"]
    assert obs is not None and proj is not None and lineage is not None
    _assert_valid_v1_envelope(obs)

    assert obs["quality"] == expected["quality"]

    expected_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert lineage["raw_payload_sha256"] == expected_sha
    assert obs["source_record_id"] == f"rpi-collector:{expected_sha[:16]}"
    assert obs["raw_value"] == lineage

    norm = obs["normalized_value"]
    assert norm["board"] == expected["board"]
    assert norm["board"]["inferred"] is False
    assert norm["os"] == expected["os"]
    assert norm["architecture"] == expected["architecture"]
    assert norm["passive_only"] is expected["passive_only"] is True
    assert norm["compute_opt_in_granted"] is expected["compute_opt_in_granted"] is False
    assert norm["suppressed_fields"] == expected["suppressed_fields"]
    assert result["suppressed_fields"] == expected["suppressed_fields"]
    assert lineage["dropped_fields"] == expected["dropped_fields"]

    # Three-collection separation: unit-free hardware_catalog and software_catalog
    assert proj["hardware_catalog"] == expected["hardware_catalog"]
    assert proj["software_catalog"] == expected["software_catalog"]
    assert proj["suppressed_fields"] == expected["suppressed_fields"]
    collector._assert_no_unit_identifiers(proj)

    proj_dump = json.dumps(proj, sort_keys=True)
    assert payload["device_id"] not in proj_dump
    assert payload["source_id"] not in proj_dump

    # Suppressed serials, MACs, hostnames, and machine IDs must never appear anywhere
    result_dump = json.dumps(result, sort_keys=True)
    for forbidden in expected["must_not_contain"]:
        assert forbidden not in result_dump, f"{case['id']}: leaked {forbidden!r}"

    # Category-specific core safety invariants
    if case["category"] == "unknown_revision":
        assert norm["board"]["revision_status"] == "unknown_revision"
        assert norm["board"]["model"] is None
        assert proj["hardware_catalog"]["admissible"] is False
    elif case["category"] == "missing_device_tree":
        assert norm["board"]["device_tree_status"] == "missing"
        assert norm["board"]["device_tree_model"] is None
        assert norm["board"]["device_tree_compatible"] == []
        assert norm["board"]["device_tree_board_match"] == "unverified"
    elif case["category"] == "mixed_architecture":
        assert norm["architecture"]["mixed_architecture"] is True
        assert norm["architecture"]["kernel_bits"] == 64
        assert norm["architecture"]["userspace_bits"] == 32
        assert norm["architecture"]["architecture_status"] == "mixed_64_kernel_32_userspace"


@pytest.mark.parametrize(
    "control",
    PAYLOAD_NEG_CONTROLS,
    ids=[control["id"] for control in PAYLOAD_NEG_CONTROLS],
)
def test_negative_controls_fail_closed_with_expected_errors(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    payload = control["payload"]
    before = copy.deepcopy(payload)
    result = collector.parse_rpi_metadata(payload)
    assert payload == before

    expect = control["expect"]
    assert result["valid"] is expect["valid"] is False
    assert result["status"] == expect["status"]
    assert result["observation"] is None
    assert result["catalog_projection"] is None
    assert [err["code"] for err in result["errors"]] == expect["error_codes"]

    result_dump = json.dumps(result, sort_keys=True)
    for secret_val in expect.get("must_not_contain", []):
        assert secret_val not in result_dump, f"{control['id']}: leaked {secret_val!r}"


@pytest.mark.parametrize(
    "control",
    CATALOG_NEG_CONTROLS,
    ids=[control["id"] for control in CATALOG_NEG_CONTROLS],
)
def test_negative_controls_reject_unit_identifiers_in_catalogs(
    control: dict[str, Any],
) -> None:
    assert control["synthetic"] is True
    expect = control["expect"]
    assert expect["raises"] == "RpiContractError"
    with pytest.raises(collector.RpiContractError) as exc_info:
        collector._assert_no_unit_identifiers(control["projection"])
    assert expect["message_contains"] in str(exc_info.value)
