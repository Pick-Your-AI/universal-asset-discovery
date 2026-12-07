"""Offline contract tests for UAD-E06-WP03-T01-ST01 (#465).

Validates the synthetic replay fixture at
``tests/fixtures/uad/initial-inventory/cpu-capability-normalization.json``
against the real CPU capability normalization module
(``tests/integration/compute/cpu-capability-normalization/e06_cpu_capability_normalization.py``),
parent tests, specification, and three-collections boundaries:
- Verifies deliverable paths, unique basenames, zero unwanted ``__init__.py``
  files, and ``user_data`` collection scoping with synthetic-only data and
  zero secrets/credentials/PII
- Computes and verifies the deterministic SHA-256 fixture digest and checks
  that all 18 planned ST01 cases cover Intel/AMD/ARM 8c/16t, partial flags,
  kHz-to-Hz conversion, contradictory topology, non-inference from model or
  architecture alone, and #440 provenance/format/control-trap refusals
- Replays every fixture case through ``replay_and_normalize`` and asserts exact
  record counts, refusal counts/reasons, control logs, outbound logs, verbatim
  provenance, topology status/contradictions, capability flags, and Hz clocks
- Exercises boundary and negative-control invariants directly on the module's
  normalization helpers (bounds, units, types, placeholders, format lookup)

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "cpu-capability-normalization.json"
)
MODULE_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "cpu-capability-normalization"
    / "e06_cpu_capability_normalization.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "cpu-capability-normalization"
    / "test_e06_cpu_capability_normalization.py"
)
SPEC_PATH = (
    ROOT / "docs" / "planning" / "initial-inventory" / "cpu-capability-normalization.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


norm_mod = _load_module("uad_e06_wp03_st01_cpu_capability_normalization", MODULE_PATH)


def _load_fixture_bytes_and_data() -> tuple[bytes, dict[str, Any]]:
    raw = FIXTURE_PATH.read_bytes()
    return raw, json.loads(raw.decode("utf-8"))


FIXTURE_BYTES, FIXTURE = _load_fixture_bytes_and_data()
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}

EXPECTED_CASE_IDS = (
    "E06-CPU-001-INTEL-8C16T-FULL",
    "E06-CPU-002-AMD-8C16T-PARTIAL-FLAGS",
    "E06-CPU-003-ARM-8C8T-ASIMD-KHZ",
    "E06-CPU-004-ARM-NO-FLAGS-NOTHING-INFERRED",
    "E06-CPU-005-X86-NO-FLAGS-NOTHING-INFERRED",
    "E06-CPU-006-CONTRADICTORY-CORES-THREADS",
    "E06-CPU-007-CONTRADICTORY-SOCKETS",
    "E06-CPU-008-INVALID-TOPOLOGY",
    "E06-CPU-009-UNBOUNDED-TOPOLOGY",
    "E06-CPU-010-FREQUENCY-UNIT-REQUIRED",
    "E06-CPU-011-BOINC-HOST-INFO",
    "E06-CPU-012-UNKNOWN-ARCHITECTURE",
    "E06-CPU-014-ARM-CONTRADICTORY-THREADS-PER-CORE",
    "E06-CPU-015-MISSING-DEVICE-UUID-REFUSED",
    "E06-CPU-016-MISSING-SOURCE-RECORD-REFUSED",
    "E06-CPU-017-FORMAT-NOT-FOR-SOURCE-REFUSED",
    "E06-CPU-018-MALFORMED-DEVICE-UUID-REFUSED",
    "E06-CPU-013-NOT-ADMITTED-NOT-NORMALIZED",
)

EXPECTED_REFUSAL_MESSAGES = {
    "E06-CPU-015-MISSING-DEVICE-UUID-REFUSED": (
        "provenance missing (placeholder values): ['device_uuid']"
    ),
    "E06-CPU-016-MISSING-SOURCE-RECORD-REFUSED": (
        "provenance missing (placeholder values): ['source_record_id']"
    ),
    "E06-CPU-017-FORMAT-NOT-FOR-SOURCE-REFUSED": (
        "declared payload format 'uad_cpu_report_v1' is not 'boinc_host_info' "
        "for boinc:get_host_info"
    ),
    "E06-CPU-018-MALFORMED-DEVICE-UUID-REFUSED": "device_uuid is not a UUID",
}

EXPECTED_RECORD_KEYS = frozenset(
    {
        "normalizer_version",
        "schema_version",
        "provenance",
        "payload_format",
        "architecture",
        "vendor",
        "model",
        "topology",
        "instructions",
        "frequency",
    }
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

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "host_cpid",
        "domain_name",
        "ip_addr",
    }
)


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def _extract_outcome(result: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
    got: dict[str, Any] = {
        "records": len(result["records"]),
        "refusals": len(result["refusals"]),
    }
    if "control_log" in expected:
        got["control_log"] = result["control_log"]
    if result["records"]:
        record = result["records"][0]
        topology = record["topology"]
        adv = record["frequency"]["advertised"]
        obs = record["frequency"]["observed"]
        got.update(
            {
                "architecture": record["architecture"]["value"],
                "topology": {
                    "status": topology["status"],
                    "sockets": (
                        topology["sockets"]["value"]
                        if topology["sockets"]["status"] == "reported"
                        else None
                    ),
                    "physical_cores": (
                        topology["physical_cores"]["value"]
                        if topology["physical_cores"]["status"] == "reported"
                        else None
                    ),
                    "logical_threads": (
                        topology["logical_threads"]["value"]
                        if topology["logical_threads"]["status"] == "reported"
                        else None
                    ),
                    "contradictions": topology["contradictions"],
                },
                "capabilities": {
                    cap: record["instructions"]["capabilities"][cap]
                    for cap in expected["capabilities"]
                },
                "flags_status": record["instructions"]["status"],
                "advertised_hz": adv["hz"] if adv["status"] != "invalid" else f"invalid:{adv['reason']}",
                "observed_hz": obs["hz"] if obs["status"] != "invalid" else f"invalid:{obs['reason']}",
            }
        )
    return got


def test_deliverables_exist_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "initial-inventory",
        ROOT / "tests" / "integration",
        MODULE_PATH.parent,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_fixture_metadata_digest_and_three_collections_constraints() -> None:
    assert FIXTURE["fixture_id"] == "uad.e06.cpu-capability-normalization"
    assert FIXTURE["schema_version"] == norm_mod.SCHEMA_VERSION == "1.0.0"
    assert FIXTURE["collection"] == "user_data"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "input_contract" in FIXTURE
    assert "output_contract" in FIXTURE

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(digest) == 64
    assert digest == hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()

    three_col = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col

    raw_text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not (_walk_keys(FIXTURE) & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)


def test_fixture_covers_all_st01_cases_and_vendor_matrix() -> None:
    assert tuple(c["case_id"] for c in CASES) == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS)
    assert {c["kind"] for c in CASES} == {"positive", "negative_control"}

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    for case in CASES:
        assert case["description"].strip(), case["case_id"]
        assert case["scenario"], case["case_id"]
        assert case["expected"], case["case_id"]
        assert f"`{case['case_id']}`" in spec_text, case["case_id"]

    def vendor(c: dict[str, Any]) -> str | None:
        payload = c["scenario"]["payload"]
        return payload.get("vendor") or payload.get("p_vendor")

    # 8 cores / 16 threads, partial flags, kHz-to-Hz, and contradictory topology across Intel/AMD/ARM
    assert any(
        vendor(c) == "GenuineIntel"
        and c["scenario"]["payload"].get("physical_cores") == 8
        and c["scenario"]["payload"].get("logical_threads") == 16
        for c in CASES
    )
    assert any(
        vendor(c) == "AuthenticAMD"
        and c["scenario"]["payload"].get("physical_cores") == 8
        and c["scenario"]["payload"].get("logical_threads") == 16
        and c["scenario"]["payload"].get("flags_partial") is True
        for c in CASES
    )
    assert any(
        vendor(c) == "Synthetic ARM Ltd"
        and "kHz" in json.dumps(c["scenario"]["payload"])
        for c in CASES
    )
    contradictory_vendors = {
        vendor(c)
        for c in CASES
        if c["expected"].get("topology", {}).get("status") == "contradictory"
    }
    assert {"GenuineIntel", "AuthenticAMD", "Synthetic ARM Ltd"} <= contradictory_vendors


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["case_id"])
def test_replay_fixture_case_exact_outcome_and_provenance(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    scenario = case["scenario"]
    expected = case["expected"]

    result = norm_mod.replay_and_normalize(scenario)
    assert _extract_outcome(result, expected) == expected

    # Passive Phase 1: outbound log only performs allowlisted reads / explicit unsupported
    assert all(
        entry.endswith(("allowlisted_read", "unsupported")) for entry in result["outbound_log"]
    ), (case_id, result["outbound_log"])

    if case_id == "E06-CPU-013-NOT-ADMITTED-NOT-NORMALIZED":
        assert result["control_log"] == ["boinc:run_benchmarks"]
        assert result["records"] == []
        assert result["refusals"] == []
        return

    assert result["control_log"] == [], case_id

    if expected["refusals"] == 1:
        assert result["records"] == []
        assert result["refusals"] == [EXPECTED_REFUSAL_MESSAGES[case_id]]
        return

    assert len(result["records"]) == 1
    record = result["records"][0]
    assert set(record.keys()) == EXPECTED_RECORD_KEYS
    assert record["normalizer_version"] == norm_mod.NORMALIZER_VERSION
    assert record["schema_version"] == norm_mod.SCHEMA_VERSION

    # Provenance preserved verbatim
    prov = record["provenance"]
    for field in ("device_uuid", "source_id", "source_record_id", "observed_at", "ingested_at"):
        assert prov[field] == scenario[field], (case_id, field)
    assert prov["adapter_version"] == "1.0.0"
    assert prov["schema_version"] == "1.0.0"

    # Architecture status consistency
    arch = record["architecture"]
    if expected["architecture"] is None:
        assert arch["status"] == "unknown"
        assert arch["value"] is None
    else:
        assert arch["status"] == "reported"
        assert arch["value"] == expected["architecture"]

    # Every capability in the output must stay strictly in {"reported", "unknown"}
    caps = record["instructions"]["capabilities"]
    assert set(caps.keys()) == set(norm_mod.CAPABILITY_FLAGS.keys())
    for cap_name, cap_state in caps.items():
        assert cap_state in ("reported", "unknown"), (case_id, cap_name)
        if cap_state == "reported":
            assert set(record["instructions"]["reported_flags"]) & set(
                norm_mod.CAPABILITY_FLAGS[cap_name]
            )

    # Frequencies converted to integer Hz when reported
    for clock_key, exp_key in (("advertised", "advertised_hz"), ("observed", "observed_hz")):
        clock = record["frequency"][clock_key]
        if expected[exp_key] is None:
            assert clock["status"] == "unknown"
            assert clock["hz"] is None
        elif isinstance(expected[exp_key], int):
            assert clock["status"] == "reported"
            assert isinstance(clock["hz"], int)
            assert clock["hz"] == expected[exp_key]
        else:
            assert clock["status"] == "invalid"
            assert clock["hz"] is None
            assert f"invalid:{clock['reason']}" == expected[exp_key]


def test_module_topology_and_frequency_boundary_edges() -> None:
    # Exact provisional upper bounds succeed; bound + 1 is invalid:above_bound
    at_bound = norm_mod.normalize_topology(sockets=64, cores_total=4096, threads=8192)
    assert at_bound["status"] == "complete"
    assert at_bound["contradictions"] == []

    over_bound = norm_mod.normalize_topology(sockets=65, cores_total=4097, threads=8193)
    assert over_bound["status"] == "invalid"
    for key in ("sockets", "physical_cores", "logical_threads"):
        assert over_bound[key]["status"] == "invalid"
        assert over_bound[key]["reason"] == "above_bound"

    # Booleans must never be coerced into integer counts
    bool_count = norm_mod.normalize_topology(sockets=True, cores_total=1, threads=2)
    assert bool_count["status"] == "invalid"
    assert bool_count["sockets"]["reason"] == "not_an_integer"

    # More sockets than cores triggers contradiction
    sockets_gt_cores = norm_mod.normalize_topology(sockets=4, cores_total=2, threads=4)
    assert sockets_gt_cores["status"] == "contradictory"
    assert "more_sockets_than_cores" in sockets_gt_cores["contradictions"]

    # All-None topology is explicitly unknown
    unknown_topo = norm_mod.normalize_topology()
    assert unknown_topo["status"] == "unknown"

    # Frequency boundaries: 1 MHz .. 10 GHz inclusive
    assert norm_mod.normalize_frequency({"value": 1, "unit": "MHz"})["hz"] == 1_000_000
    assert norm_mod.normalize_frequency({"value": 10, "unit": "GHz"})["hz"] == 10_000_000_000
    assert norm_mod.normalize_frequency({"value": 999_999, "unit": "Hz"})["reason"] == "out_of_range"
    assert norm_mod.normalize_frequency({"value": 10_000_000_001, "unit": "Hz"})["reason"] == "out_of_range"
    assert norm_mod.normalize_frequency({"value": 3.5, "unit": "THz"})["reason"] == "unsupported_unit"
    assert norm_mod.normalize_frequency({"value": -1, "unit": "GHz"})["reason"] == "not_positive"
    assert norm_mod.normalize_frequency("3600MHz")["reason"] == "not_value_and_unit"


def test_module_flags_architecture_and_observation_refusal_edges() -> None:
    # Unparsed flags are isolated; non-list flags are explicit invalid
    parsed = norm_mod.normalize_flags("AVX2 bad$flag SSE2")
    assert parsed["status"] == "listed"
    assert parsed["reported_flags"] == ["avx2", "sse2"]
    assert parsed["unparsed_flags"] == ["bad$flag"]
    assert parsed["capabilities"]["avx2"] == "reported"
    assert parsed["capabilities"]["avx512f"] == "unknown"

    bad_flags = norm_mod.normalize_flags({"sse2": True})
    assert bad_flags["status"] == "invalid"
    assert bad_flags["reason"] == "flags_not_a_list"
    assert all(v == "unknown" for v in bad_flags["capabilities"].values())

    # Architecture normalization preserves raw unknown value
    arch_unknown = norm_mod.normalize_architecture("Synthetic-Arch-X")
    assert arch_unknown == {"status": "unknown", "value": None, "reported": "Synthetic-Arch-X"}
    assert norm_mod.normalize_architecture("x64")["value"] == "x86_64"
    assert norm_mod.normalize_architecture("i686")["value"] == "x86"

    # Refusals on format lookup, non-ok observation, unknown format, and bad provenance
    with pytest.raises(norm_mod.ObservationRefused):
        norm_mod.format_for("boinc", "read_info")

    base_obs = {
        "device_uuid": "dddddddd-dddd-4ddd-8ddd-000000000099",
        "source_id": "synthetic:boinc",
        "source_record_id": "synthetic-record-99",
        "observed_at": "2026-06-15T12:00:00Z",
        "ingested_at": "2026-06-15T12:00:30Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "status": "ok",
        "payload": {"p_ncpus": 8},
    }
    with pytest.raises(norm_mod.ObservationRefused, match="observation status"):
        norm_mod.normalize_observation({**base_obs, "status": "unavailable"}, "boinc_host_info")
    with pytest.raises(norm_mod.ObservationRefused, match="unknown payload format"):
        norm_mod.normalize_observation(base_obs, "synthetic_unknown_format")
    with pytest.raises(norm_mod.ObservationRefused, match="placeholder"):
        norm_mod.normalize_observation({**base_obs, "source_id": "unknown-source"}, "boinc_host_info")
    with pytest.raises(norm_mod.ObservationRefused, match="ISO-8601 UTC"):
        norm_mod.normalize_observation({**base_obs, "ingested_at": "2026-06-15 12:00:30"}, "boinc_host_info")
