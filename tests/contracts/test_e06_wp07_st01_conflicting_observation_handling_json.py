"""Offline contract tests for UAD-E06-WP07-T01-ST01 (#469).

Validates and replays ``tests/fixtures/uad/initial-inventory/conflicting-observation-handling.json``
against the conflicting observation handling harness
(``tests/integration/compute/conflicting-observation-handling/e06_conflicting_observation_handling.py``),
``docs/planning/initial-inventory/conflicting-observation-handling.md``,
``prompts/work-items/UAD-E06-WP07-T01-ST01.md``, and
``docs/architecture/three-collections.md``:

- Verifies fixture metadata, deterministic SHA-256 fixture digest, passive Phase 1
  constraints, zero secrets/PII, and ``user_data`` collection scoping.
- Replays every planned fixture case (``CONF-001`` through ``CONF-007``) against
  ``FactStore`` and asserts exact expected resolution, value, deterministic
  conflict reason, candidate values, and full provenance retention.
- Verifies arrival-order reversal determinism, non-destructive retention of
  equally credible and late stale observations, cross-field and cross-device
  isolation, and fail-closed refusals on missing/invalid inputs.

Python >= 3.12 standard library only; 100% offline.
"""

from __future__ import annotations

import ast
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
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "conflicting-observation-handling.json"
)
HARNESS_DIR = ROOT / "tests" / "integration" / "compute" / "conflicting-observation-handling"
HARNESS_MOD_PATH = HARNESS_DIR / "e06_conflicting_observation_handling.py"
HARNESS_TEST_PATH = HARNESS_DIR / "test_e06_conflicting_observation_handling.py"
DOC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "conflicting-observation-handling.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP07-T01-ST01.md"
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


_HARNESS = _load_module(
    "uad_e06_wp07_t01_conflicting_observation_handling",
    HARNESS_MOD_PATH,
)

FactStore = _HARNESS.FactStore
REQUIRED_PROVENANCE_FIELDS: tuple[str, ...] = _HARNESS.REQUIRED_PROVENANCE_FIELDS
RESOLUTION_REASONS: tuple[str, ...] = _HARNESS.RESOLUTION_REASONS
SCHEMA_VERSION: str = _HARNESS.SCHEMA_VERSION
check_fixture_metadata = _HARNESS.check_fixture_metadata
preserve_provenance = _HARNESS.preserve_provenance

EXPECTED_CASES: tuple[tuple[str, str], ...] = (
    ("CONF-001-CONFLICTING-QUANTITIES-NEWER-WINS", "positive"),
    ("CONF-002-STALE-VS-CURRENT-EVIDENCE", "positive"),
    ("CONF-003-ARRIVAL-ORDER-REVERSAL-DETERMINISTIC", "positive"),
    ("CONF-004-EQUALLY-CREDIBLE-STAYS-UNRESOLVED", "negative"),
    ("CONF-005-DIFFERENT-FIELDS-NEVER-COMPARED", "positive"),
    ("CONF-006-HIGHER-CONFIDENCE-WINS-EQUAL-TIME", "positive"),
    ("CONF-007-LATE-STALE-EVIDENCE-CANNOT-ERASE-NEWER", "negative"),
)
EXPECTED_CASE_IDS: tuple[str, ...] = tuple(cid for cid, _ in EXPECTED_CASES)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"ftplib", "http", "httpx", "requests", "smtplib", "socket", "ssl", "subprocess", "urllib"}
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

FORBIDDEN_CREDENTIAL_AND_PII_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth_token",
        "client_secret",
        "hardware_serial",
        "hostname",
        "ip_address",
        "mac_address",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "refresh_token",
        "secret",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _replay_case(fixture: dict[str, Any], arrivals: list[dict[str, Any]]) -> Any:
    store = FactStore()
    device_uuid = str(fixture["device_uuid"])
    for arrival in arrivals:
        observation = {
            "device_uuid": device_uuid,
            **{k: v for k, v in arrival.items() if k != "device_uuid"},
        }
        store.admit(observation)
    return store


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for required_file in (
        FIXTURE_PATH,
        HARNESS_MOD_PATH,
        HARNESS_TEST_PATH,
        DOC_PATH,
        WORK_ITEM_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_file.is_file(), required_file

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "integration",
        HARNESS_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_digest_and_case_inventory() -> None:
    fixture = _load_fixture()
    check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "conflicting-observation-handling.v1"
    assert fixture["schema_version"] == SCHEMA_VERSION == "1.0.0"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["passive_phase"] == "1-only"
    assert UUID_RE.fullmatch(fixture["device_uuid"]), fixture["device_uuid"]

    digest = _fixture_digest()
    assert re.fullmatch(r"[0-9a-f]{64}", digest), digest
    assert digest == _fixture_digest()

    observed_cases = [(case["case_id"], case["kind"]) for case in fixture["cases"]]
    assert tuple(observed_cases) == EXPECTED_CASES

    for case in fixture["cases"]:
        assert case["arrivals"], case["case_id"]
        for arrival in case["arrivals"]:
            assert str(arrival["source_id"]).startswith("synthetic:"), case["case_id"]
            for req in REQUIRED_PROVENANCE_FIELDS:
                if req == "device_uuid":
                    continue
                assert arrival.get(req) not in (None, ""), (case["case_id"], req)


def test_fixture_and_harness_passive_offline_and_no_secrets() -> None:
    tree = ast.parse(HARNESS_MOD_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".", 1)[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), imported & FORBIDDEN_OFFLINE_IMPORTS

    fixture = _load_fixture()
    assert not (_walk_keys(fixture) & FORBIDDEN_CREDENTIAL_AND_PII_KEYS)

    for artifact in (FIXTURE_PATH, HARNESS_MOD_PATH, DOC_PATH):
        text = artifact.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert pattern.search(text) is None, (artifact, pattern.pattern)


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_against_real_module(case_id: str) -> None:
    fixture = _load_fixture()
    cases_by_id = {c["case_id"]: c for c in fixture["cases"]}
    case = cases_by_id[case_id]
    expected = case["expected"]

    device_uuid = fixture["device_uuid"]
    store = _replay_case(fixture, case["arrivals"])
    primary_field = str(case["arrivals"][0]["field"])
    resolution = store.resolve(device_uuid, primary_field)

    assert store.control_log == [], case_id

    if "resolution" in expected:
        assert resolution["resolution"] == expected["resolution"], case_id
    if "value" in expected:
        assert resolution["value"] == expected["value"], case_id
    if "reason" in expected:
        assert resolution["reason"] == expected["reason"], case_id
        assert resolution["reason"] in ("single_fact", *RESOLUTION_REASONS), case_id
    if "facts_retained" in expected:
        retained = store.retrievable(device_uuid, primary_field)
        assert len(retained) == expected["facts_retained"], case_id
    if "candidate_values" in expected:
        assert resolution["candidate_values"] == expected["candidate_values"], case_id
        assert resolution["value"] is None, case_id
    if "cpu_resolution" in expected:
        cpu = store.resolve(device_uuid, "cpu_cores")
        memory = store.resolve(device_uuid, "memory_bytes")
        assert cpu["resolution"] == expected["cpu_resolution"], case_id
        assert cpu["reason"] == expected["cpu_reason"], case_id
        assert cpu["value"] == case["arrivals"][0]["value"], case_id
        assert memory["resolution"] == expected["memory_resolution"], case_id
        assert memory["reason"] == expected["memory_reason"], case_id
        assert memory["value"] == case["arrivals"][1]["value"], case_id
    if "same_as_forward_order" in expected:
        forward = cases_by_id["CONF-001-CONFLICTING-QUANTITIES-NEWER-WINS"]
        forward_res = _replay_case(fixture, forward["arrivals"]).resolve(device_uuid, "cpu_cores")
        assert resolution["resolution"] == forward_res["resolution"], case_id
        assert resolution["value"] == forward_res["value"], case_id
        assert resolution["reason"] == forward_res["reason"], case_id
    if "late_fact_retained" in expected:
        retained = store.retrievable(device_uuid, primary_field)
        assert len(retained) == 2, case_id
        assert resolution["value"] == expected["value"], case_id

    fields_in_case = {str(arrival["field"]) for arrival in case["arrivals"]}
    for field_name in fields_in_case:
        expected_arrivals = [a for a in case["arrivals"] if str(a["field"]) == field_name]
        retained_facts = store.retrievable(device_uuid, field_name)
        assert len(retained_facts) == len(expected_arrivals), (case_id, field_name)
        for arrival, fact in zip(expected_arrivals, retained_facts, strict=True):
            assert preserve_provenance(fact), (case_id, fact)
            assert fact["device_uuid"] == device_uuid
            assert fact["field"] == field_name
            assert fact["value"] == arrival["value"]
            assert fact["confidence"] == float(arrival["confidence"])
            for prov_key in REQUIRED_PROVENANCE_FIELDS:
                if prov_key == "device_uuid":
                    continue
                assert fact[prov_key] == arrival[prov_key], (case_id, prov_key)


def test_arrival_order_reversal_determinism_across_multi_arrival_cases() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        fields = {str(a["field"]) for a in case["arrivals"]}
        if len(case["arrivals"]) < 2 or len(fields) != 1:
            continue
        field_name = next(iter(fields))
        device_uuid = fixture["device_uuid"]

        forward_store = _replay_case(fixture, case["arrivals"])
        reverse_store = _replay_case(fixture, list(reversed(case["arrivals"])))

        forward_res = forward_store.resolve(device_uuid, field_name)
        reverse_res = reverse_store.resolve(device_uuid, field_name)

        assert forward_res["resolution"] == reverse_res["resolution"], case["case_id"]
        assert forward_res["reason"] == reverse_res["reason"], case["case_id"]
        assert forward_res["value"] == reverse_res["value"], case["case_id"]
        if "candidate_values" in forward_res:
            assert set(forward_res["candidate_values"]) == set(reverse_res["candidate_values"])

        def _fact_signature(fact: dict[str, Any]) -> tuple[Any, ...]:
            return (
                fact["source_record_id"],
                fact["observed_at"],
                fact["ingested_at"],
                fact["value"],
                fact["confidence"],
            )

        assert {
            _fact_signature(f) for f in forward_store.retrievable(device_uuid, field_name)
        } == {
            _fact_signature(f) for f in reverse_store.retrievable(device_uuid, field_name)
        }


def test_equally_credible_facts_remain_unresolved_and_retrievable() -> None:
    fixture = _load_fixture()
    case = next(
        c for c in fixture["cases"] if c["case_id"] == "CONF-004-EQUALLY-CREDIBLE-STAYS-UNRESOLVED"
    )
    store = _replay_case(fixture, case["arrivals"])
    res = store.resolve(fixture["device_uuid"], "cpu_cores")

    assert res["resolution"] == "unresolved"
    assert res["reason"] == "equal_credibility"
    assert res["value"] is None
    assert res["candidate_values"] == [8, 4]
    retained = store.retrievable(fixture["device_uuid"], "cpu_cores")
    assert len(retained) == 2
    assert {fact["value"] for fact in retained} == {8, 4}


def test_late_stale_evidence_cannot_erase_newer_fact() -> None:
    fixture = _load_fixture()
    case = next(
        c
        for c in fixture["cases"]
        if c["case_id"] == "CONF-007-LATE-STALE-EVIDENCE-CANNOT-ERASE-NEWER"
    )
    store = _replay_case(fixture, case["arrivals"])
    res = store.resolve(fixture["device_uuid"], "cpu_cores")

    assert res["resolution"] == "resolved"
    assert res["reason"] == "newer_evidence"
    assert res["value"] == 4
    retained = store.retrievable(fixture["device_uuid"], "cpu_cores")
    assert len(retained) == 2
    assert retained[0]["observed_at"] == "2026-06-15T13:00:00Z"
    assert retained[1]["observed_at"] == "2026-06-15T12:00:00Z"
    assert retained[1]["ingested_at"] == "2026-06-15T14:00:00Z"
    assert retained[1]["value"] == 8


# ------------------------------------------------------------------ refusals & edges


@pytest.mark.parametrize(
    "missing_key",
    ("device_uuid", "field", "value", "confidence", "observed_at"),
)
def test_admit_refuses_missing_or_empty_required_fields(missing_key: str) -> None:
    base_obs = {
        "device_uuid": "00000000-0000-4000-8000-000000000001",
        "field": "cpu_cores",
        "value": 8,
        "confidence": 0.9,
        "observed_at": "2026-06-15T12:00:00Z",
        "ingested_at": "2026-06-15T12:01:00Z",
        "source_id": "synthetic:test-source",
        "source_record_id": "test-src-1",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
    }

    for invalid_value in (None, ""):
        obs = dict(base_obs)
        obs[missing_key] = invalid_value
        store = FactStore()
        with pytest.raises(ValueError, match=f"^missing:{missing_key}$"):
            store.admit(obs)
        assert store.facts == {}


def test_resolve_empty_store_and_cross_device_isolation_and_zero_value() -> None:
    store = FactStore()
    empty_res = store.resolve("00000000-0000-4000-8000-000000000099", "cpu_cores")
    assert empty_res == {
        "device_uuid": "00000000-0000-4000-8000-000000000099",
        "field": "cpu_cores",
        "resolution": "no_facts",
        "reason": "no_facts",
        "value": None,
        "facts": [],
    }

    dev_a = "00000000-0000-4000-8000-00000000000a"
    dev_b = "00000000-0000-4000-8000-00000000000b"
    store.admit(
        {
            "device_uuid": dev_a,
            "field": "gpu_vram_gb",
            "value": 0,
            "confidence": 0.85,
            "observed_at": "2026-06-15T12:00:00Z",
            "ingested_at": "2026-06-15T12:01:00Z",
            "source_id": "synthetic:example-a",
            "source_record_id": "example-rec-a",
            "adapter_version": "1.0.0",
            "schema_version": "1.0.0",
        }
    )
    store.admit(
        {
            "device_uuid": dev_b,
            "field": "gpu_vram_gb",
            "value": 24,
            "confidence": 0.95,
            "observed_at": "2026-06-15T12:00:00Z",
            "ingested_at": "2026-06-15T12:01:00Z",
            "source_id": "synthetic:example-b",
            "source_record_id": "example-rec-b",
            "adapter_version": "1.0.0",
            "schema_version": "1.0.0",
        }
    )

    res_a = store.resolve(dev_a, "gpu_vram_gb")
    res_b = store.resolve(dev_b, "gpu_vram_gb")
    assert res_a["resolution"] == "resolved"
    assert res_a["reason"] == "single_fact"
    assert res_a["value"] == 0
    assert res_b["resolution"] == "resolved"
    assert res_b["reason"] == "single_fact"
    assert res_b["value"] == 24


def test_provenance_and_metadata_guards_reject_incomplete_inputs() -> None:
    valid_fact = {
        "device_uuid": "00000000-0000-4000-8000-000000000001",
        "source_id": "synthetic:test",
        "source_record_id": "test-rec-1",
        "observed_at": "2026-06-15T12:00:00Z",
        "ingested_at": "2026-06-15T12:01:00Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
    }
    assert preserve_provenance(valid_fact) is True
    for prov_key in REQUIRED_PROVENANCE_FIELDS:
        broken = dict(valid_fact)
        broken[prov_key] = ""
        assert preserve_provenance(broken) is False, prov_key

    fixture = _load_fixture()
    for bad_key, bad_value in (
        ("synthetic_only", False),
        ("contains_real_pii_or_serials", True),
        ("passive_phase", "active"),
    ):
        mutated = dict(fixture)
        mutated[bad_key] = bad_value
        with pytest.raises(AssertionError):
            check_fixture_metadata(mutated)


def test_spec_doc_and_three_collections_alignment() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    work_item = WORK_ITEM_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/uad/initial-inventory/conflicting-observation-handling.json" in doc
    assert "tests/fixtures/uad/initial-inventory/conflicting-observation-handling.json" in work_item
    assert "user_data" in three_collections
    assert "Passive Phase 1 only" in doc
    assert "Conflicting facts remain retrievable and unresolved if equally credible" in work_item
    assert "late evidence cannot silently erase a newer fact" in work_item
