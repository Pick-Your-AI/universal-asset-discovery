"""Offline contract tests for UAD-E07-WP06-T01-ST01 (#543).

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/device-uuid-generation.json`` against the
real device UUID generation module
(``schemas/user-data/device-uuid-generation/device_uuid_generation.py``)
and verifies:
- Platform-generated opaque UUIDs use only random bits (v4 default, optional v7
  time-ordered), never name-based v3/v5 or source-derived hardware/owner fields.
- Authorized retries (same tenant_id and request_id) return the identical UUID
  and unchanged provenance record without issuing a duplicate.
- Candidate collisions across any tenant are retried up to ``max_attempts`` and
  fail closed with ``CollisionLimit`` without assigning a UUID once exhausted.
- Replacement devices receive a new UUID recording ``replaces`` lineage while
  leaving prior records immutable; double replacement and cross-tenant
  replacement fail closed with ``UuidIssueError``.
- Requests missing ``tenant_id`` or ``request_id`` fail closed with zero stored
  records.
- Deterministic replay captures case IDs, exact SHA-256 fixture digest,
  pass/refusal states, and zero unexpected outputs.

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic only.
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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "device-uuid-generation.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "device-uuid-generation" / "device_uuid_generation.py"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "device-uuid-generation.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP06-T01-ST01.md"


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


_DUG_MOD = _load_module("uad_e07_wp06_t01_device_uuid_generation", MODULE_PATH)

CollisionLimit = _DUG_MOD.CollisionLimit
DeviceUuidIssuer = _DUG_MOD.DeviceUuidIssuer
READ_FIELDS: tuple[str, ...] = _DUG_MOD.READ_FIELDS
UuidIssueError = _DUG_MOD.UuidIssueError
run_case = _DUG_MOD.run_case
run_fixture = _DUG_MOD.run_fixture
uuid4_from = _DUG_MOD.uuid4_from
uuid7_from = _DUG_MOD.uuid7_from

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

EXPECTED_CASE_NAMES = (
    "enroll-then-authorized-retry",
    "repeated-collision-then-success",
    "collision-limit-rejects-explicitly",
    "replacement-keeps-lineage",
    "requests-are-tenant-scoped",
    "hardware-facts-never-used",
    "version-7-time-ordered",
    "request-without-id-refused",
)

EXPECTED_PROVENANCE_KEYS = frozenset(
    {
        "device_uuid",
        "tenant_id",
        "request_id",
        "uuid_version",
        "generator",
        "generated_at",
        "attempts",
        "rejected_collisions",
        "replaces",
    }
)

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
SAMPLE_TIME = "2026-06-01T12:00:00+00:00"

SYNTHETIC_FACTS = {
    "serial_number": "SYNTHETIC-NOT-A-SERIAL",
    "mac_address": "02:00:00:00:00:01",
    "hostname": "synthetic-host-a",
    "smbios_product": "type1:Example Silicon|Model X100",
    "owner": "synthetic.person@example.invalid",
}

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

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)


def _replay_case_detailed(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case step-by-step and capture issuer state and step outputs."""
    stream = iter(bytes.fromhex(h) for h in case.get("injected_random_uuid_bytes", []))
    clock = iter(case.get("clock_ms", []))
    issuer = DeviceUuidIssuer(
        case.get("version", 4),
        case.get("max_attempts", 4),
        (lambda _n: next(stream)) if "injected_random_uuid_bytes" in case else None,
        (lambda: next(clock)) if "clock_ms" in case else None,
    )
    refs: dict[str, str] = {}
    step_outcomes: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for index, step in enumerate(case["steps"]):
        op = step["op"]
        try:
            if op == "issue":
                request = {
                    k: refs.get(v, v) if k == "replaces" else v
                    for k, v in step["request"].items()
                }
                record = issuer.issue(request, step["at"])
                if "as" in step:
                    refs[step["as"]] = record["device_uuid"]
                observed = {k: record[k] for k in step.get("expect", {})}
                if "replaces" in observed and observed["replaces"] in refs.values():
                    observed["replaces"] = next(
                        k for k, v in refs.items() if v == observed["replaces"]
                    )
                outcome = {"step": index, "op": op, "status": "issued", "record": record}
            elif op == "same":
                observed = refs[step["refs"][0]] == refs[step["refs"][1]]
                outcome = {"step": index, "op": op, "status": "checked", "value": observed}
            elif op == "lineage":
                chain = issuer.lineage(refs[step["ref"]])
                observed = [next(k for k, v in refs.items() if v == u) for u in chain]
                outcome = {"step": index, "op": op, "status": "checked", "value": observed}
            elif op == "count":
                observed = len(issuer.records)
                outcome = {"step": index, "op": op, "status": "checked", "value": observed}
            else:
                unexpected_outputs.append({"case": case["name"], "step": index, "reason": f"unknown op {op!r}"})
                continue
        except UuidIssueError as exc:
            err_name = type(exc).__name__
            if step.get("expect_error") != err_name:
                unexpected_outputs.append(
                    {
                        "case": case["name"],
                        "step": index,
                        "reason": f"unexpected {err_name}: {exc}",
                    }
                )
            step_outcomes.append({"step": index, "op": op, "status": "refused", "error": err_name})
            continue

        if "expect_error" in step:
            unexpected_outputs.append(
                {
                    "case": case["name"],
                    "step": index,
                    "reason": f"expected {step['expect_error']}, got success",
                }
            )
        elif "expect" in step and observed != step["expect"]:
            unexpected_outputs.append(
                {
                    "case": case["name"],
                    "step": index,
                    "reason": f"expected {step['expect']!r}, got {observed!r}",
                }
            )
        step_outcomes.append(outcome)

    statuses = {s["status"] for s in step_outcomes}
    case_state = "refused" if statuses == {"refused"} or (
        "refused" in statuses and len(issuer.records) == 0
    ) else ("mixed" if "refused" in statuses else "pass")

    return {
        "case_id": case["name"],
        "state": case_state,
        "disposition": case["disposition"],
        "issued_count": len(issuer.records),
        "refs": refs,
        "step_outcomes": step_outcomes,
        "unexpected_outputs": unexpected_outputs,
        "issuer": issuer,
    }


def _run_full_fixture_replay() -> dict[str, Any]:
    """Execute the full fixture replay and collect digest, case states, and unexpected outputs."""
    fixture_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    case_results: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for case in CASES:
        res = _replay_case_detailed(case)
        unexpected_outputs.extend(res["unexpected_outputs"])
        case_results.append(
            {
                "case_id": res["case_id"],
                "state": res["state"],
                "disposition": res["disposition"],
                "issued_count": res["issued_count"],
                "step_statuses": [s["status"] for s in res["step_outcomes"]],
            }
        )

    return {
        "fixture_path": str(FIXTURE_PATH.relative_to(ROOT)),
        "fixture_sha256": fixture_digest,
        "case_results": case_results,
        "unexpected_outputs": unexpected_outputs,
    }


def test_fixture_metadata_synthetic_markers_and_case_completeness() -> None:
    assert FIXTURE["contract"] == "uad.device-uuid-generation"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert isinstance(FIXTURE["input_contract"], dict) and FIXTURE["input_contract"]
    assert isinstance(FIXTURE["output_shape"], dict) and FIXTURE["output_shape"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden secret pattern matched: {pattern.pattern}"
    assert "synthetic" in raw_text.lower()
    assert "example" in raw_text.lower()

    names = [case["name"] for case in CASES]
    assert len(names) == len(set(names)), "duplicate case names in fixture"
    assert tuple(names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and case["steps"]

    assert "device-uuid-generation.json" in PROMPT_PATH.read_text(encoding="utf-8")
    assert "device-uuid-generation.json" in DOC_PATH.read_text(encoding="utf-8")


def test_contracts_dir_has_no_init_and_module_is_offline_stdlib_only() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS)
    assert imported <= set(sys.stdlib_module_names) | {"__future__", "typing"}


def test_full_fixture_replay_retains_digest_states_and_zero_unexpected_outputs() -> None:
    report_a = _run_full_fixture_replay()
    report_b = _run_full_fixture_replay()

    assert re.fullmatch(r"[0-9a-f]{64}", report_a["fixture_sha256"])
    assert report_a == report_b
    assert report_a["unexpected_outputs"] == []
    assert run_fixture(FIXTURE_PATH) == []
    assert [entry["case_id"] for entry in report_a["case_results"]] == list(EXPECTED_CASE_NAMES)
    states = {entry["case_id"]: entry["state"] for entry in report_a["case_results"]}
    assert states["request-without-id-refused"] == "refused"
    assert states["collision-limit-rejects-explicitly"] == "mixed"
    assert states["replacement-keeps-lineage"] == "mixed"
    assert states["enroll-then-authorized-retry"] == "pass"


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_planned_fixture_case_replay(case_name: str) -> None:
    case = CASES_BY_NAME[case_name]
    assert run_case(case) == []

    replay = _replay_case_detailed(case)
    assert replay["unexpected_outputs"] == []
    issuer: DeviceUuidIssuer = replay["issuer"]
    refs: dict[str, str] = replay["refs"]
    outcomes: list[dict[str, Any]] = replay["step_outcomes"]

    for record in issuer.records.values():
        assert set(record.keys()) == EXPECTED_PROVENANCE_KEYS
        parsed = uuid.UUID(record["device_uuid"])
        assert parsed.variant == uuid.RFC_4122

    if case_name == "enroll-then-authorized-retry":
        first = outcomes[0]["record"]
        retry = outcomes[1]["record"]
        assert first == retry
        assert first["device_uuid"] == "a1a1a1a1-a1a1-41a1-a1a1-a1a1a1a1a1a1"
        assert first["uuid_version"] == 4
        assert first["generator"] == "injected_test_source"
        assert first["attempts"] == 1
        assert first["rejected_collisions"] == 0
        assert first["replaces"] is None
        assert first["generated_at"] == "2026-06-01T12:00:00+00:00"
        assert len(issuer.records) == 1

    elif case_name == "repeated-collision-then-success":
        u1 = outcomes[0]["record"]
        u2 = outcomes[1]["record"]
        assert u1["device_uuid"] == "a1a1a1a1-a1a1-41a1-a1a1-a1a1a1a1a1a1"
        assert u2["device_uuid"] == "b2b2b2b2-b2b2-42b2-b2b2-b2b2b2b2b2b2"
        assert u2["attempts"] == 3
        assert u2["rejected_collisions"] == 2
        assert len(issuer.records) == 2

    elif case_name == "collision-limit-rejects-explicitly":
        assert outcomes[0]["status"] == "issued"
        assert outcomes[1]["status"] == "refused"
        assert outcomes[1]["error"] == "CollisionLimit"
        assert len(issuer.records) == 1
        assert (TENANT_A, "req-2") not in issuer._requests

    elif case_name == "replacement-keeps-lineage":
        u1 = refs["u1"]
        u2 = refs["u2"]
        assert u2 == "b2b2b2b2-b2b2-42b2-b2b2-b2b2b2b2b2b2"
        assert issuer.lineage(u2) == [u2, u1]
        assert outcomes[3]["record"]["device_uuid"] == u1
        assert outcomes[3]["record"]["replaces"] is None
        assert outcomes[4] == {"step": 4, "op": "issue", "status": "refused", "error": "UuidIssueError"}
        assert outcomes[5] == {"step": 5, "op": "issue", "status": "refused", "error": "UuidIssueError"}
        assert len(issuer.records) == 2

    elif case_name == "requests-are-tenant-scoped":
        assert refs["ua"] != refs["ub"]
        assert len(issuer.records) == 2

    elif case_name == "hardware-facts-never-used":
        assert refs["u1"] == "a1a1a1a1-a1a1-41a1-a1a1-a1a1a1a1a1a1"
        assert refs["u2"] == "b2b2b2b2-b2b2-42b2-b2b2-b2b2b2b2b2b2"
        assert refs["u1"] != refs["u2"]

    elif case_name == "version-7-time-ordered":
        issued = outcomes[0]["record"]
        assert issued["uuid_version"] == 7
        assert issued["device_uuid"] == "019e830e-1a00-71a1-a1a1-a1a1a1a1a1a1"
        parsed = uuid.UUID(issued["device_uuid"])
        assert parsed.version == 7
        assert int.from_bytes(parsed.bytes[:6], "big") == 1780315200000

    elif case_name == "request-without-id-refused":
        assert outcomes[0] == {"step": 0, "op": "issue", "status": "refused", "error": "UuidIssueError"}
        assert len(issuer.records) == 0


def test_read_fields_and_missing_required_request_fields_fail_closed() -> None:
    assert READ_FIELDS == ("tenant_id", "request_id", "replaces")
    for bad_request in (
        {"request_id": "req-synthetic"},
        {"tenant_id": "", "request_id": "req-synthetic"},
        {"tenant_id": None, "request_id": "req-synthetic"},
        {"tenant_id": TENANT_A},
        {"tenant_id": TENANT_A, "request_id": ""},
        {"tenant_id": TENANT_A, "request_id": None},
    ):
        issuer = DeviceUuidIssuer(random_source=lambda _n: bytes.fromhex("a1" * 16))
        with pytest.raises(UuidIssueError, match="tenant_id and request_id are required"):
            issuer.issue(bad_request, SAMPLE_TIME)
        assert issuer.records == {}


def test_cross_tenant_collision_is_rejected_and_unknown_replaces_refused() -> None:
    stream = iter(
        [
            bytes.fromhex("a1" * 16),
            bytes.fromhex("a1" * 16),
            bytes.fromhex("c3" * 16),
        ]
    )
    issuer = DeviceUuidIssuer(random_source=lambda _n: next(stream))
    first = issuer.issue({"tenant_id": TENANT_A, "request_id": "req-a"}, SAMPLE_TIME)
    second = issuer.issue({"tenant_id": TENANT_B, "request_id": "req-b"}, SAMPLE_TIME)

    assert first["device_uuid"] != second["device_uuid"]
    assert second["attempts"] == 2
    assert second["rejected_collisions"] == 1

    with pytest.raises(UuidIssueError, match="replaces must name a UUID issued in this tenant"):
        issuer.issue(
            {
                "tenant_id": TENANT_A,
                "request_id": "req-bad-replace",
                "replaces": "00000000-0000-4000-8000-000000000000",
            },
            SAMPLE_TIME,
        )


def test_unsupported_versions_and_bad_byte_lengths_fail_closed() -> None:
    for bad_version in (1, 2, 3, 5, 6, 8):
        with pytest.raises(UuidIssueError, match="only version 4 and 7"):
            DeviceUuidIssuer(version=bad_version)

    with pytest.raises(UuidIssueError, match="16 random bytes"):
        uuid4_from(b"\x00" * 15)
    with pytest.raises(UuidIssueError, match="16 random bytes"):
        uuid4_from(b"\x00" * 17)

    with pytest.raises(UuidIssueError, match="10 random bytes"):
        uuid7_from(b"\x00" * 9, 1780315200000)
    with pytest.raises(UuidIssueError, match="10 random bytes"):
        uuid7_from(b"\x00" * 11, 1780315200000)


def test_os_csprng_provenance_defensive_copy_and_no_derived_material() -> None:
    issuer = DeviceUuidIssuer()
    issued = issuer.issue(
        {"tenant_id": TENANT_A, "request_id": "req-csprng", **SYNTHETIC_FACTS},
        SAMPLE_TIME,
    )
    assert set(issued.keys()) == EXPECTED_PROVENANCE_KEYS
    assert issued["generator"] == "os_csprng"
    assert issued["uuid_version"] == 4

    parsed = uuid.UUID(issued["device_uuid"])
    assert (parsed.version, parsed.variant) == (4, uuid.RFC_4122)

    compact = issued["device_uuid"].replace("-", "")
    assert "020000000001" not in compact
    for fact in SYNTHETIC_FACTS.values():
        assert fact.encode().hex()[:12] not in compact
        for ns in (uuid.NAMESPACE_DNS, uuid.NAMESPACE_URL, uuid.NAMESPACE_OID, uuid.NAMESPACE_X500):
            assert issued["device_uuid"] not in (
                str(uuid.uuid3(ns, fact)),
                str(uuid.uuid5(ns, fact)),
            )

    # Returned provenance dict is a copy; mutating it must not alter stored records.
    issued["generator"] = "tampered-example"
    assert issuer.records[str(parsed)]["generator"] == "os_csprng"


def test_device_registry_integration_with_issuer_factory() -> None:
    uad_identity = pytest.importorskip("uad_identity")
    issuer = DeviceUuidIssuer()
    registry = uad_identity.DeviceRegistry(
        b"synthetic-test-key-0123456789", uuid_factory=issuer.factory
    )
    device_uuid = registry.enroll(TENANT_A, "enr-synthetic-1", SAMPLE_TIME)
    parsed = uuid.UUID(device_uuid)
    assert (parsed.version, parsed.variant) == (4, uuid.RFC_4122)
