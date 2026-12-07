"""Offline contract tests for UAD-E08-WP16-T01-ST01 (#616).

Replays the synthetic hardware-catalog fixture at
``tests/fixtures/uad/hardware-catalog/pci-identifiers.json`` against the PCI
identifier normalizer (``schemas/hardware-catalog/pci-identifiers/pci_ids.py``)
and validator (``schemas/hardware-catalog/pci-identifiers/validator.py``) and
verifies every planned positive, negative/refusal, and boundary/edge case:

- All 17 documented cases (``PCI-001`` through ``PCI-017``) replay cleanly with
  exact expected disposition, reason, canonical identifier, normalized fields,
  revision status, raw evidence, claim origins, and refusal payloads
- Hex normalization (upper/lowercase, ``0x``/``0X`` prefixes, whitespace, and
  leading zeros) is deterministic and reversible via preserved ``raw_evidence``
  and ``from_canonical_identifier``
- Missing subsystem stays null with ``revision_status="unresolved"``, while
  partial subsystem pairs fail closed with ``partial_subsystem_pair``
- Multiple products sharing a base device ID (with/without subsystem or across
  different vendors) produce distinct ``device_model_id`` values, while
  different raw spellings of the same tuple yield the same ``device_model_id``
- Raw evidence contradictions (including vendor mismatch) fail closed with
  ``normalization_contradiction`` rather than silently merging
- Decision 5A rights-cleared provenance, claim origins, collection boundary
  (``hardware_catalog`` only), and forbidden unit/tenant/serial identifiers
  fail closed without mutating stored identities

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import ast
import copy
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

PCI_DIR = ROOT / "schemas" / "hardware-catalog" / "pci-identifiers"
PCI_IDS_PATH = PCI_DIR / "pci_ids.py"
VALIDATOR_PATH = PCI_DIR / "validator.py"
SCHEMA_PATH = PCI_DIR / "schema.v1.json"
PARENT_TEST_PATH = PCI_DIR / "test_pci_identifiers.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "pci-identifiers.json"
)
DOC_PATH = ROOT / "docs" / "planning" / "hardware-catalog" / "pci-identifiers.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E08-WP16-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "PCI-001-NORMALIZE-CASE-PREFIX-ZEROS",
    "PCI-002-NORMALIZE-REVISION",
    "PCI-003-REGISTER-BASE-ONLY",
    "PCI-004-REGISTER-WITH-SUBSYSTEM",
    "PCI-005-REGISTER-REUSED-DEVICE-ID-A",
    "PCI-006-REGISTER-REUSED-DEVICE-ID-B",
    "PCI-007-SAME-TUPLE-SAME-IDENTITY",
    "PCI-008-INVALID-HEX-REFUSED",
    "PCI-009-TOO-LONG-REFUSED",
    "PCI-010-PARTIAL-SUBSYSTEM-REFUSED",
    "PCI-011-VENDOR-MISMATCH-REFUSED",
    "PCI-012-MISSING-FIELDS-REFUSED",
    "PCI-013-NOT-CLEARED-EVIDENCE-REFUSED",
    "PCI-014-CLEARED-WITHOUT-TERMS-REFUSED",
    "PCI-015-UNIT-SERIAL-TENANT-REFUSED",
    "PCI-016-CLAIMS-ORIGINS",
    "PCI-017-INVALID-REVISION-REFUSED",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_PCI_IDS_MOD = _load_module("pci_ids", PCI_IDS_PATH)
_VALIDATOR_MOD = _load_module(
    "uad_e08_wp16_t01_pci_identifiers_validator", VALIDATOR_PATH
)

CANONICAL_PCI_RE = _PCI_IDS_MOD.CANONICAL_PCI_RE
normalize_hex_field = _PCI_IDS_MOD.normalize_hex_field
normalize_revision = _PCI_IDS_MOD.normalize_revision
to_canonical_identifier = _PCI_IDS_MOD.to_canonical_identifier
from_canonical_identifier = _PCI_IDS_MOD.from_canonical_identifier

CONTRACT_VERSION: str = _VALIDATOR_MOD.CONTRACT_VERSION
COLLECTION: str = _VALIDATOR_MOD.COLLECTION
FORBIDDEN_KEYS: set[str] = _VALIDATOR_MOD.FORBIDDEN_KEYS
VALID_RIGHTS: set[str] = _VALIDATOR_MOD.VALID_RIGHTS
VALID_CLAIM_ORIGINS: set[str] = _VALIDATOR_MOD.VALID_CLAIM_ORIGINS
PciIdentifierStore = _VALIDATOR_MOD.PciIdentifierStore
find_forbidden_keys = _VALIDATOR_MOD.find_forbidden_keys

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCHEMA_DATA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: "
        f"{sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _assert_matches_schema_v1(record: dict[str, Any]) -> None:
    """Validate a register_pci_identity record against schema.v1.json invariants."""
    assert set(record.keys()) == set(SCHEMA_DATA["required"])
    assert record["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert record["collection"] == COLLECTION == "hardware_catalog"
    assert find_forbidden_keys(record) == []

    identity = record["pci_identity"]
    id_schema = SCHEMA_DATA["properties"]["pci_identity"]
    assert set(identity.keys()) == set(id_schema["required"])
    assert UUID_RE.fullmatch(identity["device_model_id"])
    assert CANONICAL_PCI_RE.fullmatch(identity["canonical_identifier"])
    assert re.fullmatch(r"^[0-9a-f]{4}$", identity["pci_vendor_id"])
    assert re.fullmatch(r"^[0-9a-f]{4}$", identity["pci_device_id"])

    sub_v = identity["pci_subsystem_vendor_id"]
    sub_d = identity["pci_subsystem_device_id"]
    assert (sub_v is None) == (sub_d is None)
    if sub_v is not None:
        assert re.fullmatch(r"^[0-9a-f]{4}$", sub_v)
        assert re.fullmatch(r"^[0-9a-f]{4}$", sub_d)

    assert identity["revision_status"] in ("evidenced", "unresolved")
    if identity["revision_id"] is None:
        assert identity["revision_status"] == "unresolved"
    else:
        assert identity["revision_status"] == "evidenced"
        assert re.fullmatch(r"^[0-9a-f]{2}$", identity["revision_id"])

    raw_ev = identity["raw_evidence"]
    assert isinstance(raw_ev, dict)
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in raw_ev.items())

    assert isinstance(identity["evidence"], list) and len(identity["evidence"]) >= 1
    ev_required = set(id_schema["properties"]["evidence"]["items"]["required"])
    for item in identity["evidence"]:
        assert set(item.keys()) == ev_required
        assert isinstance(item["kind"], str) and len(item["kind"]) >= 1
        assert isinstance(item["source"], str) and len(item["source"]) >= 1
        assert item["rights"] in VALID_RIGHTS
        assert item["terms"] is None or isinstance(item["terms"], str)
        assert ISO_UTC_RE.fullmatch(item["retrieved_at"])

    assert isinstance(identity["claims"], list)
    claim_required = set(id_schema["properties"]["claims"]["items"]["required"])
    for claim in identity["claims"]:
        assert set(claim.keys()) == claim_required
        assert isinstance(claim["claim_id"], str) and len(claim["claim_id"]) >= 1
        assert isinstance(claim["field"], str) and len(claim["field"]) >= 1
        assert claim["claim_origin"] in VALID_CLAIM_ORIGINS
        assert isinstance(claim["source_id"], str) and len(claim["source_id"]) >= 1
        assert ISO_UTC_RE.fullmatch(claim["recorded_at"])


def _assert_case_result(
    case: dict[str, Any],
    result: dict[str, Any],
    prior_results: dict[str, dict[str, Any]] | None = None,
) -> None:
    case_id = case["case_id"]
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        if "field" in expected:
            assert result.get("field") == expected["field"], case_id
        return

    assert result["collection"] == "hardware_catalog", case_id
    rec = result["record"]
    assert rec["collection"] == "hardware_catalog", case_id
    assert rec["contract_version"] == CONTRACT_VERSION, case_id

    if "pci_identity" in rec:
        _assert_matches_schema_v1(rec)
        identity = rec["pci_identity"]
    else:
        identity = rec
        assert CANONICAL_PCI_RE.fullmatch(identity["canonical_identifier"]), case_id

    if "canonical_identifier" in expected:
        assert identity["canonical_identifier"] == expected["canonical_identifier"], case_id
    if "pci_vendor_id" in expected:
        assert identity["pci_vendor_id"] == expected["pci_vendor_id"], case_id
    if "pci_device_id" in expected:
        assert identity["pci_device_id"] == expected["pci_device_id"], case_id
    if expected.get("subsystem_null"):
        assert identity["pci_subsystem_vendor_id"] is None, case_id
        assert identity["pci_subsystem_device_id"] is None, case_id
    if "revision_status" in expected:
        assert identity["revision_status"] == expected["revision_status"], case_id
    if "revision_id" in expected:
        assert identity["revision_id"] == expected["revision_id"], case_id
    if "raw_evidence" in expected:
        assert identity["raw_evidence"] == expected["raw_evidence"], case_id
    if "claim_origins" in expected:
        assert [c["claim_origin"] for c in identity["claims"]] == expected[
            "claim_origins"
        ], case_id

    if prior_results is not None:
        if "distinct_model_from_case" in expected:
            other_id = prior_results[expected["distinct_model_from_case"]]["record"][
                "pci_identity"
            ]["device_model_id"]
            assert identity["device_model_id"] != other_id, case_id
        if "same_model_as_case" in expected:
            other_id = prior_results[expected["same_model_as_case"]]["record"][
                "pci_identity"
            ]["device_model_id"]
            assert identity["device_model_id"] == other_id, case_id


def _base_register_request(**overrides: Any) -> dict[str, Any]:
    req: dict[str, Any] = {
        "target_collection": "hardware_catalog",
        "operation": "register_pci_identity",
        "pci_vendor_id": "10de",
        "pci_device_id": "0010",
        "evidence": [
            {
                "kind": "pci_id_registry_snapshot",
                "source": "synthetic:pci-ids-example",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "claims": [],
    }
    req.update(overrides)
    return req


def test_fixture_structure_schema_and_documented_st01_cases() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.pci-identifiers.v1"
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["collection"] == COLLECTION == "hardware_catalog"
    assert FIXTURE_DATA["synthetic_only"] is True

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert isinstance(case.get("description"), str) and case["description"]
        assert isinstance(case.get("input"), dict) and case["input"]
        assert isinstance(case.get("expected"), dict) and case["expected"]
        assert case["expected"]["disposition"] in ("accepted", "refused")

    assert SCHEMA_DATA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA_DATA["additionalProperties"] is False
    assert SCHEMA_DATA["properties"]["collection"]["const"] == "hardware_catalog"
    id_props = SCHEMA_DATA["properties"]["pci_identity"]["properties"]
    assert id_props["canonical_identifier"]["pattern"] == CANONICAL_PCI_RE.pattern
    assert id_props["revision_status"]["enum"] == ["evidenced", "unresolved"]
    assert set(id_props["evidence"]["items"]["properties"]["rights"]["enum"]) == VALID_RIGHTS
    assert (
        set(id_props["claims"]["items"]["properties"]["claim_origin"]["enum"])
        == VALID_CLAIM_ORIGINS
    )

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "pci-identifiers.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "pci-identifiers.json" in doc_text
    for idx in range(1, 18):
        assert f"PCI-{idx:03d}" in doc_text, f"PCI-{idx:03d} missing from {DOC_PATH}"
    assert PARENT_TEST_PATH.is_file()


def test_offline_stdlib_only_no_secrets_and_fixture_digest() -> None:
    _assert_no_forbidden_imports(PCI_IDS_PATH)
    _assert_no_forbidden_imports(VALIDATOR_PATH)
    _assert_no_forbidden_imports(Path(__file__))

    for path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PCI_IDS_PATH,
        VALIDATOR_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"

    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert re.fullmatch(r"[0-9a-f]{64}", digest_1)


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_isolated_replay(case: dict[str, Any]) -> None:
    store = PciIdentifierStore()
    result = store.apply(copy.deepcopy(case["input"]))
    _assert_case_result(case, result)

    if case["expected"]["disposition"] == "refused":
        assert store.identities == {}
    elif case["input"].get("operation") == "register_pci_identity":
        assert len(store.identities) == 1


def test_full_fixture_replay_cross_case_model_identity_and_determinism() -> None:
    def _run_all() -> dict[str, dict[str, Any]]:
        store = PciIdentifierStore()
        results: dict[str, dict[str, Any]] = {}
        for case in CASES:
            res = store.apply(copy.deepcopy(case["input"]))
            results[case["case_id"]] = res
            _assert_case_result(case, res, prior_results=results)
        return results

    run_1 = _run_all()
    run_2 = _run_all()
    assert run_1 == run_2

    # Base-only vs subsystem-qualified (same base 10de:0010) must stay distinct models.
    base_id = run_1["PCI-003-REGISTER-BASE-ONLY"]["record"]["pci_identity"]["device_model_id"]
    sub_id = run_1["PCI-004-REGISTER-WITH-SUBSYSTEM"]["record"]["pci_identity"][
        "device_model_id"
    ]
    same_id = run_1["PCI-007-SAME-TUPLE-SAME-IDENTITY"]["record"]["pci_identity"][
        "device_model_id"
    ]
    assert base_id != sub_id
    assert same_id == sub_id

    # Reused device ID 1234 under distinct vendors must stay distinct models.
    reused_a = run_1["PCI-005-REGISTER-REUSED-DEVICE-ID-A"]["record"]["pci_identity"][
        "device_model_id"
    ]
    reused_b = run_1["PCI-006-REGISTER-REUSED-DEVICE-ID-B"]["record"]["pci_identity"][
        "device_model_id"
    ]
    assert reused_a != reused_b


def test_hex_normalization_reversibility_and_edge_cases() -> None:
    assert normalize_hex_field(" 0xA ", "pci_vendor_id") == "000a"
    assert normalize_hex_field("0X00fF", "pci_device_id") == "00ff"
    assert normalize_hex_field("1", "pci_subsystem_device_id") == "0001"
    assert normalize_revision("0X5") == "05"
    assert normalize_revision(" F ") == "0f"

    assert to_canonical_identifier("10de", "0010") == "10de:0010"
    assert (
        to_canonical_identifier("10de", "0010", "1043", "0001")
        == "10de:0010:1043:0001"
    )
    assert from_canonical_identifier("10de:0010") == {
        "pci_vendor_id": "10de",
        "pci_device_id": "0010",
        "pci_subsystem_vendor_id": None,
        "pci_subsystem_device_id": None,
    }
    assert from_canonical_identifier("10de:0010:1043:0001") == {
        "pci_vendor_id": "10de",
        "pci_device_id": "0010",
        "pci_subsystem_vendor_id": "1043",
        "pci_subsystem_device_id": "0001",
    }

    for bad_canonical in ("", "10DE:0010", "10de:0010:1043", "10de:0010:1043:0001:00"):
        with pytest.raises(ValueError, match="^canonical_identifier$"):
            from_canonical_identifier(bad_canonical)

    for bad_hex in ("", "   ", "0x", "0X", "-1", "+1", "12345", "zzzz", 16, None):
        with pytest.raises(ValueError, match="^pci_vendor_id$"):
            normalize_hex_field(bad_hex, "pci_vendor_id")

    for bad_rev in ("", "0x", "123", "zz", -1, None):
        with pytest.raises(ValueError, match="^revision_id$"):
            normalize_revision(bad_rev)

    # Raw evidence preserves distinct spellings for the same normalized identity.
    store = PciIdentifierStore()
    r1 = store.apply(
        _base_register_request(
            pci_vendor_id="0x10DE",
            pci_device_id=" 10 ",
            pci_subsystem_vendor_id="0X1043",
            pci_subsystem_device_id="1",
            revision_id="0x5",
        )
    )
    r2 = store.apply(
        _base_register_request(
            pci_vendor_id="10de",
            pci_device_id="0010",
            pci_subsystem_vendor_id="1043",
            pci_subsystem_device_id="0001",
        )
    )
    assert r1["disposition"] == r2["disposition"] == "accepted"
    id1 = r1["record"]["pci_identity"]
    id2 = r2["record"]["pci_identity"]
    assert id1["device_model_id"] == id2["device_model_id"]
    assert id1["canonical_identifier"] == id2["canonical_identifier"] == "10de:0010:1043:0001"
    assert id1["raw_evidence"] == {
        "pci_vendor_id": "0x10DE",
        "pci_device_id": " 10 ",
        "pci_subsystem_vendor_id": "0X1043",
        "pci_subsystem_device_id": "1",
        "revision_id": "0x5",
    }
    assert id2["raw_evidence"] == {
        "pci_vendor_id": "10de",
        "pci_device_id": "0010",
        "pci_subsystem_vendor_id": "1043",
        "pci_subsystem_device_id": "0001",
    }
    assert id1["revision_status"] == "evidenced" and id1["revision_id"] == "05"
    assert id2["revision_status"] == "unresolved" and id2["revision_id"] is None


def test_distinct_subsystems_never_conflate_models() -> None:
    store = PciIdentifierStore()
    models: set[str] = set()
    variants = (
        (None, None),
        ("1043", "0001"),
        ("1043", "0002"),
        ("1462", "0001"),
    )
    for sub_v, sub_d in variants:
        overrides: dict[str, Any] = {}
        if sub_v is not None:
            overrides["pci_subsystem_vendor_id"] = sub_v
            overrides["pci_subsystem_device_id"] = sub_d
        res = store.apply(_base_register_request(**overrides))
        assert res["disposition"] == "accepted"
        models.add(res["record"]["pci_identity"]["device_model_id"])
    assert len(models) == len(variants)
    assert len(store.identities) == len(variants)


def test_raw_evidence_contradiction_refusals_do_not_mutate_store() -> None:
    store = PciIdentifierStore()
    bad_raw_cases: list[tuple[dict[str, Any], str]] = [
        ({"raw_evidence": {"pci_vendor_id": "10df"}}, "pci_vendor_id"),
        ({"raw_evidence": {"pci_device_id": "0011"}}, "pci_device_id"),
        (
            {
                "pci_subsystem_vendor_id": "1043",
                "pci_subsystem_device_id": "0001",
                "raw_evidence": {"pci_subsystem_vendor_id": "1044"},
            },
            "pci_subsystem_vendor_id",
        ),
        (
            {
                "pci_subsystem_vendor_id": "1043",
                "pci_subsystem_device_id": "0001",
                "raw_evidence": {"pci_subsystem_device_id": "0002"},
            },
            "pci_subsystem_device_id",
        ),
        (
            {"revision_id": "a1", "raw_evidence": {"revision_id": "a2"}},
            "revision_id",
        ),
        ({"raw_evidence": {"revision_id": "a1"}}, "revision_id"),
        ({"raw_evidence": {"pci_vendor_id": "zzzz"}}, "pci_vendor_id"),
        ({"raw_evidence": {"unknown_field": "10de"}}, "unknown_field"),
        ({"raw_evidence": ["10de"]}, "raw_evidence"),
    ]
    for overrides, expected_field in bad_raw_cases:
        res = store.apply(_base_register_request(**overrides))
        assert res == {
            "disposition": "refused",
            "reason": "normalization_contradiction",
            "field": expected_field,
        }
    assert store.identities == {}


def test_decision_5a_rights_and_claims_validation() -> None:
    store = PciIdentifierStore()

    assert store.apply(_base_register_request(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_rights_evidence",
    }
    assert store.apply(_base_register_request(evidence="invalid")) == {
        "disposition": "refused",
        "reason": "missing_rights_evidence",
    }
    assert store.apply(_base_register_request(evidence=["not-a-dict"])) == {
        "disposition": "refused",
        "reason": "invalid_rights_evidence",
    }

    for bad_rights in ("not_cleared", "unknown", "proprietary", None):
        res = store.apply(
            _base_register_request(
                evidence=[
                    {
                        "kind": "registry_snapshot",
                        "source": "synthetic:pci-ids-example",
                        "rights": bad_rights,
                        "terms": "BSD-3-Clause",
                        "retrieved_at": "2026-02-01T00:00:00Z",
                    }
                ]
            )
        )
        assert res == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }

    for blank_terms in (None, "", "   "):
        res = store.apply(
            _base_register_request(
                evidence=[
                    {
                        "kind": "registry_snapshot",
                        "source": "synthetic:pci-ids-example",
                        "rights": "cleared",
                        "terms": blank_terms,
                        "retrieved_at": "2026-02-01T00:00:00Z",
                    }
                ]
            )
        )
        assert res == {
            "disposition": "refused",
            "reason": "cleared_rights_require_terms",
        }

    for bad_ev in (
        {"kind": "", "source": "synthetic:s", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00Z"},
        {"kind": "k", "source": "  ", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00Z"},
        {"kind": "k", "source": "synthetic:s", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00"},
    ):
        assert store.apply(_base_register_request(evidence=[bad_ev])) == {
            "disposition": "refused",
            "reason": "invalid_rights_evidence",
        }

    assert store.apply(_base_register_request(claims="bad")) == {
        "disposition": "refused",
        "reason": "invalid_claims_shape",
    }
    assert store.apply(
        _base_register_request(
            claims=[
                {
                    "claim_id": "clm-bad-origin",
                    "field": "model_name",
                    "value": "Synthetic Example",
                    "claim_origin": "fabricated",
                    "source_id": "synthetic:test",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "invalid_claim_origin"}
    assert store.apply(
        _base_register_request(
            claims=[
                {
                    "claim_id": "clm-bad-ts",
                    "field": "model_name",
                    "value": "Synthetic Example",
                    "claim_origin": "inferred",
                    "source_id": "synthetic:test",
                    "recorded_at": "2026-02-01T00:00:00",
                }
            ]
        )
    ) == {"disposition": "refused", "reason": "invalid_claim_timestamp"}
    assert store.identities == {}

    # Cleared rights with explicit SPDX terms + all three valid claim origins succeed.
    accepted = store.apply(
        _base_register_request(
            evidence=[
                {
                    "kind": "pci_id_registry_snapshot",
                    "source": "synthetic:pci-ids-example",
                    "rights": "cleared",
                    "terms": "BSD-3-Clause",
                    "retrieved_at": "2026-02-01T00:00:00Z",
                }
            ],
            claims=[
                {
                    "claim_id": "clm-sub-example",
                    "field": "model_name",
                    "value": "Synthetic Example GPU",
                    "claim_origin": "submitted",
                    "source_id": "vendor-portal-synthetic",
                    "recorded_at": "2026-02-01T01:00:00Z",
                },
                {
                    "claim_id": "clm-obs-example",
                    "field": "board_hint",
                    "value": "rev-a",
                    "claim_origin": "observed",
                    "source_id": "registry-synthetic",
                    "recorded_at": "2026-02-01T02:00:00Z",
                },
                {
                    "claim_id": "clm-inf-example",
                    "field": "generation_hint",
                    "value": "gen-example",
                    "claim_origin": "inferred",
                    "source_id": "classifier-synthetic",
                    "recorded_at": "2026-02-01T03:00:00Z",
                },
            ],
        )
    )
    assert accepted["disposition"] == "accepted"
    _assert_matches_schema_v1(accepted["record"])
    assert [c["claim_origin"] for c in accepted["record"]["pci_identity"]["claims"]] == [
        "submitted",
        "observed",
        "inferred",
    ]


def test_collection_boundary_missing_fields_and_forbidden_keys_fail_closed() -> None:
    store = PciIdentifierStore()

    for bad_collection in ("user_data", "software_catalog", "", None):
        assert store.apply(_base_register_request(target_collection=bad_collection)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }

    assert store.apply(_base_register_request(operation="delete_pci_identity")) == {
        "disposition": "refused",
        "reason": "unknown_operation",
    }

    # Partial subsystem pairs are refused in both directions.
    assert store.apply(_base_register_request(pci_subsystem_vendor_id="1043")) == {
        "disposition": "refused",
        "reason": "partial_subsystem_pair",
    }
    assert store.apply(_base_register_request(pci_subsystem_device_id="0001")) == {
        "disposition": "refused",
        "reason": "partial_subsystem_pair",
    }

    # Missing or non-string vendor/device IDs are refused.
    for missing in (
        {"pci_vendor_id": None},
        {"pci_device_id": None},
        {"pci_vendor_id": 10},
        {"pci_device_id": 16},
    ):
        assert store.apply(_base_register_request(**missing)) == {
            "disposition": "refused",
            "reason": "missing_pci_identity_fields",
        }

    # All forbidden keys (plus arbitrary *serial* keys) refuse at top level and nested.
    for key in sorted(FORBIDDEN_KEYS | {"chassis_serial_tag"}):
        res = store.apply(_base_register_request(**{key: "SYNTHETIC-TEST-VALUE"}))
        assert res == {
            "disposition": "refused",
            "reason": "forbidden_unit_or_tenant_identifier",
            "forbidden_fields": [key],
        }

    nested_res = store.apply(
        _base_register_request(
            claims=[
                {
                    "claim_id": "clm-nested-forbidden",
                    "field": "note",
                    "value": [{"unit_serial": "SYNTHETIC-NESTED-EXAMPLE"}],
                    "claim_origin": "observed",
                    "source_id": "synthetic:test",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ]
        )
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_unit_or_tenant_identifier",
        "forbidden_fields": ["unit_serial"],
    }

    # Explicit None on a forbidden key does not trigger refusal.
    none_res = store.apply(_base_register_request(serial_number=None))
    assert none_res["disposition"] == "accepted"
