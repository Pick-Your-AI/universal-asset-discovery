"""Offline contract tests for UAD-E10-WP07-T01-ST01 (#737).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/architectures.json`` against the real
software architectures catalog and validator modules at
``schemas/software-catalog/architectures/arch_catalog.py`` and
``schemas/software-catalog/architectures/arch_validator.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, synthetic-only fixture
  hygiene, deterministic SHA-256 fixture digest, and JSON schema conformance
  against ``schemas/software-catalog/architectures/schema.v1.json``.
- Replays all 34 planned ST01/T01 fixture cases (``ARC-001`` through
  ``ARC-034``) under offline socket guards and asserts exact expected
  dispositions, refusal reasons, forbidden fields, normalized canonical IDs,
  ecosystem labels, ABI notes, multi-arch build outcomes, compatibility
  relations, stable ``uuid5`` arch IDs, and claim origins.
- Verifies ecosystem-aware alias resolution (``deb``, ``rpm``, ``oci``,
  ``windows``), Windows ARM emulation report (``arm64ec``), Linux ARM
  variants (``arm64`` vs ``armhf`` staying distinct), multi-arch OCI build
  normalization without fabricating ``universal`` from alias duplicates,
  null/empty -> ``unknown`` (never ``universal``), opaque label non-coercion,
  three-collection boundary isolation, Decision 5A rights-cleared provenance,
  and all documented refusal codes.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

ARCH_DIR = ROOT / "schemas" / "software-catalog" / "architectures"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "architectures.json"
CATALOG_PATH = ARCH_DIR / "arch_catalog.py"
VALIDATOR_PATH = ARCH_DIR / "arch_validator.py"
SCHEMA_PATH = ARCH_DIR / "schema.v1.json"
PARENT_TEST_PATH = ARCH_DIR / "test_software_architectures.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "architectures.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP07-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP07-T01.md"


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


_ARCH_CAT_MOD = _load_module("arch_catalog", CATALOG_PATH)
_ARCH_VAL_MOD = _load_module("uad_e10_wp07_st01_arch_validator", VALIDATOR_PATH)

ARCH_TABLE: dict[str, dict[str, Any]] = _ARCH_CAT_MOD.ARCH_TABLE
ECOSYSTEM_LABELS: dict[str, dict[str, str]] = _ARCH_CAT_MOD.ECOSYSTEM_LABELS
ArchitectureResolution = _ARCH_CAT_MOD.ArchitectureResolution
CompatibilityResult = _ARCH_CAT_MOD.CompatibilityResult
compare_architectures = _ARCH_CAT_MOD.compare_architectures
normalize_architecture = _ARCH_CAT_MOD.normalize_architecture
normalize_build_architectures = _ARCH_CAT_MOD.normalize_build_architectures

ARCH_NAMESPACE: uuid.UUID = _ARCH_VAL_MOD.ARCH_NAMESPACE
COLLECTION: str = _ARCH_VAL_MOD.COLLECTION
CONTRACT_VERSION: str = _ARCH_VAL_MOD.CONTRACT_VERSION
FORBIDDEN_KEYS: set[str] = _ARCH_VAL_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _ARCH_VAL_MOD.FORBIDDEN_KEY_SUBSTRINGS
VALID_CLAIM_ORIGINS: set[str] = _ARCH_VAL_MOD.VALID_CLAIM_ORIGINS
VALID_RIGHTS: set[str] = _ARCH_VAL_MOD.VALID_RIGHTS
ArchitectureCatalogStore = _ARCH_VAL_MOD.ArchitectureCatalogStore
find_forbidden_keys = _ARCH_VAL_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "ARC-001-AMD64-ALIAS-DEB",
    "ARC-002-X86_64-EXACT-RPM",
    "ARC-003-AARCH64-ALIAS",
    "ARC-004-ARM64-EXACT",
    "ARC-005-ARMHF-ARMV7L-DISTINCT",
    "ARC-006-ARMHF-ARMV7H",
    "ARC-007-WINDOWS-ARM-EMULATION",
    "ARC-008-UNIVERSAL2-ALIAS",
    "ARC-009-FAT-ALIAS",
    "ARC-010-NOARCH-ANY",
    "ARC-011-NOARCH-ALL-DEB",
    "ARC-012-RISCV64-EXACT",
    "ARC-013-RISCV64GC-ALIAS",
    "ARC-014-UNMAPPED-LABEL-OPAQUE",
    "ARC-015-NULL-NOT-UNIVERSAL",
    "ARC-016-MULTIARCH-OCI",
    "ARC-017-MULTIARCH-SINGLE",
    "ARC-018-MULTIARCH-ALIAS-DEDUPE",
    "ARC-019-COMPAT-IDENTICAL",
    "ARC-020-COMPAT-ALIAS",
    "ARC-021-COMPAT-UNIVERSAL",
    "ARC-022-COMPAT-NOARCH",
    "ARC-023-COMPAT-DISTINCT",
    "ARC-024-COMPAT-ARMHF-ARM64-DISTINCT",
    "ARC-025-COMPAT-OPAQUE",
    "ARC-026-REGISTER-X86_64",
    "ARC-027-REGISTER-ARM64-ALIAS-SAME",
    "ARC-028-REGISTER-ARMHF-DISTINCT",
    "ARC-029-REGISTER-OPAQUE-REFUSED",
    "ARC-030-SERIAL-INSTALL-REFUSED",
    "ARC-031-NESTED-INSTALL-REFUSED",
    "ARC-032-NOT-CLEARED-REFUSED",
    "ARC-033-CLEARED-WITHOUT-TERMS-REFUSED",
    "ARC-034-CLAIMS-ORIGINS",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_architecture",
        "architecture": "x86_64",
        "evidence": [
            {
                "kind": "architecture_taxonomy_entry",
                "source": "synthetic:arch-taxonomy",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "claims": [],
    }
    op.update(overrides)
    return op


def _apply_offline(store: ArchitectureCatalogStore, operation: dict[str, Any]) -> dict[str, Any]:
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected network socket call")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network create_connection call"),
        ),
    ):
        return store.apply(copy.deepcopy(operation))


def _assert_conforms(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate a value against schemas/software-catalog/architectures/schema.v1.json."""
    types = schema.get("type")
    if types is not None:
        py_types = {
            "object": dict,
            "array": list,
            "string": str,
            "integer": int,
            "boolean": bool,
            "null": type(None),
        }
        allowed = types if isinstance(types, list) else [types]
        matched = False
        for t in allowed:
            if t == "integer" and isinstance(value, bool):
                continue
            if isinstance(value, py_types[t]):
                matched = True
        if not matched:
            return [f"{path}: expected {allowed}, got {type(value).__name__}"]

    errors: list[str] = []
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum {schema['enum']}")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: {value!r} != const {schema['const']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: len({value!r}) < {schema['minLength']}")
        fmt = schema.get("format")
        if fmt == "uuid":
            try:
                parsed = uuid.UUID(value)
                if str(parsed) != value.lower():
                    errors.append(f"{path}: {value!r} not canonical uuid")
            except ValueError:
                errors.append(f"{path}: {value!r} invalid uuid")
        elif fmt == "date-time":
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"{path}: {value!r} invalid date-time")

    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}.{req}: missing")
        if schema.get("additionalProperties") is False:
            allowed_keys = set(schema.get("properties", {}))
            for k in value:
                if k not in allowed_keys:
                    errors.append(f"{path}.{k}: unexpected property")
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                errors.extend(_assert_conforms(value[key], sub, f"{path}.{key}"))

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: len {len(value)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(value):
                errors.extend(_assert_conforms(item, schema["items"], f"{path}[{idx}]"))

    return errors


def _assert_case_outcome(
    case: dict[str, Any],
    result: dict[str, Any],
    results_by_case: dict[str, dict[str, Any]],
) -> None:
    case_id = case["case_id"]
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id

    if expected["disposition"] == "refused":
        assert "record" not in result, case_id
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
        return

    assert result["collection"] == COLLECTION == "software_catalog", case_id
    record = result["record"]
    assert record["contract_version"] == CONTRACT_VERSION == "1.0.0", case_id
    assert record["collection"] == COLLECTION == "software_catalog", case_id
    assert find_forbidden_keys(record) == [], case_id

    if "architecture_resolution" in expected:
        actual = record["architecture_resolution"]
        for key, value in expected["architecture_resolution"].items():
            assert actual[key] == value, f"{case_id}: architecture_resolution.{key}"
        return

    if "build_architectures" in expected:
        actual = record["build_architectures"]
        for key, value in expected["build_architectures"].items():
            assert actual[key] == value, f"{case_id}: build_architectures.{key}"
        return

    if "compatibility" in expected:
        assert record["compatibility"] == expected["compatibility"], case_id
        return

    assert _assert_conforms(record, SCHEMA) == [], case_id
    arch = record["architecture"]
    if "arch_id_set" in expected:
        assert expected["arch_id_set"] is True, case_id
        assert uuid.UUID(arch["arch_id"]), case_id
    if "canonical_id" in expected:
        assert arch["canonical_id"] == expected["canonical_id"], case_id
    if "aliases" in expected:
        assert arch["aliases"] == expected["aliases"], case_id
    if "claim_origins" in expected:
        assert [c["claim_origin"] for c in arch["claims"]] == expected["claim_origins"], case_id
    if "same_arch_as_case" in expected:
        other = results_by_case[expected["same_arch_as_case"]]["record"]["architecture"]
        assert arch["arch_id"] == other["arch_id"], case_id
    if "distinct_arch_from_case" in expected:
        other = results_by_case[expected["distinct_arch_from_case"]]["record"]["architecture"]
        assert arch["arch_id"] != other["arch_id"], case_id


# ---------------------------------------------------------------------------
# 1. Deliverables structure, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_structure_and_unique_test_basename() -> None:
    for path in (
        FIXTURE_PATH,
        CATALOG_PATH,
        VALIDATOR_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_no_network_imports() -> None:
    allowed_non_stdlib = {
        CATALOG_PATH: set(),
        VALIDATOR_PATH: {"arch_catalog"},
    }
    stdlib_names = sys.stdlib_module_names
    for path in (CATALOG_PATH, VALIDATOR_PATH):
        allowed = stdlib_names | allowed_non_stdlib[path]
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"non-stdlib import {alias.name} in {path}"
                    assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in allowed, f"non-stdlib import {node.module} in {path}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {node.module}"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    for path in (FIXTURE_PATH, CATALOG_PATH, VALIDATOR_PATH, SCHEMA_PATH, DOC_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern} in {path}"

    assert FIXTURE["fixture_id"] == "uad.software-architectures.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"
    assert FIXTURE["synthetic_only"] is True

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_1)
    assert digest_1 == digest_2


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"

    arch_props = SCHEMA["properties"]["architecture"]["properties"]
    assert arch_props["canonical_id"]["enum"] == list(ARCH_TABLE.keys())
    assert set(arch_props["evidence"]["items"]["properties"]["rights"]["enum"]) == VALID_RIGHTS
    assert arch_props["evidence"]["minItems"] == 1
    assert (
        set(arch_props["claims"]["items"]["properties"]["claim_origin"]["enum"])
        == VALID_CLAIM_ORIGINS
    )


# ---------------------------------------------------------------------------
# 2. Full ST01 fixture coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_documented_st01_cases() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == 34

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "architectures.json" in doc_text
    assert "architectures.json" in prompt_text

    documented_nums: set[int] = {
        int(num) for num in re.findall(r"ARC-(\d{3})", doc_text)
    }
    for start_s, end_s in re.findall(r"ARC-(\d{3})`?\.\.`?ARC-(\d{3})", doc_text):
        documented_nums.update(range(int(start_s), int(end_s) + 1))

    for case_id in EXPECTED_CASE_IDS:
        num = int(case_id.split("-")[1])
        assert num in documented_nums, f"{case_id} missing from {DOC_PATH}"


def test_fixture_replay_all_cases_offline_with_determinism_and_state_invariants() -> None:
    def _run_sequence() -> dict[str, dict[str, Any]]:
        store = ArchitectureCatalogStore()
        results: dict[str, dict[str, Any]] = {}
        for case in CASES:
            case_id = case["case_id"]
            before = copy.deepcopy(store.architectures)
            res = _apply_offline(store, case["input"])
            _assert_case_outcome(case, res, results)

            if case["expected"]["disposition"] == "refused":
                assert store.architectures == before, f"{case_id}: refused op mutated store"
            elif case["input"].get("operation") == "register_architecture":
                arch_id = res["record"]["architecture"]["arch_id"]
                assert store.architectures[arch_id] == res["record"], case_id
                expected_new = 0 if arch_id in before else 1
                assert len(store.architectures) == len(before) + expected_new, case_id

            results[case_id] = res
        assert len(store.architectures) == 3
        return results

    run_1 = _run_sequence()
    run_2 = _run_sequence()
    assert run_1 == run_2

    accepted = [cid for cid, res in run_1.items() if res["disposition"] == "accepted"]
    refused = [cid for cid, res in run_1.items() if res["disposition"] == "refused"]
    assert len(run_1) == 34
    assert len(accepted) == 29
    assert len(refused) == 5


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    store = ArchitectureCatalogStore()
    results_by_case: dict[str, dict[str, Any]] = {}

    case = CASES_BY_ID[case_id]
    dep_id = case["expected"].get("distinct_arch_from_case") or case["expected"].get("same_arch_as_case")
    if dep_id:
        dep_case = CASES_BY_ID[dep_id]
        results_by_case[dep_id] = _apply_offline(store, dep_case["input"])
        _assert_case_outcome(dep_case, results_by_case[dep_id], results_by_case)

    before = copy.deepcopy(store.architectures)
    res = _apply_offline(store, case["input"])
    _assert_case_outcome(case, res, results_by_case)
    if case["expected"]["disposition"] == "refused":
        assert store.architectures == before


# ---------------------------------------------------------------------------
# 3. Ecosystem aliases, Windows ARM emulation, arm64 vs armhf, null & opaque
# ---------------------------------------------------------------------------


def test_ecosystem_aliases_windows_arm_emulation_and_arm64_vs_armhf() -> None:
    store = ArchitectureCatalogStore()

    # Ecosystem-native labels resolve cleanly without mutating canonical_id.
    ecosystem_cases = (
        ("amd64", "deb", "x86_64", "alias", "amd64", "x86", 64),
        ("x86_64", "deb", "x86_64", "exact", "amd64", "x86", 64),
        ("x86_64", "rpm", "x86_64", "exact", "x86_64", "x86", 64),
        ("amd64", "oci", "x86_64", "alias", "amd64", "x86", 64),
        ("x64", None, "x86_64", "alias", "x86_64", "x86", 64),
        ("i386", "deb", "x86_32", "alias", "i386", "x86", 32),
        ("i686", "rpm", "x86_32", "alias", "i686", "x86", 32),
        ("aarch64", "rpm", "arm64", "alias", "aarch64", "arm", 64),
        ("arm64", "oci", "arm64", "exact", "arm64", "arm", 64),
        ("armv7l", "rpm", "armhf", "alias", "armv7hl", "arm", 32),
        ("armv7h", "deb", "armhf", "alias", "armhf", "arm", 32),
        ("armhf", None, "armhf", "exact", "armhf", "arm", 32),
        ("rv64gc", None, "riscv64", "alias", "riscv64", "riscv", 64),
        ("powerpc64le", None, "ppc64le", "alias", "ppc64le", "powerpc", 64),
        ("s390x", "deb", "s390x", "exact", "s390x", "s390x", 64),
    )
    for raw, eco, canon, res_kind, eco_label, family, bits in ecosystem_cases:
        out = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "normalize_architecture",
                "architecture": raw,
                "ecosystem": eco,
            },
        )
        assert out["disposition"] == "accepted"
        ar = out["record"]["architecture_resolution"]
        assert ar == {
            "canonical_id": canon,
            "resolution": res_kind,
            "family": family,
            "bits": bits,
            "ecosystem": eco,
            "ecosystem_label": eco_label,
            "abi_notes": [],
            "raw": raw,
        }

    # Windows ARM emulation report carries its explicit ABI note while normalizing to arm64.
    win_arm = normalize_architecture("  ARM64EC ", ecosystem="windows")
    assert win_arm == ArchitectureResolution(
        canonical_id="arm64",
        resolution="alias",
        family="arm",
        bits=64,
        ecosystem="windows",
        ecosystem_label="arm64",
        abi_notes=("windows_arm_emulation_compatible",),
        raw="  ARM64EC ",
    )

    # arm64 (64-bit) and armhf (32-bit) stay distinct across normalization and compatibility.
    for variant64 in ("arm64", "aarch64", "arm64ec"):
        for variant32 in ("armhf", "armv7l", "armv7h", "arm32", "arm"):
            r64 = normalize_architecture(variant64)
            r32 = normalize_architecture(variant32)
            assert r64.canonical_id == "arm64" and r64.bits == 64
            assert r32.canonical_id == "armhf" and r32.bits == 32
            assert r64.canonical_id != r32.canonical_id
            assert compare_architectures(variant64, variant32) == CompatibilityResult(
                False, "distinct"
            )


def test_null_empty_universal_noarch_and_opaque_invariants() -> None:
    store = ArchitectureCatalogStore()

    # Absent, empty, whitespace-only, and non-string inputs are unknown — never universal.
    for bad_raw in (None, "", "   \t\n", 42, ["arm64"], {"arch": "amd64"}):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "normalize_architecture",
                "architecture": bad_raw,
            },
        )
        ar = res["record"]["architecture_resolution"]
        assert ar["canonical_id"] == "unknown"
        assert ar["canonical_id"] != "universal"
        assert ar["resolution"] == "unknown"
        assert ar["family"] is None
        assert ar["bits"] is None
        assert ar["ecosystem_label"] == "unknown"

    # Explicit universal / noarch labels.
    for raw, canon in (
        ("universal", "universal"),
        ("universal2", "universal"),
        ("fat", "universal"),
        ("multiarch", "universal"),
        ("multi-arch", "universal"),
        ("noarch", "noarch"),
        ("any", "noarch"),
        ("all", "noarch"),
        ("none", "noarch"),
    ):
        r = normalize_architecture(raw)
        assert r.canonical_id == canon
        assert r.family is None
        assert r.bits is None

    # Unmapped labels stay opaque with raw preserved; never coerced.
    for unmapped in ("mipsel", "sparc64", "Custom-ABI-v2"):
        r = normalize_architecture(unmapped, ecosystem="deb")
        assert r.canonical_id == "opaque"
        assert r.resolution == "opaque"
        assert r.family is None
        assert r.bits is None
        assert r.ecosystem == "deb"
        assert r.ecosystem_label == unmapped.lower()
        assert r.raw == unmapped


# ---------------------------------------------------------------------------
# 4. Multi-arch OCI build normalization & compatibility matrix
# ---------------------------------------------------------------------------


def test_multi_arch_build_normalization_and_compatibility_matrix() -> None:
    store = ArchitectureCatalogStore()

    # Non-list, empty list, or all-unknown members yield unknown (never universal).
    for empty_members in (None, "amd64", [], [None, "", "  "]):
        res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "normalize_build_architectures",
                "ecosystem": "oci",
                "members": empty_members,
            },
        )
        ba = res["record"]["build_architectures"]
        assert ba["canonical_id"] == "unknown"
        assert ba["resolution"] == "unknown"
        assert ba["member_archs"] == []

    # Mixed concrete + opaque members resolve to universal excluding opaque from member_archs.
    mixed = normalize_build_architectures(["amd64", "arm64", "mipsel"], ecosystem="oci")
    assert mixed == {
        "canonical_id": "universal",
        "resolution": "universal",
        "member_count": 3,
        "member_archs": [
            {"canonical_id": "x86_64", "resolution": "alias", "raw": "amd64"},
            {"canonical_id": "arm64", "resolution": "exact", "raw": "arm64"},
        ],
        "raw_members": ["amd64", "arm64", "mipsel"],
    }

    # Compatibility matrix across all relation states.
    compat_matrix = (
        ("x86_64", "x86_64", True, "identical"),
        ("amd64", "x64", True, "alias"),
        ("arm64", "universal", True, "universal_contains"),
        ("universal2", "riscv64", True, "universal_contains"),
        ("armhf", "all", True, "noarch"),
        ("any", "ppc64le", True, "noarch"),
        ("x86_64", "x86_32", False, "distinct"),
        ("arm64", "armv7l", False, "distinct"),
        ("mipsel", "mipsel", False, "opaque"),
        ("mipsel", "x86_64", False, "opaque"),
        (None, "universal", False, "unknown"),
        ("", "noarch", False, "unknown"),
    )
    for left, right, expected_ok, expected_rel in compat_matrix:
        out = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "compare_architectures",
                "left": left,
                "right": right,
            },
        )
        assert out["record"]["compatibility"] == {
            "compatible": expected_ok,
            "relation": expected_rel,
        }, (left, right)


# ---------------------------------------------------------------------------
# 5. Collection boundary, Decision 5A rights, claims & all refusal codes
# ---------------------------------------------------------------------------


def test_refusal_reasons_rights_gate_and_identity_determinism() -> None:
    store = ArchitectureCatalogStore()

    # Collection boundary & unknown operation.
    for target in ("user_data", "hardware_catalog", "other_collection"):
        assert _apply_offline(store, _make_register_op(target_collection=target)) == {
            "disposition": "refused",
            "reason": "forbidden_target_collection",
        }
    assert _apply_offline(
        store, {"target_collection": "software_catalog", "operation": "record_installation"}
    ) == {"disposition": "refused", "reason": "unknown_operation"}

    # All FORBIDDEN_KEYS and substring triggers (serial / install), top-level & nested; None allowed.
    for key in sorted(FORBIDDEN_KEYS):
        res = _apply_offline(store, _make_register_op(**{key: "synthetic-forbidden-value"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    for nested_key in ("unit_serial_tag", "custom_install_path"):
        res = _apply_offline(
            store,
            _make_register_op(
                claims=[
                    {
                        "claim_id": "clm-nest",
                        "field": "note",
                        "value": {"inner": {nested_key: "synthetic-val"}},
                        "claim_origin": "observed",
                        "source_id": "synthetic:src",
                        "recorded_at": "2026-02-01T00:00:00Z",
                    }
                ]
            ),
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_installation_or_tenant_data"
        assert nested_key in res["forbidden_fields"]

    assert _apply_offline(store, _make_register_op(device_id=None))["disposition"] == "accepted"

    # Non-canonical architecture registration refused.
    for bad_arch in ("mipsel", "", None):
        assert _apply_offline(store, _make_register_op(architecture=bad_arch)) == {
            "disposition": "refused",
            "reason": "non_canonical_architecture",
        }

    # Evidence & Decision 5A rights gates.
    assert _apply_offline(store, _make_register_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_rights_evidence",
    }
    assert _apply_offline(store, _make_register_op(evidence="bad")) == {
        "disposition": "refused",
        "reason": "missing_rights_evidence",
    }
    for bad_rights in ("not_cleared", "unknown", None):
        ev = _make_register_op()["evidence"][0]
        ev["rights"] = bad_rights
        assert _apply_offline(store, _make_register_op(evidence=[ev])) == {
            "disposition": "refused",
            "reason": "unapproved_source_bytes_or_license",
        }
    for empty_terms in (None, "", "   "):
        ev = {
            "kind": "architecture_taxonomy_entry",
            "source": "synthetic:arch-taxonomy",
            "rights": "cleared",
            "terms": empty_terms,
            "retrieved_at": "2026-02-01T00:00:00Z",
        }
        assert _apply_offline(store, _make_register_op(evidence=[ev])) == {
            "disposition": "refused",
            "reason": "cleared_rights_require_terms",
        }
    for bad_ev in (
        ["not-a-dict"],
        [{"kind": "", "source": "synthetic:s", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00Z"}],
        [{"kind": "k", "source": "   ", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01T00:00:00Z"}],
        [{"kind": "k", "source": "synthetic:s", "rights": "synthetic", "terms": None, "retrieved_at": "2026-02-01"}],
    ):
        assert _apply_offline(store, _make_register_op(evidence=bad_ev)) == {
            "disposition": "refused",
            "reason": "invalid_rights_evidence",
        }

    # Cleared rights with explicit terms are accepted.
    cleared_ok = _apply_offline(
        store,
        _make_register_op(
            architecture="amd64",
            evidence=[
                {
                    "kind": "architecture_taxonomy_entry",
                    "source": "synthetic:cleared-catalog",
                    "rights": "cleared",
                    "terms": "Apache-2.0 synthetic test clearance",
                    "retrieved_at": "2026-02-01T00:00:00Z",
                }
            ],
        ),
    )
    assert cleared_ok["disposition"] == "accepted"
    assert cleared_ok["record"]["architecture"]["arch_id"] == str(
        uuid.uuid5(ARCH_NAMESPACE, "x86_64")
    )

    # Claims validation & inferred origin acceptance.
    assert _apply_offline(store, _make_register_op(claims="bad")) == {
        "disposition": "refused",
        "reason": "invalid_claims_shape",
    }
    assert _apply_offline(
        store,
        _make_register_op(
            claims=[
                {
                    "field": "abi_note",
                    "value": "heuristic",
                    "claim_origin": "guessed",
                    "source_id": "synthetic:src",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ]
        ),
    ) == {"disposition": "refused", "reason": "invalid_claim_origin"}
    assert _apply_offline(
        store,
        _make_register_op(
            claims=[
                {
                    "field": "abi_note",
                    "value": "heuristic",
                    "claim_origin": "inferred",
                    "source_id": "synthetic:src",
                    "recorded_at": "2026-02-01",
                }
            ]
        ),
    ) == {"disposition": "refused", "reason": "invalid_claim_timestamp"}

    inferred_ok = _apply_offline(
        store,
        _make_register_op(
            architecture="arm64",
            claims=[
                {
                    "field": "abi_note",
                    "value": "inferred synthetic note",
                    "claim_origin": "inferred",
                    "source_id": "synthetic:heuristic",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ],
        ),
    )
    assert inferred_ok["disposition"] == "accepted"
    assert inferred_ok["record"]["architecture"]["claims"][0]["claim_id"] == "claim-1"
    assert inferred_ok["record"]["architecture"]["claims"][0]["claim_origin"] == "inferred"
