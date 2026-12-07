"""Offline contract tests for UAD-E10-WP17-T01-ST01 (#747).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/version-matching.json`` against the real
software version matching module at
``packages/uad_software_version_matching/software_version_matching.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, zero Python files under the pointer directory
  ``packages/software-matching/version-matching/``, stdlib-only offline imports,
  zero real secrets, and deterministic SHA-256 fixture digest.
- Replays all 15 planned fixture cases (``VM-001`` through ``VM-015``) under
  mocked offline socket, subprocess, and file-open guards, checking exact
  dispositions, refusal reasons, forbidden fields, match outcomes, methods,
  candidate builds, explanations, and read-only catalog preservation.
- Verifies ST01 invariants and edge cases against ``SoftwareVersionMatcher``
  and ``find_forbidden_keys``:
  * A matched version never implies an edition, build, or architecture absent
    explicit build identity or bundled OEM build metadata.
  * Two builds at one upstream version keep ``build_id`` null and list sorted
    ``candidate_builds``.
  * Bundled OEM build text (``raw + "-" + build_metadata``) resolves the
    matching build deterministically.
  * Partial strings (truncated display versions, missing Debian epochs) stay
    ``variant_unspecified`` without matching evidence and enrich only with
    ``truncated_display`` / ``epoch_omission`` evidence.
  * Opaque ecosystems (``brew``, ``macos_bundle``) compare by exact raw
    equality only and return ``unmatched_opaque`` otherwise; unparseable or
    unknown versions never coerce or invent catalog entries.
  * ``software_catalog`` collection boundary and deep recursive refusal of
    installation, device, serial, and tenant keys at any depth.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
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
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

PKG_DIR = ROOT / "packages" / "uad_software_version_matching"
POINTER_DIR = ROOT / "packages" / "software-matching" / "version-matching"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "version-matching.json"
MODULE_PATH = PKG_DIR / "software_version_matching.py"
PKG_INIT_PATH = PKG_DIR / "__init__.py"
PKG_README_PATH = PKG_DIR / "README.md"
POINTER_README_PATH = POINTER_DIR / "README.md"
PARENT_TEST_PATH = PKG_DIR / "tests" / "test_software_version_matching.py"
VERSIONS_MODULE_PATH = ROOT / "schemas" / "software-catalog" / "package-identifiers" / "versions.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "version-matching.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP17-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP17-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
MODEL_CONTRACT_PATH = (
    ROOT / "schemas" / "software-catalog" / "universal-software-catalog-model" / "contract.json"
)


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


_VM_MOD = _load_module("uad_e10_wp17_st01_version_matching", MODULE_PATH)
_VER_MOD = _load_module("uad_e10_wp17_st01_versions", VERSIONS_MODULE_PATH)

COLLECTION: str = _VM_MOD.COLLECTION
CONTRACT_VERSION: str = _VM_MOD.CONTRACT_VERSION
EVIDENCE_KINDS: set[str] = _VM_MOD.EVIDENCE_KINDS
FORBIDDEN_KEYS: set[str] = _VM_MOD.FORBIDDEN_KEYS
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _VM_MOD.FORBIDDEN_KEY_SUBSTRINGS
MATCH_REVISION: str = _VM_MOD.MATCH_REVISION
SoftwareVersionMatcher = _VM_MOD.SoftwareVersionMatcher
find_forbidden_keys = _VM_MOD.find_forbidden_keys

OPAQUE_ECOSYSTEMS: set[str] = _VER_MOD.OPAQUE_ECOSYSTEMS
VALID_ECOSYSTEMS: set[str] = _VER_MOD.VALID_ECOSYSTEMS

EXPECTED_FIXTURE_SHA256 = "a6f42bb491e56ae751d12e7503cce54625f38d79b847d4bde9cabaeea925ac2f"

EXPECTED_CASE_IDS = (
    "VM-001-EXACT-VERSION-MATCH",
    "VM-002-TWO-BUILDS-ONE-VERSION",
    "VM-003-BUILD-NAMED-EXACT",
    "VM-004-BUNDLED-OEM-BUILD-TEXT",
    "VM-005-TRUNCATED-DISPLAY-NO-EVIDENCE",
    "VM-006-TRUNCATED-DISPLAY-WITH-EVIDENCE",
    "VM-007-MISSING-EPOCH-NO-EVIDENCE",
    "VM-008-MISSING-EPOCH-WITH-EVIDENCE",
    "VM-009-OPAQUE-NEVER-COERCED",
    "VM-010-UNPARSEABLE-NEVER-COERCED",
    "VM-011-UNMATCHED-NO-INVENTION",
    "VM-012-INSTALL-KEYS-REFUSED",
    "VM-013-WRONG-COLLECTION-REFUSED",
    "VM-014-UNKNOWN-OPERATION-REFUSED",
    "VM-015-DETERMINISM",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "subprocess", "ftplib", "ssl", "smtplib"}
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

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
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
    }
)

MATCH_KEYS = frozenset(
    {
        "outcome",
        "version_id",
        "build_id",
        "candidate_builds",
        "method",
        "match_revision",
        "explanation",
    }
)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _apply_offline(matcher: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke SoftwareVersionMatcher.apply with network, subprocess, and file open blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        return matcher.apply(operation)


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    """Replay one fixture case from start to finish against a fresh matcher offline."""
    matcher = SoftwareVersionMatcher()
    results: list[dict[str, Any]] = []
    for op in case["ops"]:
        results.append(_apply_offline(matcher, copy.deepcopy(op)))
    return matcher, results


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


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    return imported


def _register_version_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_version",
        "version_id": "ver-synth-example",
        "product_id": "prod-synth-example",
        "raw_version": "1.0.0",
        "ecosystem": "semver",
    }
    op.update(overrides)
    return op


def _register_build_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_build",
        "build_id": "build-synth-example",
        "version_id": "ver-synth-example",
        "architecture": "x86_64",
    }
    op.update(overrides)
    return op


def _resolve_op(**overrides: Any) -> dict[str, Any]:
    observation: dict[str, Any] = {
        "observed_version": "1.0.0",
        "ecosystem": "semver",
    }
    if "observation" in overrides:
        observation = overrides.pop("observation")
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "resolve_version",
        "observation": observation,
    }
    op.update(overrides)
    return op


def _assert_case_expectations(case: dict[str, Any], results: list[dict[str, Any]]) -> None:
    """Assert exact disposition, reason, record/match shape, and invariants for every op."""
    case_id = case["name"]
    assert len(results) == len(case["ops"]) == len(case["expects"]), case_id

    explanations: list[str | None] = []
    for pos, (op, expect, result) in enumerate(zip(case["ops"], case["expects"], results)):
        ctx = f"{case_id} op[{pos}]"
        assert result["disposition"] == expect["disposition"], ctx
        assert result["reason"] == expect.get("reason", "ok"), ctx

        if expect["disposition"] == "refused":
            assert "match" not in result, ctx
            assert "version" not in result, ctx
            assert "build" not in result, ctx
            if expect["reason"] == "forbidden_installation_or_tenant_data":
                assert isinstance(result.get("forbidden_fields"), list), ctx
                assert result["forbidden_fields"], ctx
            explanations.append(None)
            continue

        assert result["disposition"] == "accepted", ctx
        assert result["reason"] == "ok", ctx

        op_type = op.get("operation", "resolve_version")
        if op_type == "register_version":
            assert set(result.keys()) == {"disposition", "reason", "version"}, ctx
            assert result["version"] == {
                "version_id": op["version_id"],
                "product_id": op["product_id"],
                "raw_version": op["raw_version"],
                "ecosystem": op["ecosystem"],
            }, ctx
            explanations.append(None)
        elif op_type == "register_build":
            assert set(result.keys()) == {"disposition", "reason", "build"}, ctx
            assert result["build"] == {
                "build_id": op["build_id"],
                "version_id": op["version_id"],
                "architecture": op["architecture"],
                "build_metadata": op.get("build_metadata"),
            }, ctx
            explanations.append(None)
        elif op_type == "resolve_version":
            assert set(result.keys()) == {"disposition", "reason", "match"}, ctx
            match = result["match"]
            assert set(match.keys()) == MATCH_KEYS, ctx
            assert "edition" not in match, ctx
            assert match["match_revision"] == MATCH_REVISION, ctx
            assert isinstance(match["explanation"], str) and match["explanation"], ctx
            assert isinstance(match["candidate_builds"], list), ctx
            assert match["candidate_builds"] == sorted(match["candidate_builds"]), ctx

            for key in ("outcome", "version_id", "build_id", "candidate_builds", "method"):
                if key in expect:
                    assert match[key] == expect[key], f"{ctx} field={key}"
            if "same_explanation_as" in expect:
                ref_idx = expect["same_explanation_as"]
                assert explanations[ref_idx] is not None, ctx
                assert match["explanation"] == explanations[ref_idx], ctx
            explanations.append(match["explanation"])
        else:
            raise AssertionError(f"unexpected accepted operation {op_type!r} in {ctx}")


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PKG_INIT_PATH,
        PKG_README_PATH,
        POINTER_README_PATH,
        PARENT_TEST_PATH,
        VERSIONS_MODULE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
        MODEL_CONTRACT_PATH,
    ):
        assert required_path.is_file(), f"missing expected file: {required_path}"

    assert list(POINTER_DIR.rglob("*.py")) == [], (
        f"unexpected Python file under pointer dir {POINTER_DIR}"
    )

    this_file = Path(__file__).resolve()
    matches = [p for p in ROOT.rglob(this_file.name) if ".git" not in p.parts]
    assert matches == [this_file], f"basename {this_file.name} is not globally unique: {matches}"

    for guarded_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if guarded_dir.is_dir():
            assert list(guarded_dir.rglob("__init__.py")) == [], (
                f"unexpected __init__.py under {guarded_dir}"
            )


def test_offline_stdlib_only_imports_and_no_secrets_in_deliverables() -> None:
    for py_path in (MODULE_PATH, VERSIONS_MODULE_PATH):
        mod_imports = _imported_top_level_modules(py_path)
        assert mod_imports.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline imports in {py_path}: {mod_imports & FORBIDDEN_OFFLINE_IMPORTS}"
        )

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert (test_imports - {"socket", "subprocess"}).isdisjoint(FORBIDDEN_OFFLINE_IMPORTS)

    for text_path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, Path(__file__).resolve()):
        raw = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(raw) is None, f"secret-like pattern matched in {text_path}"

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    walked_keys = _walk_keys(FIXTURE)
    assert walked_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"unexpected credential keys in fixture: {walked_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_fixture_metadata_digest_docs_and_replay_determinism() -> None:
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["fixture_id"] == "uad.software-version-matching.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"

    actual_ids = tuple(case["name"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(actual_ids) == len(set(actual_ids)) == 15

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    model_contract = json.loads(MODEL_CONTRACT_PATH.read_text(encoding="utf-8"))

    assert "version-matching.json" in prompt_text
    assert "version-matching.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        short_id = "-".join(case_id.split("-")[:2])
        assert short_id in doc_text, f"{short_id} missing from {DOC_PATH}"
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    assert set(FORBIDDEN_KEY_SUBSTRINGS) == set(model_contract["forbidden_substrings"])
    for key in (
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "installation_id",
        "hostname",
        "raw_value",
        "raw_payload",
    ):
        assert key in FORBIDDEN_KEYS
        assert key in model_contract["forbidden_fields"]

    # Determinism across independent replays of every case
    for case in CASES:
        m1, r1 = _replay_case(case)
        m2, r2 = _replay_case(case)
        assert r1 == r2, case["name"]
        assert m1.versions == m2.versions, case["name"]
        assert m1.builds == m2.builds, case["name"]


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_fixture_case_replay_exact_expectations(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    matcher, results = _replay_case(case)
    _assert_case_expectations(case, results)

    # Verify read-only matching and refused operations never mutate catalog state
    expected_versions = sum(
        1
        for op, res in zip(case["ops"], results)
        if op.get("operation") == "register_version" and res["disposition"] == "accepted"
    )
    expected_builds = sum(
        1
        for op, res in zip(case["ops"], results)
        if op.get("operation") == "register_build" and res["disposition"] == "accepted"
    )
    assert len(matcher.versions) == expected_versions, case_id
    assert len(matcher.builds) == expected_builds, case_id


def test_vm012_exact_forbidden_fields_and_non_mutation() -> None:
    case = CASES_BY_ID["VM-012-INSTALL-KEYS-REFUSED"]
    matcher, results = _replay_case(case)
    assert results == [
        {
            "disposition": "refused",
            "reason": "forbidden_installation_or_tenant_data",
            "forbidden_fields": ["device_id", "installed_at"],
        }
    ]
    assert matcher.versions == {}
    assert matcher.builds == {}


# ------------------------------------------------------------------ ST01 invariants


def test_matched_version_never_implies_build_edition_or_architecture() -> None:
    matcher = SoftwareVersionMatcher()
    assert _apply_offline(matcher, _register_version_op(raw_version="2.4.0"))["disposition"] == "accepted"
    assert (
        _apply_offline(
            matcher,
            _register_build_op(build_id="build-synth-z", architecture="x86_64"),
        )["disposition"]
        == "accepted"
    )
    assert (
        _apply_offline(
            matcher,
            _register_build_op(build_id="build-synth-a", architecture="arm64"),
        )["disposition"]
        == "accepted"
    )

    # Without build_id or bundled build_metadata, build_id stays null and candidates are sorted
    res = _apply_offline(
        matcher, _resolve_op(observation={"observed_version": "2.4.0", "ecosystem": "semver"})
    )
    assert res == {
        "disposition": "accepted",
        "reason": "ok",
        "match": {
            "outcome": "matched",
            "version_id": "ver-synth-example",
            "build_id": None,
            "candidate_builds": ["build-synth-a", "build-synth-z"],
            "method": "exact_raw",
            "match_revision": MATCH_REVISION,
            "explanation": "exact_raw:2.4.0",
        },
    }
    assert "edition" not in res["match"]
    assert "architecture" not in res["match"]

    # Naming a valid build for that version resolves it
    named = _apply_offline(
        matcher,
        _resolve_op(
            observation={
                "observed_version": "2.4.0",
                "ecosystem": "semver",
                "build_id": "build-synth-a",
            }
        ),
    )
    assert named["match"]["build_id"] == "build-synth-a"
    assert named["match"]["candidate_builds"] == ["build-synth-a", "build-synth-z"]

    # Naming an unknown build or a build belonging to a different version never resolves it
    assert _apply_offline(matcher, _register_version_op(version_id="ver-synth-other", raw_version="3.0.0"))["disposition"] == "accepted"
    assert (
        _apply_offline(
            matcher,
            _register_build_op(
                build_id="build-synth-other",
                version_id="ver-synth-other",
                architecture="x86_64",
            ),
        )["disposition"]
        == "accepted"
    )
    for bad_build_id in ("build-synth-nonexistent", "build-synth-other"):
        res_bad = _apply_offline(
            matcher,
            _resolve_op(
                observation={
                    "observed_version": "2.4.0",
                    "ecosystem": "semver",
                    "build_id": bad_build_id,
                }
            ),
        )
        assert res_bad["match"]["version_id"] == "ver-synth-example"
        assert res_bad["match"]["build_id"] is None


def test_bundled_oem_build_text_resolution_and_non_coercion() -> None:
    matcher = SoftwareVersionMatcher()
    _apply_offline(matcher, _register_version_op(raw_version="4.1.0"))
    _apply_offline(
        matcher,
        _register_build_op(
            build_id="build-synth-oem-1",
            architecture="x86_64",
            build_metadata="OEM-SYNTH-b12",
        ),
    )
    _apply_offline(
        matcher,
        _register_build_op(
            build_id="build-synth-plain",
            architecture="arm64",
            build_metadata=None,
        ),
    )

    matched = _apply_offline(
        matcher,
        _resolve_op(observation={"observed_version": "4.1.0-OEM-SYNTH-b12", "ecosystem": "semver"}),
    )
    assert matched["match"] == {
        "outcome": "matched",
        "version_id": "ver-synth-example",
        "build_id": "build-synth-oem-1",
        "candidate_builds": ["build-synth-oem-1", "build-synth-plain"],
        "method": "bundled_build_metadata",
        "match_revision": MATCH_REVISION,
        "explanation": "bundled_build_metadata:build-synth-oem-1",
    }

    # Unmatched OEM suffix or trailing dash without metadata must never fabricate a build match
    for obs in ("4.1.0-OEM-OTHER", "4.1.0-"):
        miss = _apply_offline(
            matcher,
            _resolve_op(observation={"observed_version": obs, "ecosystem": "semver"}),
        )
        assert miss["match"]["outcome"] == "unmatched"
        assert miss["match"]["version_id"] is None
        assert miss["match"]["build_id"] is None


def test_partial_strings_require_matching_evidence_kind() -> None:
    matcher = SoftwareVersionMatcher()
    _apply_offline(
        matcher,
        _register_version_op(version_id="ver-synth-semi", raw_version="5.2.9", ecosystem="semver"),
    )
    _apply_offline(
        matcher,
        _register_version_op(version_id="ver-synth-deb", raw_version="2:6.4.0-1", ecosystem="deb"),
    )

    # Truncated display without evidence or with wrong evidence kind stays variant_unspecified
    for ev in (
        [],
        [{"kind": "epoch_omission", "source_id": "synthetic:wrong-kind", "recorded_at": "2026-01-05T00:00:00Z"}],
    ):
        res = _apply_offline(
            matcher,
            _resolve_op(
                observation={"observed_version": "5.2", "ecosystem": "semver", "evidence": ev}
            ),
        )
        assert res["match"]["outcome"] == "variant_unspecified"
        assert res["match"]["version_id"] is None
        assert res["match"]["method"] == "partial_requires_evidence"

    # Matching truncated_display evidence enriches deterministically
    res_trunc = _apply_offline(
        matcher,
        _resolve_op(
            observation={
                "observed_version": "5.2",
                "ecosystem": "semver",
                "evidence": [
                    {
                        "kind": "truncated_display",
                        "source_id": "synthetic:display-evidence",
                        "recorded_at": "2026-01-05T00:00:00Z",
                    }
                ],
            }
        ),
    )
    assert res_trunc["match"]["outcome"] == "matched"
    assert res_trunc["match"]["version_id"] == "ver-synth-semi"
    assert res_trunc["match"]["build_id"] is None
    assert res_trunc["match"]["method"] == "enriched_truncated_display"

    # Missing Debian epoch without evidence or with wrong evidence kind stays variant_unspecified
    for ev in (
        [],
        [{"kind": "truncated_display", "source_id": "synthetic:wrong-kind", "recorded_at": "2026-01-05T00:00:00Z"}],
    ):
        res = _apply_offline(
            matcher,
            _resolve_op(
                observation={"observed_version": "6.4.0-1", "ecosystem": "deb", "evidence": ev}
            ),
        )
        assert res["match"]["outcome"] == "variant_unspecified"
        assert res["match"]["version_id"] is None
        assert res["match"]["method"] == "partial_requires_evidence"

    # Matching epoch_omission evidence enriches deterministically
    res_epoch = _apply_offline(
        matcher,
        _resolve_op(
            observation={
                "observed_version": "6.4.0-1",
                "ecosystem": "deb",
                "evidence": [
                    {
                        "kind": "epoch_omission",
                        "source_id": "synthetic:manifest-evidence",
                        "recorded_at": "2026-01-05T00:00:00Z",
                    }
                ],
            }
        ),
    )
    assert res_epoch["match"]["outcome"] == "matched"
    assert res_epoch["match"]["version_id"] == "ver-synth-deb"
    assert res_epoch["match"]["build_id"] is None
    assert res_epoch["match"]["method"] == "enriched_epoch_omission"


def test_opaque_ecosystems_ecosystem_isolation_and_product_filter() -> None:
    matcher = SoftwareVersionMatcher()
    for eco in sorted(OPAQUE_ECOSYSTEMS):
        _apply_offline(
            matcher,
            _register_version_op(
                version_id=f"ver-synth-{eco}",
                product_id=f"prod-synth-{eco}",
                raw_version="10.1.2-opaque",
                ecosystem=eco,
            ),
        )
        _apply_offline(
            matcher,
            _register_build_op(
                build_id=f"build-synth-{eco}",
                version_id=f"ver-synth-{eco}",
                architecture="arm64",
                build_metadata="OEM-IGNORED",
            ),
        )
        exact = _apply_offline(
            matcher,
            _resolve_op(
                observation={"observed_version": "10.1.2-opaque", "ecosystem": eco}
            ),
        )
        assert exact["match"]["outcome"] == "matched"
        assert exact["match"]["version_id"] == f"ver-synth-{eco}"
        assert exact["match"]["build_id"] is None

        # Non-exact strings in opaque ecosystems NEVER coerce or enrich even with evidence/metadata
        for obs in ("10.1", "10.1.2-opaque-OEM-IGNORED", "10.1.2-other"):
            miss = _apply_offline(
                matcher,
                _resolve_op(
                    observation={
                        "observed_version": obs,
                        "ecosystem": eco,
                        "evidence": [
                            {
                                "kind": "truncated_display",
                                "source_id": "synthetic:opaque-test",
                                "recorded_at": "2026-01-05T00:00:00Z",
                            }
                        ],
                    }
                ),
            )
            assert miss["match"]["outcome"] == "unmatched_opaque"
            assert miss["match"]["version_id"] is None
            assert miss["match"]["method"] == "opaque_no_coercion"

    # Cross-ecosystem isolation and optional observation.product_id filtering
    _apply_offline(
        matcher,
        _register_version_op(
            version_id="ver-synth-p1", product_id="prod-synth-1", raw_version="1.0.0", ecosystem="deb"
        ),
    )
    _apply_offline(
        matcher,
        _register_version_op(
            version_id="ver-synth-p2", product_id="prod-synth-2", raw_version="1.0.0", ecosystem="deb"
        ),
    )

    wrong_eco = _apply_offline(
        matcher,
        _resolve_op(observation={"observed_version": "1.0.0", "ecosystem": "rpm"}),
    )
    assert wrong_eco["match"]["outcome"] == "unmatched"
    assert wrong_eco["match"]["version_id"] is None

    filtered = _apply_offline(
        matcher,
        _resolve_op(
            observation={
                "observed_version": "1.0.0",
                "ecosystem": "deb",
                "product_id": "prod-synth-2",
            }
        ),
    )
    assert filtered["match"]["outcome"] == "matched"
    assert filtered["match"]["version_id"] == "ver-synth-p2"


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_KEYS))
def test_every_forbidden_key_refused_top_level_and_nested(forbidden_key: str) -> None:
    matcher = SoftwareVersionMatcher()

    top_res = _apply_offline(
        matcher, _register_version_op(**{forbidden_key: "synthetic-placeholder"})
    )
    assert top_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }

    nested_res = _apply_offline(
        matcher,
        _resolve_op(
            observation={
                "observed_version": "1.0.0",
                "ecosystem": "semver",
                "nested": [{"details": {forbidden_key: "synthetic-placeholder"}}],
            }
        ),
    )
    assert nested_res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": [forbidden_key],
    }
    assert matcher.versions == {}
    assert matcher.builds == {}


def test_forbidden_substrings_null_handling_and_collection_boundary() -> None:
    assert find_forbidden_keys({"install_path": "/opt/synth"}) == ["install_path"]
    assert find_forbidden_keys({"SerialTag": "SYNTH-TEST-1"}) == ["SerialTag"]
    assert find_forbidden_keys({"preinstalled_flag": True}) == ["preinstalled_flag"]
    assert find_forbidden_keys({"device_id": None, "installed_at": None}) == []
    # Falsy non-None values still trigger refusal
    assert find_forbidden_keys({"installed_count": 0}) == ["installed_count"]
    assert find_forbidden_keys({"device_id": ""}) == ["device_id"]
    assert find_forbidden_keys({"is_installed": False}) == ["is_installed"]

    matcher = SoftwareVersionMatcher()
    for bad_collection in ("user_data", "hardware_catalog", "", None, "other"):
        res = _apply_offline(matcher, _resolve_op(target_collection=bad_collection))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Omitted target_collection defaults to software_catalog
    no_col = _register_version_op()
    no_col.pop("target_collection")
    assert _apply_offline(matcher, no_col)["disposition"] == "accepted"

    # Omitted operation defaults to resolve_version
    no_op = _resolve_op()
    no_op.pop("operation")
    res_default = _apply_offline(matcher, no_op)
    assert res_default["disposition"] == "accepted"
    assert res_default["match"]["outcome"] == "matched"


def test_operation_validation_refusals_and_package_exports() -> None:
    matcher = SoftwareVersionMatcher()

    bad_versions = (
        _register_version_op(version_id=""),
        _register_version_op(version_id=None),
        _register_version_op(product_id=""),
        _register_version_op(product_id=None),
        _register_version_op(raw_version=""),
        _register_version_op(raw_version="   "),
        _register_version_op(raw_version=123),
        _register_version_op(ecosystem="unknown_eco"),
        _register_version_op(ecosystem=None),
    )
    for bad_ver in bad_versions:
        assert _apply_offline(matcher, bad_ver) == {
            "disposition": "refused",
            "reason": "invalid_version_shape",
        }

    assert _apply_offline(matcher, _register_version_op())["disposition"] == "accepted"
    assert _apply_offline(matcher, _register_version_op()) == {
        "disposition": "refused",
        "reason": "duplicate_version",
    }

    bad_builds = (
        _register_build_op(build_id=""),
        _register_build_op(build_id=None),
        _register_build_op(version_id="ver-synth-missing"),
        _register_build_op(architecture=""),
        _register_build_op(architecture="  "),
        _register_build_op(architecture=None),
    )
    for bad_build in bad_builds:
        assert _apply_offline(matcher, bad_build) == {
            "disposition": "refused",
            "reason": "invalid_build_shape",
        }

    assert _apply_offline(matcher, _register_build_op())["disposition"] == "accepted"
    assert _apply_offline(matcher, _register_build_op()) == {
        "disposition": "refused",
        "reason": "duplicate_build",
    }

    bad_observations = (
        {"target_collection": "software_catalog", "operation": "resolve_version", "observation": None},
        {"target_collection": "software_catalog", "operation": "resolve_version", "observation": "1.0.0"},
        _resolve_op(observation={"observed_version": "", "ecosystem": "semver"}),
        _resolve_op(observation={"observed_version": "   ", "ecosystem": "semver"}),
        _resolve_op(observation={"observed_version": 100, "ecosystem": "semver"}),
        _resolve_op(observation={"observed_version": "1.0.0", "ecosystem": "invalid"}),
        _resolve_op(observation={"observed_version": "1.0.0", "ecosystem": "semver", "evidence": "bad"}),
    )
    for bad_obs in bad_observations:
        assert _apply_offline(matcher, bad_obs) == {
            "disposition": "refused",
            "reason": "invalid_observation_shape",
        }

    bad_evidence = (
        _resolve_op(
            observation={
                "observed_version": "1.0.0",
                "ecosystem": "semver",
                "evidence": ["not-a-dict"],
            }
        ),
        _resolve_op(
            observation={
                "observed_version": "1.0.0",
                "ecosystem": "semver",
                "evidence": [{"kind": "truncated_display", "source_id": "  "}],
            }
        ),
        _resolve_op(
            observation={
                "observed_version": "1.0.0",
                "ecosystem": "semver",
                "evidence": [{"kind": "guessed_kind", "source_id": "synthetic:src"}],
            }
        ),
    )
    for bad_ev in bad_evidence:
        assert _apply_offline(matcher, bad_ev) == {
            "disposition": "refused",
            "reason": "invalid_evidence_shape",
        }

    for unknown_op in ("invent_version", "mutate_catalog", "", None):
        assert _apply_offline(
            matcher,
            {"target_collection": "software_catalog", "operation": unknown_op},
        ) == {"disposition": "refused", "reason": "unknown_operation"}

    assert EVIDENCE_KINDS == {"truncated_display", "epoch_omission"}
    assert "brew" in VALID_ECOSYSTEMS and "deb" in VALID_ECOSYSTEMS and "semver" in VALID_ECOSYSTEMS
    pkg_init_text = PKG_INIT_PATH.read_text(encoding="utf-8")
    for symbol in (
        "COLLECTION",
        "CONTRACT_VERSION",
        "MATCH_REVISION",
        "SoftwareVersionMatcher",
        "find_forbidden_keys",
    ):
        assert symbol in pkg_init_text
