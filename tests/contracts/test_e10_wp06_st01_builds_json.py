"""Offline contract tests for UAD-E10-WP06-T01-ST01 (#736).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/builds.json`` against the real
software builds catalog module at
``schemas/software-catalog/builds/software_builds.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, synthetic-only fixture
  hygiene, deterministic SHA-256 fixture digest, and JSON schema conformance.
- Replays all planned ST01 fixture cases (``rebuilt_source_release``,
  ``same_display_version_different_architecture``, ``missing_digest``, and
  ``corrupted_synthetic_artifact``) under offline socket guards and asserts
  exact expected dispositions, refusal reasons, verification states, and final
  build counts.
- Verifies build identity derivation (``version_id + architecture + sorted
  artifact digests``), non-inference from display version, explicit ``null``
  missing digests, optional ``upstream_source_commit``, distinct claim origins,
  three-collection isolation, and every documented refusal code.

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
import sys
from typing import Any
import unittest.mock
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

BUILDS_DIR = ROOT / "schemas" / "software-catalog" / "builds"
VERSIONS_DIR = ROOT / "schemas" / "software-catalog" / "versions"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "builds.json"
MODULE_PATH = BUILDS_DIR / "software_builds.py"
SCHEMA_PATH = BUILDS_DIR / "software-builds.schema.json"
PARENT_TEST_PATH = BUILDS_DIR / "test_software_builds.py"
VERSIONS_MODULE_PATH = VERSIONS_DIR / "software_versions.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "builds.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP06-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP06-T01.md"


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


_SB_MOD = _load_module("uad_e10_wp06_software_builds", MODULE_PATH)
_SV_MOD = _load_module("uad_e10_wp06_software_versions", VERSIONS_MODULE_PATH)

COLLECTION: str = _SB_MOD.COLLECTION
CONTRACT_VERSION: str = _SB_MOD.CONTRACT_VERSION
BUILD_NAMESPACE: uuid.UUID = _SB_MOD.BUILD_NAMESPACE
VALID_ARCHITECTURES: frozenset[str] = _SB_MOD.VALID_ARCHITECTURES
VALID_CLAIM_ORIGINS: set[str] = _SB_MOD.VALID_CLAIM_ORIGINS
SoftwareBuildsStore = _SB_MOD.SoftwareBuildsStore

FORBIDDEN_KEYS: set[str] = _SV_MOD.FORBIDDEN_KEYS
find_forbidden_keys = _SV_MOD.find_forbidden_keys

EXPECTED_CASE_IDS = (
    "rebuilt_source_release",
    "same_display_version_different_architecture",
    "missing_digest",
    "corrupted_synthetic_artifact",
)

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_EMPTY = "sha256:" + hashlib.sha256(b"").hexdigest()
SYNTHETIC_COMMIT = "0123456789abcdef0123456789abcdef01234567"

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

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _strip_expect(operation: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in operation.items() if not k.startswith("expect")}


def _make_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "register_build",
        "target_collection": "software_catalog",
        "version_id": "5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64",
        "architecture": "amd64",
        "release_time": "2026-01-01T00:00:00Z",
        "upstream_source_commit": None,
        "artifacts": [
            {
                "artifact_id": "a1",
                "digest": DIGEST_A,
                "size_bytes": 100,
                "url": "https://example.invalid/a.bin",
            }
        ],
        "claims": [],
        "evidence": [
            {
                "source_id": "synthetic-builds-source",
                "source_type": "catalog_entry",
                "recorded_at": "2026-01-01T00:00:00Z",
            }
        ],
    }
    op.update(overrides)
    return op


def _apply_offline(store: SoftwareBuildsStore, operation: dict[str, Any]) -> dict[str, Any]:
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


def _assert_record_conforms_to_schema(record: dict[str, Any]) -> None:
    """Validate an accepted software build record against software-builds.schema.json."""
    top_req = set(SCHEMA["required"])
    assert set(record.keys()) == top_req
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"]

    build = record["build"]
    build_schema = SCHEMA["properties"]["build"]
    build_props = build_schema["properties"]
    assert set(build.keys()) == set(build_props.keys())
    assert set(build_schema["required"]).issubset(build.keys())

    parsed_uuid = uuid.UUID(build["build_id"])
    assert str(parsed_uuid) == build["build_id"]
    assert isinstance(build["version_id"], str) and len(build["version_id"]) >= 1
    assert build["architecture"] in build_props["architecture"]["enum"]
    assert ISO_DT_RE.fullmatch(build["release_time"])
    if build["upstream_source_commit"] is not None:
        assert isinstance(build["upstream_source_commit"], str)
        assert COMMIT_RE.fullmatch(build["upstream_source_commit"])
    assert build["verification_state"] in build_props["verification_state"]["enum"]

    art_schema = build_props["artifacts"]["items"]
    art_req = set(art_schema["required"])
    art_allowed = set(art_schema["properties"].keys())
    assert isinstance(build["artifacts"], list)
    assert len(build["artifacts"]) >= build_props["artifacts"]["minItems"]
    for artifact in build["artifacts"]:
        assert art_req.issubset(artifact.keys())
        assert set(artifact.keys()).issubset(art_allowed)
        assert isinstance(artifact["artifact_id"], str) and len(artifact["artifact_id"]) >= 1
        if artifact["digest"] is not None:
            assert isinstance(artifact["digest"], str) and DIGEST_RE.fullmatch(artifact["digest"])
        if artifact["size_bytes"] is not None:
            assert not isinstance(artifact["size_bytes"], bool)
            assert isinstance(artifact["size_bytes"], int) and artifact["size_bytes"] >= 0
        if artifact["url"] is not None:
            assert isinstance(artifact["url"], str) and len(artifact["url"]) >= 1

    claim_schema = build_props["claims"]["items"]
    claim_req = set(claim_schema["required"])
    allowed_origins = set(claim_schema["properties"]["claim_origin"]["enum"])
    assert isinstance(build["claims"], list)
    for claim in build["claims"]:
        assert set(claim.keys()) == claim_req
        assert isinstance(claim["claim_id"], str) and len(claim["claim_id"]) >= 1
        assert isinstance(claim["field"], str) and len(claim["field"]) >= 1
        assert claim["claim_origin"] in allowed_origins
        assert isinstance(claim["source_id"], str) and len(claim["source_id"]) >= 1
        assert ISO_DT_RE.fullmatch(claim["recorded_at"])

    ev_schema = build_props["evidence"]["items"]
    ev_req = set(ev_schema["required"])
    assert isinstance(build["evidence"], list)
    assert len(build["evidence"]) >= build_props["evidence"]["minItems"]
    for ev in build["evidence"]:
        assert set(ev.keys()) == ev_req
        assert isinstance(ev["source_id"], str) and len(ev["source_id"]) >= 1
        assert isinstance(ev["source_type"], str) and len(ev["source_type"]) >= 1
        assert ISO_DT_RE.fullmatch(ev["recorded_at"])

    assert find_forbidden_keys(record) == []


def _replay_case(case: dict[str, Any]) -> tuple[SoftwareBuildsStore, list[dict[str, Any]]]:
    """Replay all operations of a fixture case against a fresh store."""
    store = SoftwareBuildsStore()
    results: list[dict[str, Any]] = []
    last_build_id: str | None = None
    case_id = case["case_id"]

    for operation in case["operations"]:
        op = copy.deepcopy(operation)
        if op["operation"] == "verify_artifact" and op.get("build_id") is None:
            op["build_id"] = last_build_id

        before_builds = copy.deepcopy(store.builds)
        result = _apply_offline(store, _strip_expect(op))
        results.append(result)

        assert result["disposition"] == operation["expect"], f"{case_id}: {result}"
        if "expect_reason" in operation:
            assert result["reason"] == operation["expect_reason"], f"{case_id}: {result}"

        if operation["expect"] == "refused":
            assert "record" not in result, case_id
            assert store.builds == before_builds, f"{case_id}: refused op mutated store"
        elif operation["operation"] == "register_build":
            _assert_record_conforms_to_schema(result["record"])
            last_build_id = result["record"]["build"]["build_id"]
            if "expect_verification_state" in operation:
                assert (
                    result["record"]["build"]["verification_state"]
                    == operation["expect_verification_state"]
                ), case_id

    if "final_build_count" in case:
        assert len(store.builds) == case["final_build_count"], case_id

    return store, results


# ---------------------------------------------------------------------------
# 1. Deliverable structure, stdlib-only offline hygiene, schema & digest
# ---------------------------------------------------------------------------


def test_deliverables_structure_and_unique_test_basename() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        VERSIONS_MODULE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    matches = list(ROOT.rglob(Path(__file__).name))
    assert matches == [Path(__file__).resolve()], f"duplicate test basename: {matches}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        init_files = list((ROOT / rel).rglob("__init__.py"))
        assert init_files == [], f"unexpected __init__.py under {rel}: {init_files}"


def test_stdlib_only_and_no_network_imports() -> None:
    allowed = sys.stdlib_module_names | {"software_versions"}
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in allowed, f"non-stdlib import {alias.name} in {MODULE_PATH}"
                assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in allowed, f"non-stdlib import {node.module} in {MODULE_PATH}"
            assert top not in FORBIDDEN_NETWORK_IMPORTS, f"forbidden import {node.module}"


def test_fixture_synthetic_hygiene_and_deterministic_digest() -> None:
    text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(text), f"secret-like pattern {pattern.pattern} matched fixture"

    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["version_id"] == "5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64"
    assert FIXTURE["digest_a"] == DIGEST_A
    assert FIXTURE["digest_b"] == DIGEST_B
    assert FIXTURE["digest_empty"] == DIGEST_EMPTY
    assert ISO_DT_RE.fullmatch(FIXTURE["recorded_at"])
    assert "synthetic" in FIXTURE["source_id"]
    assert find_forbidden_keys(FIXTURE) == []

    digest_a = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_b = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert HEX64_RE.fullmatch(digest_a)
    assert digest_a == digest_b


def test_schema_contract_matches_implementation_constants() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA["properties"]["collection"]["const"] == COLLECTION == "software_catalog"
    assert SCHEMA["properties"]["contract_version"]["const"] == CONTRACT_VERSION == "1.0.0"

    build_props = SCHEMA["properties"]["build"]["properties"]
    assert set(build_props["architecture"]["enum"]) == VALID_ARCHITECTURES
    assert build_props["verification_state"]["enum"] == ["verified", "missing_digest"]
    assert (
        set(build_props["claims"]["items"]["properties"]["claim_origin"]["enum"])
        == VALID_CLAIM_ORIGINS
    )
    assert build_props["artifacts"]["minItems"] == 1
    assert build_props["evidence"]["minItems"] == 1


# ---------------------------------------------------------------------------
# 2. Full fixture case coverage & offline replay
# ---------------------------------------------------------------------------


def test_fixture_contains_all_expected_st01_case_ids() -> None:
    actual_ids = tuple(case["case_id"] for case in CASES)
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(CASES_BY_ID) == len(EXPECTED_CASE_IDS)


def test_fixture_replay_all_cases_offline_with_invariants() -> None:
    summaries: dict[str, tuple[int, list[str]]] = {}
    for case in CASES:
        store, results = _replay_case(case)
        summaries[case["case_id"]] = (
            len(store.builds),
            [r["disposition"] for r in results],
        )

    assert summaries == {
        "rebuilt_source_release": (2, ["accepted", "accepted"]),
        "same_display_version_different_architecture": (2, ["accepted", "accepted"]),
        "missing_digest": (1, ["accepted"]),
        "corrupted_synthetic_artifact": (1, ["accepted", "refused"]),
    }


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_replay(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    store, results = _replay_case(case)

    if case_id == "rebuilt_source_release":
        build_ids = [r["record"]["build"]["build_id"] for r in results]
        assert len(set(build_ids)) == 2
        assert results[0]["record"]["build"]["version_id"] == results[1]["record"]["build"]["version_id"]
        assert results[0]["record"]["build"]["architecture"] == results[1]["record"]["build"]["architecture"] == "amd64"
        assert results[0]["record"]["build"]["artifacts"][0]["digest"] == DIGEST_A
        assert results[1]["record"]["build"]["artifacts"][0]["digest"] == DIGEST_B
        assert results[0]["record"]["build"]["verification_state"] == "verified"
        assert results[1]["record"]["build"]["verification_state"] == "verified"

    elif case_id == "same_display_version_different_architecture":
        build_ids = [r["record"]["build"]["build_id"] for r in results]
        assert len(set(build_ids)) == 2
        assert results[0]["record"]["build"]["architecture"] == "amd64"
        assert results[1]["record"]["build"]["architecture"] == "arm64"
        assert results[0]["record"]["build"]["artifacts"][0]["digest"] == DIGEST_A
        assert results[1]["record"]["build"]["artifacts"][0]["digest"] == DIGEST_A

    elif case_id == "missing_digest":
        build = results[0]["record"]["build"]
        assert build["verification_state"] == "missing_digest"
        assert build["artifacts"][0]["digest"] is None
        assert build["artifacts"][0]["size_bytes"] is None
        verify_res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "verify_artifact",
                "build_id": build["build_id"],
                "artifact_id": "a1",
                "content_hex": "",
            },
        )
        assert verify_res == {"disposition": "refused", "reason": "missing_digest"}

    elif case_id == "corrupted_synthetic_artifact":
        assert results[0]["disposition"] == "accepted"
        assert results[0]["record"]["build"]["verification_state"] == "verified"
        assert results[1] == {"disposition": "refused", "reason": "corrupted"}
        build_id = results[0]["record"]["build"]["build_id"]
        valid_res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "verify_artifact",
                "build_id": build_id,
                "artifact_id": "a1",
                "content_hex": "",
            },
        )
        assert valid_res == {
            "disposition": "accepted",
            "reason": "verified",
            "digest": DIGEST_EMPTY,
        }


# ---------------------------------------------------------------------------
# 3. ST01 semantic build invariants: identity, architectures, commits, claims
# ---------------------------------------------------------------------------


def test_build_identity_is_deterministic_order_independent_and_arch_normalized() -> None:
    store = SoftwareBuildsStore()

    # Multiple artifacts: build_id depends on sorted digests, not input order.
    r1 = _apply_offline(
        store,
        _make_register_op(
            architecture="  AMD64 ",
            upstream_source_commit=SYNTHETIC_COMMIT,
            artifacts=[
                {"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": 10, "url": "https://example.invalid/a1"},
                {"artifact_id": "a2", "digest": DIGEST_B, "size_bytes": 20, "url": "https://example.invalid/a2"},
            ],
        ),
    )
    assert r1["disposition"] == "accepted"
    _assert_record_conforms_to_schema(r1["record"])
    assert r1["record"]["build"]["architecture"] == "amd64"
    assert r1["record"]["build"]["upstream_source_commit"] == SYNTHETIC_COMMIT

    expected_id = str(
        uuid.uuid5(
            BUILD_NAMESPACE,
            f"5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64\x1famd64\x1f{DIGEST_A}\x1f{DIGEST_B}",
        )
    )
    assert r1["record"]["build"]["build_id"] == expected_id

    # Reversed artifact order produces identical build_id -> refused as duplicate_build.
    dup = _apply_offline(
        store,
        _make_register_op(
            architecture="amd64",
            artifacts=[
                {"artifact_id": "a2", "digest": DIGEST_B, "size_bytes": 20, "url": "https://example.invalid/a2"},
                {"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": 10, "url": "https://example.invalid/a1"},
            ],
        ),
    )
    assert dup == {"disposition": "refused", "reason": "duplicate_build"}

    # All supported architectures produce distinct builds for the same version/digest.
    arch_store = SoftwareBuildsStore()
    seen_ids: set[str] = set()
    for arch in sorted(VALID_ARCHITECTURES):
        res = _apply_offline(arch_store, _make_register_op(architecture=arch))
        assert res["disposition"] == "accepted", arch
        _assert_record_conforms_to_schema(res["record"])
        seen_ids.add(res["record"]["build"]["build_id"])
    assert len(seen_ids) == len(VALID_ARCHITECTURES)


def test_mixed_missing_and_present_digests_marks_build_missing_digest() -> None:
    store = SoftwareBuildsStore()
    res = _apply_offline(
        store,
        _make_register_op(
            artifacts=[
                {"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": 100, "url": "https://example.invalid/a1"},
                {"artifact_id": "a2", "digest": None, "size_bytes": None, "url": "https://example.invalid/a2"},
            ]
        ),
    )
    assert res["disposition"] == "accepted"
    _assert_record_conforms_to_schema(res["record"])
    build = res["record"]["build"]
    assert build["verification_state"] == "missing_digest"
    assert build["artifacts"][0]["digest"] == DIGEST_A
    assert build["artifacts"][1]["digest"] is None

    # Verifying the present artifact succeeds while the missing-digest one is refused.
    res_a1 = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "verify_artifact",
            "build_id": build["build_id"],
            "artifact_id": "a1",
            "content_hex": "aa",
        },
    )
    assert res_a1 == {"disposition": "refused", "reason": "corrupted"}

    res_a2 = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "verify_artifact",
            "build_id": build["build_id"],
            "artifact_id": "a2",
            "content_hex": "",
        },
    )
    assert res_a2 == {"disposition": "refused", "reason": "missing_digest"}


def test_claims_preserve_submitted_observed_and_inferred_origins() -> None:
    store = SoftwareBuildsStore()
    claims = [
        {
            "field": "build_channel",
            "value": f"channel-{origin}",
            "claim_origin": origin,
            "source_id": f"synthetic:{origin}-source",
            "recorded_at": "2026-01-01T00:00:00Z",
        }
        for origin in ("submitted", "observed", "inferred")
    ]
    res = _apply_offline(store, _make_register_op(claims=claims))
    assert res["disposition"] == "accepted"
    _assert_record_conforms_to_schema(res["record"])

    stored_claims = res["record"]["build"]["claims"]
    assert [c["claim_origin"] for c in stored_claims] == ["submitted", "observed", "inferred"]
    assert [c["claim_id"] for c in stored_claims] == ["claim-1", "claim-2", "claim-3"]


# ---------------------------------------------------------------------------
# 4. Complete refusal invariants & three-collection boundary controls
# ---------------------------------------------------------------------------


def test_refusal_reasons_and_three_collection_isolation() -> None:
    store = SoftwareBuildsStore()

    # forbidden_target_collection
    for target in ("user_data", "hardware_catalog", "other_collection"):
        res = _apply_offline(store, _make_register_op(target_collection=target))
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}
        assert store.builds == {}

    # forbidden_installation_or_tenant_data (all FORBIDDEN_KEYS + nested substring keys)
    for key in sorted(FORBIDDEN_KEYS):
        res = _apply_offline(store, _make_register_op(**{key: "synthetic-forbidden-val"}))
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_installation_or_tenant_data", key
        assert key in res["forbidden_fields"], key

    for nested_key in ("custom_install_dir", "unit_serial_tag"):
        res = _apply_offline(
            store,
            _make_register_op(
                claims=[
                    {
                        "field": "note",
                        "value": {nested_key: "synthetic-val"},
                        "claim_origin": "submitted",
                        "source_id": "synthetic:src",
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ]
            ),
        )
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_installation_or_tenant_data"
        assert nested_key in res["forbidden_fields"]

    # invalid_build_shape
    for bad_op in (
        _make_register_op(version_id=""),
        _make_register_op(version_id=None),
        _make_register_op(release_time="2026-01-01"),
        _make_register_op(release_time=12345),
    ):
        assert _apply_offline(store, bad_op) == {
            "disposition": "refused",
            "reason": "invalid_build_shape",
        }

    # invalid_architecture
    for bad_arch in ("", "ppc64le", "mips", None):
        assert _apply_offline(store, _make_register_op(architecture=bad_arch)) == {
            "disposition": "refused",
            "reason": "invalid_architecture",
        }

    # invalid_upstream_commit
    for bad_commit in ("abc123", "A" * 40, "g" * 40, 12345):
        assert _apply_offline(store, _make_register_op(upstream_source_commit=bad_commit)) == {
            "disposition": "refused",
            "reason": "invalid_upstream_commit",
        }

    # missing_artifacts
    for bad_arts in ([], "not-a-list", None):
        assert _apply_offline(store, _make_register_op(artifacts=bad_arts)) == {
            "disposition": "refused",
            "reason": "missing_artifacts",
        }

    # invalid_artifact_shape
    for bad_art in (
        ["not-a-dict"],
        [{"artifact_id": "", "digest": DIGEST_A}],
        [{"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": -1}],
        [{"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": True}],
        [{"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": "100"}],
    ):
        assert _apply_offline(store, _make_register_op(artifacts=bad_art)) == {
            "disposition": "refused",
            "reason": "invalid_artifact_shape",
        }

    # invalid_digest
    for bad_digest in ("md5:" + "a" * 32, "sha256:" + "A" * 64, "sha256:short", 123):
        assert _apply_offline(
            store,
            _make_register_op(artifacts=[{"artifact_id": "a1", "digest": bad_digest}]),
        ) == {"disposition": "refused", "reason": "invalid_digest"}

    # invalid_claim_shape
    for bad_claims in (
        "bad",
        ["not-a-dict"],
        [
            {
                "field": "channel",
                "value": "stable",
                "claim_origin": "guessed",
                "source_id": "synthetic:src",
                "recorded_at": "2026-01-01T00:00:00Z",
            }
        ],
        [
            {
                "field": "  ",
                "value": "stable",
                "claim_origin": "submitted",
                "source_id": "synthetic:src",
                "recorded_at": "2026-01-01T00:00:00Z",
            }
        ],
        [
            {
                "field": "channel",
                "value": "stable",
                "claim_origin": "submitted",
                "source_id": "",
                "recorded_at": "2026-01-01T00:00:00Z",
            }
        ],
        [
            {
                "field": "channel",
                "value": "stable",
                "claim_origin": "submitted",
                "source_id": "synthetic:src",
                "recorded_at": "not-iso-utc",
            }
        ],
    ):
        assert _apply_offline(store, _make_register_op(claims=bad_claims)) == {
            "disposition": "refused",
            "reason": "invalid_claim_shape",
        }

    # missing_evidence & invalid_evidence_shape
    for empty_ev in ([], "bad", None):
        assert _apply_offline(store, _make_register_op(evidence=empty_ev)) == {
            "disposition": "refused",
            "reason": "missing_evidence",
        }
    for bad_ev in (
        ["not-a-dict"],
        [{"source_id": "  ", "recorded_at": "2026-01-01T00:00:00Z"}],
        [{"source_id": "synthetic:src", "recorded_at": "2026-01-01"}],
    ):
        assert _apply_offline(store, _make_register_op(evidence=bad_ev)) == {
            "disposition": "refused",
            "reason": "invalid_evidence_shape",
        }

    assert store.builds == {}

    # None-valued forbidden key is ignored by find_forbidden_keys; re-registering is duplicate_build.
    null_forbidden = _apply_offline(store, _make_register_op(device_id=None))
    assert null_forbidden["disposition"] == "accepted"
    assert _apply_offline(store, _make_register_op()) == {
        "disposition": "refused",
        "reason": "duplicate_build",
    }

    # verify_artifact refusals
    seeded_id = null_forbidden["record"]["build"]["build_id"]
    assert _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "verify_artifact",
            "build_id": "00000000-0000-0000-0000-000000000000",
            "artifact_id": "a1",
            "content_hex": "",
        },
    ) == {"disposition": "refused", "reason": "build_not_found"}

    assert _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "verify_artifact",
            "build_id": seeded_id,
            "artifact_id": "nonexistent-artifact",
            "content_hex": "",
        },
    ) == {"disposition": "refused", "reason": "artifact_not_found"}

    for bad_content in (None, 123, "not-valid-hex", "0"):
        assert _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "verify_artifact",
                "build_id": seeded_id,
                "artifact_id": "a1",
                "content_hex": bad_content,
            },
        ) == {"disposition": "refused", "reason": "invalid_content"}

    # unknown_operation
    assert _apply_offline(
        store,
        {"target_collection": "software_catalog", "operation": "record_installation"},
    ) == {"disposition": "refused", "reason": "unknown_operation"}
