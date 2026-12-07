"""Offline contract tests for UAD-E09-WP05-T01-ST01 (#674).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/query-pack-architecture.json`` against
``collectors/osquery/query-pack-architecture/query_pack_architecture.py`` and
verifies alignment with:
- ``prompts/work-items/UAD-E09-WP05-T01-ST01.md`` (#674) and parent
  ``prompts/work-items/UAD-E09-WP05-T01.md`` (#652)
- ``docs/planning/fleet-osquery/query-pack-architecture.md``
- ``collectors/osquery/query-pack-architecture/test_osquery_query_packs.py``
- ``docs/architecture/three-collections.md``

Covers:
- Deliverable layout, unique basename, zero unwanted ``__init__.py`` files,
  stdlib-only offline imports, runtime socket guard, zero secret patterns, and
  deterministic SHA-256 fixture digest
- Complete replay of all 27 planned cases (valid pack, signature failures,
  mutating/wildcard/multi-statement/comment/unapproved SQL, secret-like and
  restricted columns, platform token and scope checks, interval/snapshot/
  row-budget/version bounds, disabled and sharded queries, and missing
  metadata/recorded fixtures)
- Recorded results replay through the #651 osquery adapter
- Fail-closed refusal and boundary invariants on ``verify_signed_pack``,
  ``lint_pack``, ``lint_manifest``, ``sign_pack``, ``validate_fixture``, and
  ``load_fixture``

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
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "query-pack-architecture.json"
)
PACK_DIR = ROOT / "collectors" / "osquery" / "query-pack-architecture"
PACK_MODULE_PATH = PACK_DIR / "query_pack_architecture.py"
PARENT_TEST_PATH = PACK_DIR / "test_osquery_query_packs.py"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "query-pack-architecture.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP05-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP05-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_FIXTURE_SHA256 = (
    "62729d16ae54b4baae7227c07dbb3757a533fbd2c672a69e07278f91f113a789"
)

SYNTHETIC_TEST_PACK_SECRET = b"synthetic-test-pack-secret-32b!!"
SYNTHETIC_WRONG_PACK_SECRET = b"synthetic-wrong-test-secret-32b!"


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


pack_mod = _load_module("uad_e09_wp05_st01_query_pack_architecture", PACK_MODULE_PATH)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = pack_mod.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
RECORDED_BY_ID: dict[str, dict[str, Any]] = {
    entry["id"]: entry for entry in FIXTURE["recorded_results"]
}
RECORDED_IDS: set[str] = set(RECORDED_BY_ID)
TRUSTED_KEY_IDS: frozenset[str] = frozenset({FIXTURE["key_id"]})

EXPECTED_CASE_OUTCOMES: dict[str, tuple[bool, str | None]] = {
    "valid-pack": (True, None),
    "unsigned-pack": (False, "signature_missing"),
    "wrong-key-signature": (False, "signature_invalid"),
    "untrusted-key-id": (False, "signature_key_untrusted"),
    "tampered-after-signing": (False, "signature_invalid"),
    "mutating-sql": (False, "rejected_query_shape"),
    "wildcard-projection": (False, "rejected_query_shape"),
    "secret-like-column": (False, "rejected_restricted_column"),
    "restricted-serial": (False, "rejected_restricted_column"),
    "unapproved-table": (False, "rejected_query_shape"),
    "invalid-platform-token": (False, "query_platform"),
    "platform-table-mismatch": (False, "unsupported_for_os"),
    "query-platform-outside-pack": (False, "query_platform_scope"),
    "interval-too-low": (False, "query_interval"),
    "interval-too-high": (False, "query_interval"),
    "snapshot-too-frequent": (False, "query_snapshot_interval"),
    "disabled-query": (False, "query_removed_enabled"),
    "sharded-query": (False, "query_shard_enabled"),
    "version-above-pin": (False, "query_version"),
    "missing-purpose": (False, "query_uad_field"),
    "invalid-stability": (False, "query_stability"),
    "missing-recorded-fixture": (False, "fixture_missing"),
    "row-budget-too-high": (False, "query_row_budget"),
    "denylist-not-boolean": (False, "query_denylist"),
    "interval-not-integer": (False, "query_interval"),
    "multi-statement": (False, "rejected_query_shape"),
    "sql-comment": (False, "rejected_query_shape"),
}
EXPECTED_CASE_IDS: tuple[str, ...] = tuple(EXPECTED_CASE_OUTCOMES)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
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


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail fast if any code path attempts outbound socket I/O."""

    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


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


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _build_signed_case_document(case: dict[str, Any]) -> dict[str, Any]:
    patched_pack = pack_mod.apply_patch(FIXTURE["base_pack"], case["patch"])
    signing = case["signing"]
    if signing == "missing":
        return {
            "schema_version": pack_mod.PACK_SCHEMA_VERSION,
            "pack": patched_pack,
            "signature": None,
        }
    if signing == "wrong-key":
        return pack_mod.sign_pack(
            patched_pack, SYNTHETIC_WRONG_PACK_SECRET, FIXTURE["key_id"]
        )
    if signing == "untrusted-key":
        return pack_mod.sign_pack(
            patched_pack, SYNTHETIC_TEST_PACK_SECRET, FIXTURE["untrusted_key_id"]
        )
    signed = pack_mod.sign_pack(
        patched_pack, SYNTHETIC_TEST_PACK_SECRET, FIXTURE["key_id"]
    )
    if signing == "tampered":
        signed["pack"]["queries"]["apps"]["description"] = "tampered after signing"
        return signed
    assert signing == "valid"
    return signed


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        PACK_MODULE_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.is_file(), f"missing required file: {required_path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "osquery",
        PACK_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), (
            f"unexpected __init__.py in {directory}"
        )

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_stdlib_only_offline_imports_and_synthetic_hygiene() -> None:
    module_imports = _imported_top_level_modules(PACK_MODULE_PATH)
    parent_imports = _imported_top_level_modules(PARENT_TEST_PATH)
    assert not (module_imports & FORBIDDEN_OFFLINE_IMPORTS)
    assert not (parent_imports & (FORBIDDEN_OFFLINE_IMPORTS - {"socket"}))

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert not (test_imports & (FORBIDDEN_OFFLINE_IMPORTS - {"socket"}))

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    raw_text = FIXTURE_BYTES.decode("utf-8")
    for text in (raw_text, Path(__file__).resolve().read_text(encoding="utf-8")):
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), pattern.pattern
    assert _walk_keys(FIXTURE).isdisjoint(FORBIDDEN_CREDENTIAL_KEYS)


# ------------------------------------------------------------------ spec & doc alignment


def test_fixture_metadata_doc_sync_and_recorded_replay() -> None:
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["osquery"]["pin"] == pack_mod.OSQUERY_PIN == "5.14.1"
    assert FIXTURE["key_id"] == "uad-synthetic-pack-key-1"
    assert FIXTURE["untrusted_key_id"] == "uad-untrusted-key-1"

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids)) == 27

    linted = pack_mod.lint_pack(FIXTURE["base_pack"], recorded_fixtures=RECORDED_IDS)
    assert linted.valid, linted.issues
    assert linted.pack is not None
    assert linted.pack.name == "uad-osquery-inventory"
    assert linted.pack.revision == "1.0.0"
    assert linted.pack.platform_token == "darwin"
    assert linted.pack.operating_systems == ("macos",)
    assert tuple(plan.name for plan in linted.pack.queries) == (
        "system_info",
        "apps",
        "pci_devices",
    )

    for plan in linted.pack.queries:
        recorded = RECORDED_BY_ID[plan.fixture]
        assert recorded["query"] == FIXTURE["base_pack"]["queries"][plan.name]["query"]
        replayed = pack_mod.OSQUERY_ADAPTER.collect(recorded)
        assert replayed.disposition == "accepted"
        assert replayed.table == plan.table
        assert replayed.columns == plan.columns
        assert 1 <= len(replayed.rows) <= plan.row_budget

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "CASE TABLE") == pack_mod.render_case_table(FIXTURE)
    assert _markdown_block(doc_text, "QUERY TABLE") == pack_mod.render_query_table(
        linted.pack
    )

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "query-pack-architecture.json" in prompt_text

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections


# ------------------------------------------------------------------ parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_against_real_module(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected_valid, expected_reason = EXPECTED_CASE_OUTCOMES[case_id]
    assert case["expected"]["valid"] is expected_valid
    assert case["expected"].get("reason") == expected_reason

    base_snapshot = json.dumps(FIXTURE["base_pack"], sort_keys=True)
    document = _build_signed_case_document(case)
    assert json.dumps(FIXTURE["base_pack"], sort_keys=True) == base_snapshot

    with (
        unittest.mock.patch(
            "builtins.open", side_effect=AssertionError("unexpected open during verify")
        ),
        unittest.mock.patch(
            "subprocess.run", side_effect=AssertionError("unexpected subprocess during verify")
        ),
    ):
        result_1 = pack_mod.verify_signed_pack(
            document,
            SYNTHETIC_TEST_PACK_SECRET,
            trusted_key_ids=TRUSTED_KEY_IDS,
            recorded_fixtures=RECORDED_IDS,
        )
        result_2 = pack_mod.verify_signed_pack(
            document,
            SYNTHETIC_TEST_PACK_SECRET,
            trusted_key_ids=TRUSTED_KEY_IDS,
            recorded_fixtures=RECORDED_IDS,
        )

    assert result_1 == result_2
    assert result_1.valid is expected_valid, (case_id, result_1.issues)
    if expected_valid:
        assert expected_reason is None
        assert result_1.pack is not None
        assert result_1.issues == ()
        assert result_1.codes == frozenset()
    else:
        assert expected_reason in pack_mod.ISSUE_CODES
        assert result_1.pack is None
        assert expected_reason in result_1.codes, (case_id, result_1.codes)
        assert all(issue.detail and issue.path for issue in result_1.issues)


# ------------------------------------------------------------------ signature & envelope refusals


def test_signature_envelope_and_canonical_order_invariants() -> None:
    base_pack = FIXTURE["base_pack"]
    signed = pack_mod.sign_pack(base_pack, SYNTHETIC_TEST_PACK_SECRET, FIXTURE["key_id"])

    # Canonical JSON is order-independent across pack and query dict keys.
    reordered = {
        "signature": dict(reversed(list(signed["signature"].items()))),
        "pack": {
            key: (
                {
                    qname: dict(reversed(list(qbody.items())))
                    for qname, qbody in reversed(list(val.items()))
                }
                if key == "queries"
                else val
            )
            for key, val in reversed(list(signed["pack"].items()))
        },
        "schema_version": signed["schema_version"],
    }
    res_reordered = pack_mod.verify_signed_pack(
        reordered,
        SYNTHETIC_TEST_PACK_SECRET,
        trusted_key_ids=TRUSTED_KEY_IDS,
        recorded_fixtures=RECORDED_IDS,
    )
    assert res_reordered.valid, res_reordered.issues

    # Envelope schema, schema_version, signature structure, algorithm, and hex checks.
    bad_envelopes: list[tuple[Any, str]] = [
        (["not-an-object"], "signature_schema"),
        ({"schema_version": "1.0.0", "pack": base_pack}, "signature_schema"),
        ({**signed, "extra": True}, "signature_schema"),
        ({**signed, "schema_version": "2.0.0"}, "signature_schema"),
        ({**signed, "signature": "not-an-object"}, "signature_schema"),
        ({**signed, "signature": {"algorithm": "hmac-sha256"}}, "signature_schema"),
        (
            {
                **signed,
                "signature": {**signed["signature"], "algorithm": "hmac-sha512"},
            },
            "signature_algorithm",
        ),
        (
            {
                **signed,
                "signature": {**signed["signature"], "value": "Z" * 64},
            },
            "signature_invalid",
        ),
        (
            {
                **signed,
                "signature": {**signed["signature"], "value": "0" * 63},
            },
            "signature_invalid",
        ),
    ]
    for doc, expected_code in bad_envelopes:
        res = pack_mod.verify_signed_pack(
            doc,
            SYNTHETIC_TEST_PACK_SECRET,
            trusted_key_ids=TRUSTED_KEY_IDS,
            recorded_fixtures=RECORDED_IDS,
        )
        assert not res.valid
        assert expected_code in res.codes, (doc, res.codes)

    with pytest.raises(ValueError):
        pack_mod.sign_pack(base_pack, b"too-short", FIXTURE["key_id"])
    with pytest.raises(ValueError):
        pack_mod.sign_pack(base_pack, "not-bytes", FIXTURE["key_id"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pack_mod.sign_pack(base_pack, SYNTHETIC_TEST_PACK_SECRET, "Bad Key ID")


# ------------------------------------------------------------------ pack & manifest refusals


def test_pack_structure_manifest_duplicates_and_multi_issue_aggregation() -> None:
    base = copy.deepcopy(FIXTURE["base_pack"])

    assert "pack_schema" in pack_mod.lint_pack("not-a-dict").codes
    assert "pack_field_missing" in pack_mod.lint_pack({"name": "x"}).codes

    unknown_field = {**base, "unexpected_flag": True}
    assert "pack_field_unknown" in pack_mod.lint_pack(unknown_field).codes

    bad_name = {**base, "name": "Bad_Pack_Name"}
    assert "pack_name" in pack_mod.lint_pack(bad_name).codes

    bad_uad_cases = [
        {**base, "uad": "not-an-object"},
        {**base, "uad": {"revision": "1.0.0"}},
        {**base, "uad": {"revision": "1.0", "description": "desc"}},
        {**base, "uad": {"revision": "1.0.0", "description": "   "}},
    ]
    for doc in bad_uad_cases:
        assert "pack_uad" in pack_mod.lint_pack(doc).codes

    assert "pack_shard" in pack_mod.lint_pack({**base, "shard": 5}).codes
    assert "pack_shard" in pack_mod.lint_pack({**base, "shard": True}).codes
    assert "discovery_unsupported" in pack_mod.lint_pack(
        {**base, "discovery": ["SELECT 1;"]}
    ).codes
    assert "query_version" in pack_mod.lint_pack({**base, "version": "5.15.0"}).codes
    assert "query_version" in pack_mod.lint_pack({**base, "version": "invalid"}).codes
    assert "pack_schema" in pack_mod.lint_pack({**base, "description": ""}).codes
    assert "pack_schema" in pack_mod.lint_pack({**base, "queries": {}}).codes

    too_many_queries = {
        **base,
        "queries": {
            f"q_{idx:02d}": copy.deepcopy(base["queries"]["system_info"])
            for idx in range(pack_mod.MAX_QUERIES + 1)
        },
    }
    assert "query_count" in pack_mod.lint_pack(too_many_queries).codes

    # Manifest rejects duplicate pack names.
    dup_manifest = pack_mod.lint_manifest([base, copy.deepcopy(base)])
    assert not dup_manifest.valid
    assert "duplicate_pack_name" in dup_manifest.codes

    # Linter aggregates multiple issues in a single pass rather than stopping at first.
    multi_issue_pack = pack_mod.apply_patch(
        base,
        [
            ["name", "Invalid_Name"],
            ["shard", 1],
            ["queries", "system_info", "removed", True],
            ["queries", "apps", "uad", "stability", "beta"],
        ],
    )
    multi_res = pack_mod.lint_pack(multi_issue_pack, recorded_fixtures=RECORDED_IDS)
    assert not multi_res.valid
    assert {
        "pack_name",
        "pack_shard",
        "query_removed_enabled",
        "query_stability",
    } <= multi_res.codes


# ------------------------------------------------------------------ query bounds & SQL policy edges


def test_query_bounds_uad_metadata_and_sql_policy_edge_cases() -> None:
    base = copy.deepcopy(FIXTURE["base_pack"])

    # Exact boundary intervals: 300 allowed when snapshot=False; 600 minimum for snapshot=True;
    # 86400 maximum; bool/299/86401 rejected.
    non_snapshot_min = pack_mod.apply_patch(
        base,
        [
            ["queries", "system_info", "snapshot", False],
            ["queries", "system_info", "interval", 300],
            ["queries", "apps", "interval", 86400],
            ["queries", "pci_devices", "interval", 600],
        ],
    )
    assert pack_mod.lint_pack(non_snapshot_min, recorded_fixtures=RECORDED_IDS).valid

    invalid_patches: list[tuple[list[list[Any]], str]] = [
        ([["queries", "Bad Query", base["queries"]["system_info"]]], "query_name"),
        ([["queries", "system_info", "not-a-mapping"]], "query_schema"),
        ([["queries", "system_info", "snapshot", None]], "query_schema"),
        ([["queries", "system_info", "extra_key", 1]], "query_schema"),
        ([["queries", "system_info", "query", ""]], "query_schema"),
        (
            [
                [
                    "queries",
                    "system_info",
                    "query",
                    "SELECT hostname FROM system_info WHERE "
                    + "x" * pack_mod.MAX_QUERY_LENGTH,
                ]
            ],
            "query_length",
        ),
        ([["queries", "system_info", "interval", 299]], "query_interval"),
        ([["queries", "system_info", "interval", 86401]], "query_interval"),
        ([["queries", "system_info", "interval", True]], "query_interval"),
        ([["queries", "system_info", "interval", 599]], "query_snapshot_interval"),
        ([["queries", "system_info", "snapshot", "true"]], "query_schema"),
        ([["queries", "system_info", "removed", None]], "query_schema"),
        ([["queries", "system_info", "shard", True]], "query_shard_enabled"),
        ([["queries", "system_info", "description", "   "]], "query_schema"),
        ([["queries", "system_info", "version", "5.15.0"]], "query_version"),
        ([["queries", "system_info", "uad", "not-an-object"]], "query_uad"),
        ([["queries", "system_info", "uad", "extra", "x"]], "query_uad_field"),
        (
            [["queries", "system_info", "uad", "purpose", "too short"]],
            "query_uad_field",
        ),
        (
            [["queries", "system_info", "uad", "purpose", "line one\nline two here"]],
            "query_uad_field",
        ),
        ([["queries", "system_info", "uad", "fixture", "Not_Kebab"]], "query_uad_field"),
        ([["queries", "system_info", "uad", "sensitivity", "secret"]], "query_sensitivity"),
        (
            [["queries", "system_info", "uad", "consent_owner", "anyone"]],
            "query_consent_owner",
        ),
        (
            [["queries", "system_info", "uad", "retention_purpose", "ads"]],
            "query_retention",
        ),
        ([["queries", "system_info", "uad", "row_budget", 0]], "query_row_budget"),
        ([["queries", "system_info", "uad", "row_budget", 1001]], "query_row_budget"),
        ([["queries", "system_info", "uad", "row_budget", True]], "query_row_budget"),
        # Deferred privileged tables & additional SQL policy rejections
        (
            [["queries", "system_info", "query", "SELECT pid, name FROM processes LIMIT 10;"]],
            "not_collected",
        ),
        (
            [
                [
                    "queries",
                    "system_info",
                    "query",
                    "SELECT hostname FROM system_info WHERE hostname = 'a';",
                ]
            ],
            "rejected_query_shape",
        ),
        (
            [
                [
                    "queries",
                    "system_info",
                    "query",
                    "SELECT hostname FROM system_info LIMIT 1001;",
                ]
            ],
            "rejected_query_shape",
        ),
        (
            [
                [
                    "queries",
                    "system_info",
                    "query",
                    "SELECT board_serial FROM system_info LIMIT 10;",
                ]
            ],
            "rejected_restricted_column",
        ),
        # Platform token validation edge cases
        ([["platform", ""]], "query_platform"),
        ([["platform", "darwin,darwin"]], "query_platform"),
    ]
    for patch, expected_code in invalid_patches:
        patched = pack_mod.apply_patch(base, patch)
        res = pack_mod.lint_pack(patched, recorded_fixtures=RECORDED_IDS)
        assert not res.valid, (patch, res)
        assert expected_code in res.codes, (patch, res.codes)

    # Valid multi-platform posix pack where system_info/pci_devices target posix and
    # macOS-only apps narrows its own platform to darwin.
    posix_pack = pack_mod.apply_patch(
        base,
        [
            ["platform", "posix"],
            ["queries", "system_info", "platform", None],
            ["queries", "pci_devices", "platform", "linux,darwin"],
            ["queries", "apps", "platform", "darwin"],
        ],
    )
    posix_res = pack_mod.lint_pack(posix_pack, recorded_fixtures=RECORDED_IDS)
    assert posix_res.valid, posix_res.issues
    assert posix_res.pack is not None
    assert posix_res.pack.operating_systems == ("linux", "macos")


# ------------------------------------------------------------------ fixture validator refusals


def test_fixture_loader_and_validator_fail_closed() -> None:
    with pytest.raises(pack_mod.PackContractError) as missing_exc:
        pack_mod.load_fixture(FIXTURE_PATH.parent / "does-not-exist-query-pack.json")
    assert missing_exc.value.code == "fixture_io"

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(pack_mod.PackContractError) as json_exc:
            pack_mod.load_fixture(bad_json)
        assert json_exc.value.code == "fixture_json"

    mutators: list[tuple[Any, str]] = [
        (lambda doc: "not-a-dict", "fixture_schema"),
        (lambda doc: doc.pop("cases") and doc, "fixture_schema"),
        (lambda doc: {**doc, "synthetic": False}, "fixture_schema"),
        (lambda doc: {**doc, "osquery": {"pin": "5.0.0", "docs": "https://osquery.io"}}, "fixture_pin"),
        (
            lambda doc: {
                **doc,
                "osquery": {"pin": "5.14.1", "docs": "http://insecure.example.invalid"},
            },
            "fixture_schema",
        ),
        (lambda doc: {**doc, "key_id": "Bad Key"}, "fixture_schema"),
        (lambda doc: {**doc, "untrusted_key_id": "Bad Key"}, "fixture_schema"),
        (
            lambda doc: {**doc, "recorded_results": doc["recorded_results"] + [doc["recorded_results"][0]]},
            "fixture_schema",
        ),
        (
            lambda doc: {**doc, "cases": doc["cases"] + [doc["cases"][0]]},
            "fixture_schema",
        ),
        (
            lambda doc: {
                **doc,
                "cases": [{**doc["cases"][0], "signing": "unknown-mode"}],
            },
            "fixture_schema",
        ),
        (
            lambda doc: {
                **doc,
                "cases": [{**doc["cases"][0], "patch": [["only-one-segment"]]}],
            },
            "fixture_schema",
        ),
        (
            lambda doc: {
                **doc,
                "cases": [{**doc["cases"][0], "expected": {"valid": True, "reason": "extra"}}],
            },
            "fixture_schema",
        ),
        (
            lambda doc: {
                **doc,
                "cases": [{**doc["cases"][0], "expected": {"valid": False, "reason": "unknown_code"}}],
            },
            "fixture_schema",
        ),
    ]
    for mutate, expected_code in mutators:
        candidate = mutate(copy.deepcopy(FIXTURE))
        with pytest.raises(pack_mod.PackContractError) as exc_info:
            pack_mod.validate_fixture(candidate)
        assert exc_info.value.code == expected_code
