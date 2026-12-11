"""Offline contract tests for UAD-E10-WP22-T01-ST01 (#752).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/catalog-ingestion.json`` against the real
software catalog ingestion contract module at
``schemas/software-catalog/catalog-ingestion/catalog_ingestion.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets,
  schema alignment with ``catalog-ingestion.schema.json``, and deterministic
  SHA-256 fixture digest.
- Replays all 16 planned ST01/T01 fixture cases (``CI-001`` through ``CI-016``)
  under mocked offline socket, subprocess, and file-open guards, checking exact
  dispositions, refusal reasons, quarantine reasons, eligibility, promotion
  counts, and carried policy/provenance/checksum/mapping-version metadata.
- Verifies ST01 invariants and edge cases against ``CatalogIngestionStore``,
  ``_snapshot_checksum``, and ``find_forbidden_keys``:
  * Fake feed replay and idempotent repeated snapshot ingestion.
  * Identifier collision quarantine vs. distinct ``submitted``, ``observed``,
    and ``inferred`` claim origins.
  * Malformed manifests and invalid sources (row refusal); unsupported
    mapping versions (``schema_drift``, quarantined, never promoted);
    missing consent metadata, unknown redistribution rights, unknown license
    (``license_unknown``), raw user record non-promotion, checksum
    mismatches, and incomplete provenance.
  * Deep recursive refusal of ``tenant``, ``device``, ``install``, ``serial``,
    and ``user`` keys at any depth (keeping ``user_data`` isolated from
    ``software_catalog``).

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

CONTRACT_DIR = ROOT / "schemas" / "software-catalog" / "catalog-ingestion"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "catalog-ingestion.json"
MODULE_PATH = CONTRACT_DIR / "catalog_ingestion.py"
SCHEMA_PATH = CONTRACT_DIR / "catalog-ingestion.schema.json"
README_PATH = CONTRACT_DIR / "README.md"
PARENT_TEST_PATH = CONTRACT_DIR / "test_catalog_ingestion.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "catalog-ingestion.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP22-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP22-T01.md"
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


_CI_MOD = _load_module("uad_e10_wp22_st01_catalog_ingestion", MODULE_PATH)

COLLECTION: str = _CI_MOD.COLLECTION
CONTRACT_VERSION: str = _CI_MOD.CONTRACT_VERSION
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _CI_MOD.FORBIDDEN_KEY_SUBSTRINGS
QUARANTINE_REASONS: tuple[str, ...] = _CI_MOD.QUARANTINE_REASONS
SUPPORTED_MAPPING_VERSIONS: tuple[str, ...] = _CI_MOD.SUPPORTED_MAPPING_VERSIONS
VALID_SOURCES: tuple[str, ...] = _CI_MOD.VALID_SOURCES
CatalogIngestionStore = _CI_MOD.CatalogIngestionStore
_snapshot_checksum = _CI_MOD._snapshot_checksum
find_forbidden_keys = _CI_MOD.find_forbidden_keys

EXPECTED_FIXTURE_SHA256 = "7edec85e1d14cf84d238fd3618c464b0f3ede714d8bd6271c10b052e259a79a8"

EXPECTED_CASE_NAMES = (
    "CI-001-FEED-REPLAY-ELIGIBLE",
    "CI-002-REPEATED-INPUT-IDEMPOTENT",
    "CI-003-IDENTIFIER-COLLISION",
    "CI-004-MALFORMED-MANIFEST",
    "CI-005-MISSING-CONSENT-METADATA",
    "CI-006-UNKNOWN-REDISTRIBUTION-RIGHTS",
    "CI-007-RAW-USER-RECORD-CANNOT-PROMOTE",
    "CI-008-SCHEMA-DRIFT",
    "CI-009-CHECKSUM-MISMATCH",
    "CI-010-PROVENANCE-INCOMPLETE",
    "CI-011-FORBIDDEN-KEYS-REFUSED",
    "CI-012-SUBMITTED-OBSERVED-INFERRED-DISTINCT",
    "CI-013-PROMOTE-ONLY-ELIGIBLE",
    "CI-014-PROMOTED-CARRIES-POLICY-AND-PROVENANCE",
    "CI-015-INVALID-SOURCE-REFUSED",
    "CI-016-UNKNOWN-LICENSE-QUARANTINED",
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

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _with_checksums(operation: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical snapshot SHA-256 checksums where fixture rows omit them."""
    payload = copy.deepcopy(operation)
    feed = payload.get("feed")
    if isinstance(feed, dict) and isinstance(feed.get("rows"), list):
        for row in feed["rows"]:
            if isinstance(row, dict) and isinstance(row.get("snapshot"), dict) and "checksum" not in row:
                row["checksum"] = _snapshot_checksum(row["snapshot"])
    return payload


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke CatalogIngestionStore.apply with network, subprocess, and file open blocked."""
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
        return store.apply(operation)


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    """Replay all operations in a single fixture case offline through a fresh store."""
    store = CatalogIngestionStore()
    results: list[dict[str, Any]] = []
    for op in case["ops"]:
        results.append(_apply_offline(store, _with_checksums(op)))
    return store, results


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


def _make_row(
    *,
    publisher_id: str = "pub-synth-example",
    package_id: str = "pkg-synth-example",
    source_id: str = "src-synth-example",
    source: str = "submitted",
    mapping_version: str = "1.0.0",
    snapshot: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    consent: dict[str, Any] | None = None,
    redistribution_policy: dict[str, Any] | None = None,
    raw: bool = False,
    checksum: str | None = None,
) -> dict[str, Any]:
    snap = (
        {"name": "Synthetic Package", "version": "1.0.0"}
        if snapshot is None
        else copy.deepcopy(snapshot)
    )
    prov = (
        {k: source for k in snap}
        if provenance is None
        else copy.deepcopy(provenance)
    )
    cons = {"metadata_consent": True} if consent is None else copy.deepcopy(consent)
    policy = (
        {"authorized": True, "license": "MIT"}
        if redistribution_policy is None
        else copy.deepcopy(redistribution_policy)
    )
    return {
        "publisher_id": publisher_id,
        "package_id": package_id,
        "source_id": source_id,
        "source": source,
        "mapping_version": mapping_version,
        "snapshot": snap,
        "checksum": _snapshot_checksum(snap) if checksum is None else checksum,
        "provenance": prov,
        "consent": cons,
        "redistribution_policy": policy,
        "raw": raw,
    }


def _assert_case_expectations(
    case: dict[str, Any], store: Any, results: list[dict[str, Any]]
) -> None:
    """Assert exact expected disposition, reason, stages, quarantine, and promotion state."""
    case_name = case["name"]
    ops = case["ops"]
    expects = case["expects"]
    assert len(results) == len(expects) == len(ops), case_name

    for pos, (op, result, expect) in enumerate(zip(ops, results, expects, strict=True)):
        label = f"{case_name} op[{pos}]"
        assert result["disposition"] == expect["disposition"], label
        assert result["reason"] == expect.get("reason", "ok"), label

        if result["disposition"] == "refused" and op.get("operation") == "ingest":
            assert len(store.stages) == 0, label
            assert len(store.catalog_rows) == 0, label
            continue

        stages = result.get("stages", [])
        if "stage_count" in expect:
            assert len(store.stages) == expect["stage_count"], label
        if "stage_count_still" in expect:
            assert len(store.stages) == expect["stage_count_still"], label
        if "idempotent_stages" in expect:
            idem = [s for s in stages if s["disposition"] == "idempotent"]
            assert len(idem) == expect["idempotent_stages"], label
        if expect.get("all_eligible"):
            eligible = [
                s
                for s in stages
                if s["disposition"] == "accepted" and not store.stages[s["stage_id"]]["quarantine"]
            ]
            assert len(eligible) == expect["stage_count"], label
        if "refused_stages" in expect:
            refused = [s for s in stages if s["disposition"] == "refused"]
            assert len(refused) == expect["refused_stages"], label
            if "refusal_reasons" in expect:
                assert [s["reason"] for s in refused] == expect["refusal_reasons"], label
        if "quarantined_stages" in expect:
            quarantined = [
                s
                for s in stages
                if s["disposition"] == "accepted" and store.stages[s["stage_id"]]["quarantine"]
            ]
            assert len(quarantined) == expect["quarantined_stages"], label
        if "quarantine_reasons" in expect:
            quarantined = [
                s
                for s in stages
                if s["disposition"] == "accepted" and store.stages[s["stage_id"]]["quarantine"]
            ]
            assert [
                store.stages[s["stage_id"]]["quarantine"] for s in quarantined
            ] == expect["quarantine_reasons"], label

        if op.get("operation") == "eligible":
            assert result["eligible"] is expect["eligible"], label
            assert result["reasons"] == expect["reasons"], label

        if op.get("operation") == "promote":
            if "promoted_count" in expect:
                assert len(result["promoted"]) == expect["promoted_count"], label
                assert len(store.catalog_rows) == expect["promoted_count"], label
            if "refused_count" in expect:
                assert len(result["refusals"]) == expect["refused_count"], label
            if "refusal_reasons" in expect:
                assert [r["reason"] for r in result["refusals"]] == expect["refusal_reasons"], label
            if expect.get("promoted_carry_policy"):
                for prom in result["promoted"]:
                    assert prom["redistribution_policy"]["authorized"] is True, label
                    assert prom["redistribution_policy"].get("license") == "MIT", label
            if expect.get("promoted_carry_provenance"):
                for prom in result["promoted"]:
                    assert prom["provenance"] == {"name": "inferred", "version": "inferred"}, label
            if expect.get("promoted_carry_checksum"):
                for prom in result["promoted"]:
                    assert HEX64_RE.fullmatch(prom["checksum"]), label
                    assert prom["checksum"] == _snapshot_checksum(prom["snapshot"]), label
            if expect.get("promoted_carry_mapping_version"):
                for prom in result["promoted"]:
                    assert prom["mapping_version"] == "1.0.0", label


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        README_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.is_file(), f"missing expected file: {required_path}"

    this_file = Path(__file__).resolve()
    matches = [p for p in ROOT.rglob(this_file.name) if ".git" not in p.parts]
    assert matches == [this_file], f"basename {this_file.name} is not globally unique: {matches}"

    for guarded_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "schemas" / "software-catalog",
        CONTRACT_DIR,
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if guarded_dir.is_dir():
            assert list(guarded_dir.rglob("__init__.py")) == [], (
                f"unexpected __init__.py under {guarded_dir}"
            )


def test_offline_stdlib_only_imports_and_no_secrets_in_deliverables() -> None:
    for py_path in (MODULE_PATH, PARENT_TEST_PATH):
        imports = _imported_top_level_modules(py_path)
        assert imports.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline imports in {py_path}: {imports & FORBIDDEN_OFFLINE_IMPORTS}"
        )

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert (test_imports - {"socket", "subprocess"}).isdisjoint(FORBIDDEN_OFFLINE_IMPORTS)

    for text_path in (FIXTURE_PATH, MODULE_PATH, SCHEMA_PATH, DOC_PATH, Path(__file__).resolve()):
        raw = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert pat.search(raw) is None, f"secret-like pattern matched in {text_path}"

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    walked_keys = _walk_keys(FIXTURE)
    assert walked_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"unexpected credential keys in fixture: {walked_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_fixture_metadata_digest_schema_docs_and_replay_determinism() -> None:
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["fixture_id"] == "uad.catalog-ingestion.v1"
    assert FIXTURE["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE["collection"] == COLLECTION == "software_catalog"

    actual_names = tuple(case["name"] for case in CASES)
    assert actual_names == EXPECTED_CASE_NAMES
    assert len(actual_names) == len(set(actual_names)) == 16

    assert SCHEMA["contract_version"] == CONTRACT_VERSION
    row_schema = SCHEMA["properties"]["feed"]["properties"]["rows"]["items"]
    assert set(row_schema["properties"]["source"]["enum"]) == set(VALID_SOURCES)
    assert set(row_schema["properties"]["mapping_version"]["enum"]) == set(
        SUPPORTED_MAPPING_VERSIONS
    )
    id_pattern = re.compile(row_schema["properties"]["publisher_id"]["pattern"])
    required_row_keys = set(row_schema["required"])
    allowed_row_keys = set(row_schema["properties"].keys())

    # Validate normal fixture rows against catalog-ingestion.schema.json field rules.
    for case in CASES:
        if case["name"] in ("CI-004-MALFORMED-MANIFEST", "CI-005-MISSING-CONSENT-METADATA", "CI-008-SCHEMA-DRIFT", "CI-015-INVALID-SOURCE-REFUSED"):
            continue
        for op in case["ops"]:
            if op.get("operation") != "ingest":
                continue
            enriched = _with_checksums(op)
            for row in enriched["feed"]["rows"]:
                assert set(row.keys()).issubset(allowed_row_keys), case["name"]
                assert required_row_keys.issubset(row.keys()), case["name"]
                for id_key in ("publisher_id", "package_id", "source_id"):
                    assert id_pattern.fullmatch(row[id_key]), f"{case['name']} {id_key}"

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "catalog-ingestion.json" in prompt_text
    assert "catalog-ingestion.json" in doc_text
    for case_name in EXPECTED_CASE_NAMES:
        short_id = "-".join(case_name.split("-")[:2])
        assert short_id in doc_text, f"{short_id} missing from {DOC_PATH}"
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    run1 = [_replay_case(case) for case in CASES]
    run2 = [_replay_case(case) for case in CASES]
    assert [r[1] for r in run1] == [r[1] for r in run2]
    assert [r[0].stages for r in run1] == [r[0].stages for r in run2]
    assert [r[0].catalog_rows for r in run1] == [r[0].catalog_rows for r in run2]


# ------------------------------------------------------------------ fixture replay


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_replay_fixture_case_exact_expectations(case_name: str) -> None:
    case = CASES_BY_NAME[case_name]
    store, results = _replay_case(case)
    _assert_case_expectations(case, store, results)

    # Quarantined/refused-only cases must leave catalog_rows empty.
    if case_name in {
        "CI-003-IDENTIFIER-COLLISION",
        "CI-004-MALFORMED-MANIFEST",
        "CI-005-MISSING-CONSENT-METADATA",
        "CI-006-UNKNOWN-REDISTRIBUTION-RIGHTS",
        "CI-007-RAW-USER-RECORD-CANNOT-PROMOTE",
        "CI-008-SCHEMA-DRIFT",
        "CI-009-CHECKSUM-MISMATCH",
        "CI-010-PROVENANCE-INCOMPLETE",
        "CI-011-FORBIDDEN-KEYS-REFUSED",
        "CI-015-INVALID-SOURCE-REFUSED",
    }:
        assert store.catalog_rows == {}, case_name


# ------------------------------------------------------------------ ST01 invariants


def test_idempotent_replay_and_identifier_collision_invariants() -> None:
    store = CatalogIngestionStore()
    row = _make_row(
        publisher_id="pub-synth-idem",
        package_id="pkg-synth-idem",
        source_id="src-synth-idem",
    )
    first = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [row]}})
    assert first == {
        "disposition": "accepted",
        "reason": "ok",
        "stages": [{"disposition": "accepted", "reason": "ok", "stage_id": "stage-1"}],
    }

    for _ in range(3):
        rep = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [copy.deepcopy(row)]}})
        assert rep == {
            "disposition": "accepted",
            "reason": "ok",
            "stages": [{"disposition": "idempotent", "reason": "ok", "stage_id": "stage-1"}],
        }
        assert len(store.stages) == 1

    # Changed snapshot for the exact same (publisher_id, package_id, source_id) collides.
    colliding = _make_row(
        publisher_id="pub-synth-idem",
        package_id="pkg-synth-idem",
        source_id="src-synth-idem",
        snapshot={"name": "Synthetic Package", "version": "9.9.9-collided"},
    )
    coll_res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [colliding]}})
    coll_stage_id = coll_res["stages"][0]["stage_id"]
    assert coll_stage_id == "stage-5"
    assert store.stages[coll_stage_id]["quarantine"] == ["identifier_collision"]

    elig_orig = _apply_offline(store, {"operation": "eligible", "stage_id": "stage-1"})
    elig_coll = _apply_offline(store, {"operation": "eligible", "stage_id": coll_stage_id})
    assert elig_orig == {"disposition": "accepted", "reason": "ok", "eligible": True, "reasons": []}
    assert elig_coll == {
        "disposition": "accepted",
        "reason": "ok",
        "eligible": False,
        "reasons": ["identifier_collision"],
    }

    prom = _apply_offline(store, {"operation": "promote", "stage_ids": ["stage-1", coll_stage_id]})
    assert prom["disposition"] == "accepted"
    assert len(prom["promoted"]) == 1
    assert prom["promoted"][0]["promoted_from"] == "stage-1"
    assert prom["refusals"] == [
        {
            "stage_id": coll_stage_id,
            "reason": "row_not_eligible",
            "reasons": ["identifier_collision"],
        }
    ]
    assert list(store.catalog_rows.keys()) == ["stage-1"]


def test_claim_origins_distinct_and_source_and_mapping_guards() -> None:
    store = CatalogIngestionStore()
    rows = [
        _make_row(source_id=f"src-synth-{origin}", source=origin)
        for origin in VALID_SOURCES
    ]
    res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": rows}})
    assert res["disposition"] == "accepted"
    assert len(store.stages) == 3
    assert [store.stages[f"stage-{i}"]["source"] for i in (1, 2, 3)] == list(VALID_SOURCES)

    prom = _apply_offline(
        store, {"operation": "promote", "stage_ids": ["stage-1", "stage-2", "stage-3"]}
    )
    assert prom["disposition"] == "accepted"
    assert len(prom["promoted"]) == 3
    assert [p["source"] for p in prom["promoted"]] == list(VALID_SOURCES)

    # Unsupported sources are refused at row level without staging.
    before_stages = len(store.stages)
    for bad_source in ("guessed", "manual", "", None):
        bad_row = _make_row(source_id="src-synth-bad-src", source=bad_source)  # type: ignore[arg-type]
        bad_res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [bad_row]}})
        assert bad_res == {
            "disposition": "accepted",
            "reason": "ok",
            "stages": [{"disposition": "refused", "reason": "invalid_source"}],
        }

    assert len(store.stages) == before_stages

    # Drifted mapping_version stages as quarantined (schema_drift) and never promotes.
    for idx, bad_ver in enumerate(("0.9.0", "2.0.0", "", None), start=1):
        drift_row = _make_row(
            source_id=f"src-synth-drift-{idx}",
            mapping_version=bad_ver,  # type: ignore[arg-type]
        )
        drift_res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [drift_row]}})
        assert drift_res["disposition"] == "accepted"
        assert [s["disposition"] for s in drift_res["stages"]] == ["accepted"]
        drift_sid = drift_res["stages"][0]["stage_id"]
        assert store.stages[drift_sid]["quarantine"] == ["schema_drift"]
        drift_prom = _apply_offline(store, {"operation": "promote", "stage_ids": [drift_sid]})
        assert drift_prom["disposition"] == "refused"
        assert drift_prom["refusals"] == [
            {"stage_id": drift_sid, "reason": "row_not_eligible", "reasons": ["schema_drift"]}
        ]
    assert len(store.stages) == before_stages + 4
    assert len(store.catalog_rows) == 3


def test_quarantine_gates_for_consent_redistribution_raw_checksum_and_provenance() -> None:
    store = CatalogIngestionStore()

    cases = [
        # (description, row_overrides, expected_quarantine_reasons)
        (
            "missing consent dict",
            {"consent": None},
            ["consent_metadata_missing"],
        ),
        (
            "false metadata_consent",
            {"consent": {"metadata_consent": False}},
            ["consent_metadata_missing"],
        ),
        (
            "unknown redistribution rights",
            {"redistribution_policy": {"authorized": "unknown", "license": "MIT"}},
            ["redistribution_rights_unknown"],
        ),
        (
            "unauthorized false redistribution policy",
            {"redistribution_policy": {"authorized": False, "license": "MIT"}},
            ["redistribution_rights_unknown"],
        ),
        (
            "authorized policy with unknown license",
            {"redistribution_policy": {"authorized": True, "license": "unknown"}},
            ["license_unknown"],
        ),
        (
            "authorized policy with no license",
            {"redistribution_policy": {"authorized": True}},
            ["license_unknown"],
        ),
        (
            "schema drift",
            {"mapping_version": "9.9.9"},
            ["schema_drift"],
        ),
        (
            "raw user record",
            {"raw": True},
            ["raw_user_record"],
        ),
        (
            "missing checksum",
            {"checksum": ""},
            ["checksum_mismatch"],
        ),
        (
            "wrong checksum",
            {"checksum": "0" * 64},
            ["checksum_mismatch"],
        ),
        (
            "empty provenance",
            {"provenance": {}},
            ["provenance_incomplete"],
        ),
        (
            "partial provenance",
            {"provenance": {"name": "submitted"}},
            ["provenance_incomplete"],
        ),
        (
            "combined multiple quarantine conditions",
            {
                "raw": True,
                "consent": {},
                "redistribution_policy": {"authorized": "unknown"},
                "provenance": {"name": "submitted"},
                "checksum": "wrong-test-checksum",
                "mapping_version": "2.0.0",
            },
            [
                "checksum_mismatch",
                "consent_metadata_missing",
                "license_unknown",
                "provenance_incomplete",
                "raw_user_record",
                "redistribution_rights_unknown",
                "schema_drift",
            ],
        ),
    ]

    stage_ids: list[str] = []
    for idx, (desc, overrides, expected_reasons) in enumerate(cases, start=1):
        row = _make_row(package_id=f"pkg-synth-q-{idx}", source_id=f"src-synth-q-{idx}")
        for k, v in overrides.items():
            if v is None and k == "consent":
                row.pop("consent", None)
            else:
                row[k] = v
        ing = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [row]}})
        assert ing["disposition"] == "accepted", desc
        sid = ing["stages"][0]["stage_id"]
        stage_ids.append(sid)
        assert store.stages[sid]["quarantine"] == expected_reasons, desc

        elig = _apply_offline(store, {"operation": "eligible", "stage_id": sid})
        assert elig == {
            "disposition": "accepted",
            "reason": "ok",
            "eligible": False,
            "reasons": expected_reasons,
        }, desc

    prom = _apply_offline(store, {"operation": "promote", "stage_ids": stage_ids})
    assert prom["disposition"] == "refused"
    assert prom["reason"] == "row_not_eligible"
    assert prom["promoted"] == []
    assert len(prom["refusals"]) == len(stage_ids)
    assert store.catalog_rows == {}

    # Sanity check: every documented quarantine reason except identifier_collision (covered in
    # test_idempotent_replay_and_identifier_collision_invariants) is exercised above.
    exercised = {r for _, _, reasons in cases for r in reasons}
    assert set(QUARANTINE_REASONS) - {"identifier_collision"} <= exercised


@pytest.mark.parametrize("forbidden_sub", FORBIDDEN_KEY_SUBSTRINGS)
def test_forbidden_user_and_device_keys_refused_at_any_depth(forbidden_sub: str) -> None:
    store = CatalogIngestionStore()
    variants = (
        f"{forbidden_sub}_id",
        f"nested-{forbidden_sub}-tag",
        f"Test{forbidden_sub.capitalize()}Ref",
    )
    for key in variants:
        assert key in find_forbidden_keys({"meta": [{"deep": {key: "synthetic-placeholder"}}]})

        bad_row = _make_row(
            snapshot={"name": "Synthetic Tool", "version": "1.0.0", "extra": {key: "fake-value"}},
            provenance={"name": "submitted", "version": "submitted", "extra": "submitted"},
        )
        res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [bad_row]}})
        assert res["disposition"] == "refused"
        assert res["reason"] == "forbidden_keys_found"
        assert key in res["keys"]

    assert store.stages == {}
    assert store.catalog_rows == {}


def test_malformed_manifest_and_unknown_operation_or_stage_refusals() -> None:
    store = CatalogIngestionStore()

    for bad_feed_op in (
        {"operation": "ingest"},
        {"operation": "ingest", "feed": None},
        {"operation": "ingest", "feed": []},
        {"operation": "ingest", "feed": {}},
        {"operation": "ingest", "feed": {"rows": []}},
        {"operation": "ingest", "feed": {"rows": "not-a-list"}},
    ):
        assert _apply_offline(store, bad_feed_op) == {
            "disposition": "refused",
            "reason": "malformed_manifest",
        }

    for bad_row in (
        "not-a-dict",
        {"package_id": "p", "source_id": "s", "source": "submitted", "mapping_version": "1.0.0", "snapshot": {"a": 1}},
        {"publisher_id": "pub", "source_id": "s", "source": "submitted", "mapping_version": "1.0.0", "snapshot": {"a": 1}},
        {"publisher_id": "pub", "package_id": "p", "source": "submitted", "mapping_version": "1.0.0", "snapshot": {"a": 1}},
        {"publisher_id": "pub", "package_id": "p", "source_id": "s", "source": "submitted", "mapping_version": "1.0.0", "snapshot": {}},
        {"publisher_id": "pub", "package_id": "p", "source_id": "s", "source": "submitted", "mapping_version": "1.0.0", "snapshot": []},
    ):
        res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [bad_row]}})
        assert res == {
            "disposition": "accepted",
            "reason": "ok",
            "stages": [{"disposition": "refused", "reason": "malformed_manifest"}],
        }

    assert _apply_offline(store, {"operation": "eligible", "stage_id": "stage-missing"}) == {
        "disposition": "refused",
        "reason": "unknown_stage_id",
    }

    assert _apply_offline(store, {"operation": "promote", "stage_id": "stage-missing"}) == {
        "disposition": "refused",
        "reason": "row_not_eligible",
        "promoted": [],
        "refusals": [{"stage_id": "stage-missing", "reason": "unknown_stage_id"}],
    }

    for unknown_op in ("delete", "upsert", "", None):
        assert _apply_offline(store, {"operation": unknown_op}) == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }
    assert store.stages == {}
    assert store.catalog_rows == {}


# ------------------------------------------------------------------ negative controls


def _fixture_replay_fails() -> bool:
    """Return True when any fixture case no longer matches its expectations."""
    for case in CASES:
        try:
            store, results = _replay_case(case)
            _assert_case_expectations(case, store, results)
        except AssertionError:
            return True
    return False


def test_negative_control_unpatched_contract_passes_fixture() -> None:
    assert _fixture_replay_fails() is False


def test_negative_control_promoting_unknown_license_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    # A weakened contract that reads only ``authorized`` (the old behaviour) must fail CI-016.
    monkeypatch.setattr(_CI_MOD, "license_is_known", lambda policy: True)
    assert _fixture_replay_fails()


def test_negative_control_refusing_drift_instead_of_quarantine_is_caught(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A weakened contract that refuses drifted rows (the old behaviour) must fail CI-008.
    original = _CI_MOD.CatalogIngestionStore._stage_row

    def refuse_drift(self: Any, row: Any) -> dict[str, Any]:
        if isinstance(row, dict) and row.get("mapping_version") not in SUPPORTED_MAPPING_VERSIONS:
            return {"disposition": "refused", "reason": "schema_drift"}
        return original(self, row)

    monkeypatch.setattr(_CI_MOD.CatalogIngestionStore, "_stage_row", refuse_drift)
    assert _fixture_replay_fails()


def test_negative_control_accepting_drifted_mapping_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_CI_MOD, "SUPPORTED_MAPPING_VERSIONS", ("1.0.0", "9.9.9"))
    assert _fixture_replay_fails()


def test_drifted_first_stage_does_not_block_a_corrected_row() -> None:
    """A schema_drift stage is kept for review but is not an identity baseline."""
    store = CatalogIngestionStore()
    ids = {
        "publisher_id": "pub-synth-drift",
        "package_id": "pkg-synth-drift",
        "source_id": "src-synth-drift",
    }
    drifted = _make_row(**ids, mapping_version="9.9.9")
    first = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [drifted]}})
    drift_stage = first["stages"][0]["stage_id"]
    assert store.stages[drift_stage]["quarantine"] == ["schema_drift"]

    # Re-staging the same drifted row is idempotent.
    again = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [copy.deepcopy(drifted)]}})
    assert again["stages"][0] == {"disposition": "idempotent", "reason": "ok", "stage_id": drift_stage}

    # The corrected row does not collide with the drifted stage and can promote.
    corrected = _make_row(**ids)
    fixed = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [corrected]}})
    fixed_stage = fixed["stages"][0]["stage_id"]
    assert fixed_stage != drift_stage
    assert store.stages[fixed_stage]["quarantine"] == []
    elig = _apply_offline(store, {"operation": "eligible", "stage_id": fixed_stage})
    assert elig == {"disposition": "accepted", "reason": "ok", "eligible": True, "reasons": []}

    # The corrected stage is now the baseline: a re-stage is idempotent, a new snapshot collides.
    replay = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [copy.deepcopy(corrected)]}})
    assert replay["stages"][0] == {"disposition": "idempotent", "reason": "ok", "stage_id": fixed_stage}
    changed = _make_row(**ids, snapshot={"name": "Synthetic Package", "version": "2.0.0"})
    coll = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [changed]}})
    assert store.stages[coll["stages"][0]["stage_id"]]["quarantine"] == ["identifier_collision"]


def test_replayed_collision_row_is_idempotent() -> None:
    """A replay of a stored collision row returns its stage; it does not stack collisions."""
    store = CatalogIngestionStore()
    ids = {
        "publisher_id": "pub-synth-replay",
        "package_id": "pkg-synth-replay",
        "source_id": "src-synth-replay",
    }
    first = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [_make_row(**ids)]}})
    base_stage = first["stages"][0]["stage_id"]
    v2 = _make_row(**ids, snapshot={"name": "Synthetic Package", "version": "2.0.0"})
    coll = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [v2]}})
    coll_stage = coll["stages"][0]["stage_id"]
    assert store.stages[coll_stage]["quarantine"] == ["identifier_collision"]

    again = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [copy.deepcopy(v2)]}})
    assert again["stages"][0] == {"disposition": "idempotent", "reason": "ok", "stage_id": coll_stage}
    original = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [_make_row(**ids)]}})
    assert original["stages"][0] == {"disposition": "idempotent", "reason": "ok", "stage_id": base_stage}
    assert len(store.stages) == 2


def test_row_with_other_declared_checksum_is_not_a_replay() -> None:
    """A row that differs only in its declared checksum stages on its own; it is not idempotent."""
    store = CatalogIngestionStore()
    ids = {
        "publisher_id": "pub-synth-declared",
        "package_id": "pkg-synth-declared",
        "source_id": "src-synth-declared",
    }
    first = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [_make_row(**ids)]}})
    clean_stage = first["stages"][0]["stage_id"]
    assert store.stages[clean_stage]["quarantine"] == []

    bad = _make_row(**ids, checksum="0" * 64)
    res = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [bad]}})
    bad_stage = res["stages"][0]["stage_id"]
    assert res["stages"][0]["disposition"] == "accepted"
    assert bad_stage != clean_stage
    assert "checksum_mismatch" in store.stages[bad_stage]["quarantine"]
    assert store.stages[clean_stage]["quarantine"] == []

    again = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [_make_row(**ids)]}})
    assert again["stages"][0] == {"disposition": "idempotent", "reason": "ok", "stage_id": clean_stage}
    replay_bad = _apply_offline(store, {"operation": "ingest", "feed": {"rows": [copy.deepcopy(bad)]}})
    assert replay_bad["stages"][0] == {"disposition": "idempotent", "reason": "ok", "stage_id": bad_stage}
