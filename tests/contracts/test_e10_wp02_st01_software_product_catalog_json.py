"""Offline contract tests for UAD-E10-WP02-T01-ST01 (#690).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/software-product-catalog.json`` against
the real module at
``schemas/software-catalog/software-product-catalog/software_product_catalog.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, runtime socket guard,
  zero real secrets, and deterministic SHA-256 fixture digest.
- Replays all 17 planned fixture cases (SP-001 through SP-017) sequentially
  and in isolated/prerequisite-seeded runs, checking exact disposition, reason,
  forbidden fields, lineage, claim origins, and JSON schema conformance.
- Verifies ST01 invariants and edge cases against ``SoftwareProductCatalogStore``,
  ``_product_id``, and ``find_forbidden_keys``:
  * Same title from two independent publishers yields distinct durable identities
  * Upstream project, fork, and repack/distribution carry distinct durable
    uuid5 identities with explicit lineage
  * Spoofed display names never merge into an existing product
  * Zero user/device installation state in ``software_catalog`` at any depth,
    and collection boundary enforcement against ``user_data`` / ``hardware_catalog``
  * Distinct ``submitted`` / ``observed`` / ``inferred`` claim origins without
    mutating product identity
  * Fail-closed refusal invariants on malformed inputs, missing evidence,
    unknown products, self-lineage, invalid kinds/relationships/origins,
    duplicate scope, and unknown operations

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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "software-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "software-product-catalog.json"
)
MODULE_DIR = ROOT / "schemas" / "software-catalog" / "software-product-catalog"
MODULE_PATH = MODULE_DIR / "software_product_catalog.py"
SCHEMA_PATH = MODULE_DIR / "software-product-catalog.schema.json"
PARENT_TEST_PATH = MODULE_DIR / "test_software_product_catalog.py"
README_PATH = MODULE_DIR / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "software-product-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP02-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP02-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_FIXTURE_SHA256 = "9af1df41f1e6bf0bd3e024021f80ba4a2ceff723a898fd417dd635f598e5cb87"

EXPECTED_CASE_IDS = (
    "SP-001-REGISTER-UPSTREAM",
    "SP-002-SAME-TITLE-TWO-PUBLISHERS-DISTINCT",
    "SP-003-FORK-DISTINCT-IDENTITY-WITH-LINEAGE",
    "SP-004-REPACK-DISTRIBUTION-DISTINCT",
    "SP-005-SPOOFED-DISPLAY-NAME-STAYS-SEPARATE",
    "SP-006-SAME-SLUG-DIFFERENT-KIND-DISTINCT",
    "SP-007-INSTALL-STATE-REFUSED",
    "SP-008-NESTED-INSTALL-REFUSED",
    "SP-009-WRONG-COLLECTION-REFUSED",
    "SP-010-MISSING-EVIDENCE-REFUSED",
    "SP-011-CLAIM-ORIGINS-DISTINCT",
    "SP-012-OBSERVED-CLAIM-APPENDED",
    "SP-013-INVALID-CLAIM-ORIGIN-REFUSED",
    "SP-014-LINEAGE-WITHOUT-RELATIONSHIP-REFUSED",
    "SP-015-LINEAGE-UNKNOWN-PRODUCT-REFUSED",
    "SP-016-DUPLICATE-PRODUCT-SCOPE-REFUSED",
    "SP-017-INVALID-PRODUCT-KIND-REFUSED",
)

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

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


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


catalog_mod = _load_module("uad_e10_wp02_st01_software_product_catalog", MODULE_PATH)
parent_test_mod = _load_module("uad_e10_wp02_t01_software_product_catalog_test", PARENT_TEST_PATH)

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["cases"]
}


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


def _assert_uuid_str(value: Any, label: str) -> None:
    assert isinstance(value, str), f"{label} must be str"
    parsed = uuid.UUID(value)
    assert str(parsed) == value, f"{label} must be canonical lowercase uuid"


def _assert_iso_utc(value: Any, label: str) -> None:
    assert isinstance(value, str) and ISO_UTC_RE.fullmatch(value), (
        f"{label} must be ISO-8601 UTC timestamp, got {value!r}"
    )


def _assert_record_conforms_to_schema(record: dict[str, Any], case_id: str) -> None:
    """Verify accepted output record satisfies software-product-catalog.schema.json."""
    top_req = set(SCHEMA["required"])
    assert set(record.keys()) == top_req, f"{case_id}: top-level keys mismatch"
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"]

    product = record["product"]
    prod_schema = SCHEMA["properties"]["product"]
    prod_props = prod_schema["properties"]
    assert set(product.keys()) == set(prod_schema["required"]), f"{case_id}: product keys mismatch"

    _assert_uuid_str(product["product_id"], f"{case_id}.product_id")
    assert isinstance(product["publisher_id"], str) and len(product["publisher_id"]) >= 1
    assert isinstance(product["product_slug"], str) and len(product["product_slug"]) >= 1
    assert isinstance(product["title"], str) and len(product["title"]) >= 1
    assert product["product_kind"] in prod_props["product_kind"]["enum"]
    _assert_iso_utc(product["registered_at"], f"{case_id}.registered_at")

    lineage = product["lineage"]
    lineage_schema = prod_props["lineage"]
    if lineage is not None:
        assert isinstance(lineage, dict)
        assert set(lineage.keys()) == set(lineage_schema["required"])
        _assert_uuid_str(lineage["derived_from"], f"{case_id}.lineage.derived_from")
        assert lineage["relationship"] in lineage_schema["properties"]["relationship"]["enum"]
        _assert_iso_utc(lineage["recorded_at"], f"{case_id}.lineage.recorded_at")

    lic_schema = prod_props["license_claims"]["items"]
    assert isinstance(product["license_claims"], list)
    for idx, lic in enumerate(product["license_claims"]):
        assert set(lic.keys()) == set(lic_schema["required"])
        assert isinstance(lic["license"], str) and len(lic["license"]) >= 1
        assert lic["spdx_id"] is None or isinstance(lic["spdx_id"], str)
        assert lic["verification_state"] in lic_schema["properties"]["verification_state"]["enum"], (
            f"{case_id}: bad verification_state at license_claims[{idx}]"
        )

    claim_schema = prod_props["claims"]["items"]
    assert isinstance(product["claims"], list)
    for claim in product["claims"]:
        assert set(claim.keys()) == set(claim_schema["required"])
        assert isinstance(claim["claim_id"], str) and len(claim["claim_id"]) >= 1
        assert isinstance(claim["field"], str) and len(claim["field"]) >= 1
        assert claim["claim_origin"] in claim_schema["properties"]["claim_origin"]["enum"]
        assert isinstance(claim["source_id"], str) and len(claim["source_id"]) >= 1
        _assert_iso_utc(claim["recorded_at"], f"{case_id}.claims.recorded_at")

    ev_schema = prod_props["evidence"]
    ev_item_schema = ev_schema["items"]
    assert isinstance(product["evidence"], list)
    assert len(product["evidence"]) >= ev_schema["minItems"]
    for ev in product["evidence"]:
        assert set(ev.keys()) == set(ev_item_schema["required"])
        assert isinstance(ev["source_id"], str) and len(ev["source_id"]) >= 1
        assert isinstance(ev["source_type"], str) and len(ev["source_type"]) >= 1
        _assert_iso_utc(ev["recorded_at"], f"{case_id}.evidence.recorded_at")


def _minimal_register_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "target_collection": "software_catalog",
        "operation": "register_product",
        "publisher_id": "pub-synth-example",
        "product_slug": "synth-example-tool",
        "title": "Synth Example Tool",
        "product_kind": "upstream_project",
        "registered_at": "2026-02-01T00:00:00Z",
        "evidence": [
            {
                "source_id": "synthetic:example-registry",
                "recorded_at": "2026-02-01T00:00:00Z",
            }
        ],
    }
    op.update(overrides)
    return op


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        MODULE_PATH,
        SCHEMA_PATH,
        PARENT_TEST_PATH,
        README_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.is_file(), f"missing deliverable/reference: {required_path}"

    this_file = Path(__file__).resolve()
    matches = list((ROOT / "tests").rglob(this_file.name))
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
            init_files = list(guarded_dir.rglob("__init__.py"))
            assert init_files == [], f"unexpected __init__.py under {guarded_dir}: {init_files}"


def test_offline_stdlib_only_imports_and_no_real_secrets() -> None:
    mod_imports = _imported_top_level_modules(MODULE_PATH)
    assert mod_imports.isdisjoint(FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden offline imports in {MODULE_PATH}: {mod_imports & FORBIDDEN_OFFLINE_IMPORTS}"
    )

    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert "socket" in test_imports  # used only for _block_network monkeypatch
    assert (test_imports - {"socket"}).isdisjoint(FORBIDDEN_OFFLINE_IMPORTS)

    for text_path in (FIXTURE_PATH, MODULE_PATH, Path(__file__).resolve()):
        raw = text_path.read_text(encoding="utf-8")
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert rx.search(raw) is None, f"secret-like pattern matched in {text_path}"

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    walked_keys = _walk_keys(FIXTURE)
    assert walked_keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), (
        f"unexpected credential keys in fixture: {walked_keys & FORBIDDEN_CREDENTIAL_KEYS}"
    )


def test_fixture_digest_metadata_and_ordered_case_ids() -> None:
    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    assert FIXTURE["fixture_id"] == "uad.software-product-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"

    actual_ids = tuple(case["case_id"] for case in FIXTURE["cases"])
    assert actual_ids == EXPECTED_CASE_IDS
    assert len(actual_ids) == 17


def test_schema_contract_matches_module_vocabularies() -> None:
    assert SCHEMA["properties"]["contract_version"]["const"] == catalog_mod.CONTRACT_VERSION
    assert SCHEMA["properties"]["collection"]["const"] == catalog_mod.COLLECTION

    prod_props = SCHEMA["properties"]["product"]["properties"]
    assert set(prod_props["product_kind"]["enum"]) == catalog_mod.VALID_PRODUCT_KINDS
    assert (
        set(prod_props["lineage"]["properties"]["relationship"]["enum"])
        == catalog_mod.VALID_RELATIONSHIPS
    )
    assert (
        set(prod_props["claims"]["items"]["properties"]["claim_origin"]["enum"])
        == catalog_mod.VALID_CLAIM_ORIGINS
    )
    assert (
        set(prod_props["license_claims"]["items"]["properties"]["verification_state"]["enum"])
        == catalog_mod.VALID_VERIFICATION_STATES
    )
    assert prod_props["evidence"]["minItems"] == 1


# ------------------------------------------------------------------ sequential replay


def test_full_fixture_replay_against_store_and_schema() -> None:
    store = catalog_mod.SoftwareProductCatalogStore()
    products_by_case: dict[str, str] = {}

    for case in FIXTURE["cases"]:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "derived_from_case" in payload:
            payload["derived_from"] = products_by_case[payload.pop("derived_from_case")]
        if "product_id_case" in payload:
            payload["product_id"] = products_by_case[payload.pop("product_id_case")]

        result = store.apply(payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            assert "record" not in result, case_id
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result["record"]
        _assert_record_conforms_to_schema(record, case_id)
        product = record["product"]

        if payload.get("operation", "register_product") == "register_product":
            expected_id = catalog_mod._product_id(
                payload["publisher_id"],
                payload["product_slug"].strip().lower(),
                payload.get("product_kind", "upstream_project"),
            )
            assert product["product_id"] == expected_id, case_id

        if expected.get("product_id_present"):
            assert product["product_id"], case_id
            products_by_case[case_id] = product["product_id"]
        elif payload.get("operation", "register_product") == "register_product":
            products_by_case[case_id] = product["product_id"]

        if "product_kind" in expected:
            assert product["product_kind"] == expected["product_kind"], case_id
        if "license_states" in expected:
            assert [c["verification_state"] for c in product["license_claims"]] == expected[
                "license_states"
            ], case_id
        if "distinct_product_from_case" in expected:
            assert product["product_id"] != products_by_case[expected["distinct_product_from_case"]], (
                case_id
            )
        if "same_product_id_as_case" in expected:
            assert product["product_id"] == products_by_case[expected["same_product_id_as_case"]], (
                case_id
            )
        if "lineage_relationship" in expected:
            assert product["lineage"] is not None, case_id
            assert product["lineage"]["relationship"] == expected["lineage_relationship"], case_id
            if "derived_from" in payload:
                assert product["lineage"]["derived_from"] == payload["derived_from"], case_id
        if expected.get("no_lineage"):
            assert product["lineage"] is None, case_id
        if "claim_origins" in expected:
            assert [c["claim_origin"] for c in product["claims"]] == expected["claim_origins"], (
                case_id
            )

    # Exactly 6 distinct products registered (SP-001 through SP-006);
    # refused cases never mutate store, and add_claim updates SP-001 in place.
    assert len(store.products) == 6
    sp001_id = products_by_case["SP-001-REGISTER-UPSTREAM"]
    assert [c["claim_origin"] for c in store.products[sp001_id]["product"]["claims"]] == [
        "submitted",
        "observed",
    ]


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_individual_fixture_case_isolated_replay(case_id: str) -> None:
    """Replay every fixture case in its own isolated store (seeding prerequisites when needed)."""
    store = catalog_mod.SoftwareProductCatalogStore()
    products_by_case: dict[str, str] = {}

    def _seed_case(dep_id: str) -> None:
        if dep_id in products_by_case:
            return
        dep_case = CASES_BY_ID[dep_id]
        dep_payload = copy.deepcopy(dep_case["input"])
        if "derived_from_case" in dep_payload:
            _seed_case(dep_payload["derived_from_case"])
            dep_payload["derived_from"] = products_by_case[dep_payload.pop("derived_from_case")]
        if "product_id_case" in dep_payload:
            _seed_case(dep_payload["product_id_case"])
            dep_payload["product_id"] = products_by_case[dep_payload.pop("product_id_case")]
        dep_res = store.apply(dep_payload)
        assert dep_res["disposition"] == "accepted", dep_id
        products_by_case[dep_id] = dep_res["record"]["product"]["product_id"]

    # SP-012 expects SP-011's submitted claim already on SP-001; SP-016 expects SP-001 registered.
    if case_id == "SP-012-OBSERVED-CLAIM-APPENDED":
        _seed_case("SP-001-REGISTER-UPSTREAM")
        _seed_case("SP-011-CLAIM-ORIGINS-DISTINCT")
    elif case_id == "SP-016-DUPLICATE-PRODUCT-SCOPE-REFUSED":
        _seed_case("SP-001-REGISTER-UPSTREAM")

    case = CASES_BY_ID[case_id]
    payload = copy.deepcopy(case["input"])
    if "derived_from_case" in payload:
        _seed_case(payload["derived_from_case"])
        payload["derived_from"] = products_by_case[payload.pop("derived_from_case")]
    if "product_id_case" in payload:
        _seed_case(payload["product_id_case"])
        payload["product_id"] = products_by_case[payload.pop("product_id_case")]

    result = store.apply(payload)
    expected = case["expected"]
    assert result["disposition"] == expected["disposition"]
    assert result["reason"] == expected["reason"]
    if expected["disposition"] == "refused":
        if "forbidden_fields" in expected:
            assert result.get("forbidden_fields") == expected["forbidden_fields"]
    else:
        _assert_record_conforms_to_schema(result["record"], case_id)


# ------------------------------------------------------------------ ST01 invariants & edge cases


def test_same_title_independent_publishers_and_spoofed_display_name() -> None:
    store = catalog_mod.SoftwareProductCatalogStore()
    upstream = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-upstream",
            product_slug="synth-editor",
            title="Synth Editor",
        )
    )
    other = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-other",
            product_slug="synth-editor",
            title="Synth Editor",
        )
    )
    spoofer = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-spoofer",
            product_slug="synth-editor",
            title="Synth Editor",
        )
    )

    ids = {
        upstream["record"]["product"]["product_id"],
        other["record"]["product"]["product_id"],
        spoofer["record"]["product"]["product_id"],
    }
    assert len(ids) == 3
    assert len(store.products) == 3
    assert spoofer["record"]["product"]["lineage"] is None


def test_upstream_fork_repack_and_distribution_lineage_variants() -> None:
    store = catalog_mod.SoftwareProductCatalogStore()
    upstream = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-origin",
            product_slug="Synth-Editor",
            title="  Synth Editor  ",
            product_kind="upstream_project",
        )
    )
    upstream_id = upstream["record"]["product"]["product_id"]
    assert upstream["record"]["product"]["product_slug"] == "synth-editor"
    assert upstream["record"]["product"]["title"] == "Synth Editor"

    fork = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-forker",
            product_slug="synth-editor",
            title="Synth Editor Fork",
            product_kind="fork",
            derived_from=upstream_id,
            relationship="fork",
        )
    )
    repack = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-distro",
            product_slug="synth-editor",
            title="Synth Editor Repack",
            product_kind="distribution",
            derived_from=upstream_id,
            relationship="repack",
        )
    )
    distro = store.apply(
        _minimal_register_op(
            publisher_id="pub-synth-distro-2",
            product_slug="synth-editor",
            title="Synth Editor Distro",
            product_kind="distribution",
            derived_from=upstream_id,
            relationship="distribution",
        )
    )

    all_ids = {
        upstream_id,
        fork["record"]["product"]["product_id"],
        repack["record"]["product"]["product_id"],
        distro["record"]["product"]["product_id"],
    }
    assert len(all_ids) == 4
    assert fork["record"]["product"]["lineage"]["relationship"] == "fork"
    assert repack["record"]["product"]["lineage"]["relationship"] == "repack"
    assert distro["record"]["product"]["lineage"]["relationship"] == "distribution"


@pytest.mark.parametrize("forbidden_key", sorted(catalog_mod.FORBIDDEN_KEYS))
def test_every_forbidden_key_refused_top_level_and_nested(forbidden_key: str) -> None:
    store = catalog_mod.SoftwareProductCatalogStore()

    top_op = _minimal_register_op(**{forbidden_key: "synthetic-placeholder-value"})
    top_res = store.apply(top_op)
    assert top_res["disposition"] == "refused"
    assert top_res["reason"] == "forbidden_installation_or_tenant_data"
    assert top_res["forbidden_fields"] == [forbidden_key]

    nested_op = _minimal_register_op(
        evidence=[
            {
                "source_id": "synthetic:example-registry",
                "recorded_at": "2026-02-01T00:00:00Z",
                "nested": [{forbidden_key: "synthetic-placeholder-value"}],
            }
        ]
    )
    nested_res = store.apply(nested_op)
    assert nested_res["disposition"] == "refused"
    assert nested_res["reason"] == "forbidden_installation_or_tenant_data"
    assert nested_res["forbidden_fields"] == [forbidden_key]
    assert len(store.products) == 0


def test_forbidden_substring_keys_and_null_value_handling() -> None:
    assert catalog_mod.find_forbidden_keys({"install_path": "/opt/synth"}) == ["install_path"]
    assert catalog_mod.find_forbidden_keys({"SerialTag": "SYNTH-123"}) == ["SerialTag"]
    assert catalog_mod.find_forbidden_keys({"device_id": None, "installed_at": None}) == []
    # Non-null falsy values like 0, False, "" still trigger refusal
    assert catalog_mod.find_forbidden_keys({"installed_count": 0}) == ["installed_count"]
    assert catalog_mod.find_forbidden_keys({"device_id": ""}) == ["device_id"]

    store = catalog_mod.SoftwareProductCatalogStore()
    reg = store.apply(_minimal_register_op())
    pid = reg["record"]["product"]["product_id"]

    # Forbidden key inside add_claim payload is also refused before mutating product
    res = store.apply(
        {
            "target_collection": "software_catalog",
            "operation": "add_claim",
            "product_id": pid,
            "claim": {
                "field": "note",
                "value": "x",
                "claim_origin": "observed",
                "source_id": "synthetic:observer",
                "recorded_at": "2026-02-02T00:00:00Z",
                "host_id": "synth-host-1",
            },
        }
    )
    assert res == {
        "disposition": "refused",
        "reason": "forbidden_installation_or_tenant_data",
        "forbidden_fields": ["host_id"],
    }
    assert store.products[pid]["product"]["claims"] == []


@pytest.mark.parametrize("bad_collection", ["user_data", "hardware_catalog", "", None, "other"])
def test_collection_boundary_refused(bad_collection: Any) -> None:
    store = catalog_mod.SoftwareProductCatalogStore()
    res = store.apply(_minimal_register_op(target_collection=bad_collection))
    assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}
    assert len(store.products) == 0


def test_claims_all_origins_auto_id_and_refusal_paths() -> None:
    store = catalog_mod.SoftwareProductCatalogStore()
    reg = store.apply(_minimal_register_op())
    pid = reg["record"]["product"]["product_id"]

    for idx, origin in enumerate(("submitted", "observed", "inferred"), start=1):
        res = store.apply(
            {
                "target_collection": "software_catalog",
                "operation": "add_claim",
                "product_id": pid,
                "claim": {
                    "field": "category",
                    "value": f"synth-{origin}",
                    "claim_origin": origin,
                    "source_id": f"synthetic:source-{idx}",
                    "recorded_at": f"2026-02-0{idx}T00:00:00Z",
                },
            }
        )
        assert res["disposition"] == "accepted"
        assert res["record"]["product"]["product_id"] == pid

    claims = store.products[pid]["product"]["claims"]
    assert [c["claim_origin"] for c in claims] == ["submitted", "observed", "inferred"]
    assert [c["claim_id"] for c in claims] == ["claim-1", "claim-2", "claim-3"]

    # Unknown product_id
    assert store.apply(
        {
            "target_collection": "software_catalog",
            "operation": "add_claim",
            "product_id": "00000000-0000-0000-0000-000000000000",
            "claim": {
                "field": "category",
                "value": "x",
                "claim_origin": "submitted",
                "source_id": "synthetic:src",
                "recorded_at": "2026-02-04T00:00:00Z",
            },
        }
    ) == {"disposition": "refused", "reason": "unknown_product"}

    # Non-dict claim, blank field, blank source_id, non-UTC timestamp, invalid origin
    for bad_claim, expected_reason in (
        ("not-a-dict", "invalid_claim_shape"),
        (
            {
                "field": " ",
                "value": "x",
                "claim_origin": "submitted",
                "source_id": "synthetic:src",
                "recorded_at": "2026-02-04T00:00:00Z",
            },
            "invalid_claim_shape",
        ),
        (
            {
                "field": "category",
                "value": "x",
                "claim_origin": "submitted",
                "source_id": "",
                "recorded_at": "2026-02-04T00:00:00Z",
            },
            "invalid_claim_shape",
        ),
        (
            {
                "field": "category",
                "value": "x",
                "claim_origin": "submitted",
                "source_id": "synthetic:src",
                "recorded_at": "2026-02-04T00:00:00+00:00",
            },
            "invalid_claim_shape",
        ),
        (
            {
                "field": "category",
                "value": "x",
                "claim_origin": "guessed",
                "source_id": "synthetic:src",
                "recorded_at": "2026-02-04T00:00:00Z",
            },
            "invalid_claim_origin",
        ),
    ):
        res = store.apply(
            {
                "target_collection": "software_catalog",
                "operation": "add_claim",
                "product_id": pid,
                "claim": bad_claim,
            }
        )
        assert res == {"disposition": "refused", "reason": expected_reason}

    assert len(store.products[pid]["product"]["claims"]) == 3


def test_register_product_validation_edge_cases_and_defaults() -> None:
    store = catalog_mod.SoftwareProductCatalogStore()

    # Omitted operation & product_kind default to register_product & upstream_project
    defaulted = store.apply(
        {
            "publisher_id": "pub-synth-default",
            "product_slug": "default-tool",
            "title": "Default Tool",
            "registered_at": "2026-02-01T00:00:00Z",
            "evidence": [
                {
                    "source_id": "synthetic:default-registry",
                    "recorded_at": "2026-02-01T00:00:00Z",
                }
            ],
        }
    )
    assert defaulted["disposition"] == "accepted"
    assert defaulted["record"]["product"]["product_kind"] == "upstream_project"
    assert defaulted["record"]["product"]["evidence"][0]["source_type"] == "catalog_entry"

    # Explicit source_type and license verification states preserved
    with_licenses = store.apply(
        _minimal_register_op(
            product_slug="licensed-tool",
            evidence=[
                {
                    "source_id": "synthetic:spdx-feed",
                    "source_type": "publisher_manifest",
                    "recorded_at": "2026-02-01T00:00:00.123Z",
                }
            ],
            license_claims=[
                {"license": "Apache-2.0", "spdx_id": "Apache-2.0", "verification_state": "verified"},
                {"license": "Custom", "verification_state": "unknown"},
                {"license": "MIT"},
            ],
        )
    )
    assert with_licenses["disposition"] == "accepted"
    _assert_record_conforms_to_schema(with_licenses["record"], "with-licenses")
    assert [c["verification_state"] for c in with_licenses["record"]["product"]["license_claims"]] == [
        "verified",
        "unknown",
        "unverified",
    ]
    assert with_licenses["record"]["product"]["evidence"][0]["source_type"] == "publisher_manifest"

    # Case/whitespace slug collision is caught as duplicate_product
    dup = store.apply(_minimal_register_op(product_slug="  LICENSED-TOOL  "))
    assert dup == {"disposition": "refused", "reason": "duplicate_product"}

    # Shape, evidence, license, lineage, and unknown_operation refusals
    invalid_cases: list[tuple[dict[str, Any], str]] = [
        (_minimal_register_op(publisher_id=""), "invalid_product_shape"),
        (_minimal_register_op(product_slug="   "), "invalid_product_shape"),
        (_minimal_register_op(title="   "), "invalid_product_shape"),
        (_minimal_register_op(product_kind="binary_blob"), "invalid_product_kind"),
        (_minimal_register_op(registered_at="2026-02-01"), "invalid_product_shape"),
        (_minimal_register_op(evidence=[]), "missing_evidence"),
        (_minimal_register_op(evidence="invalid"), "missing_evidence"),
        (_minimal_register_op(evidence=[{"source_id": "", "recorded_at": "2026-02-01T00:00:00Z"}]), "invalid_evidence_shape"),
        (_minimal_register_op(evidence=[{"source_id": "synthetic:s", "recorded_at": "bad"}]), "invalid_evidence_shape"),
        (_minimal_register_op(license_claims="MIT"), "invalid_product_shape"),
        (_minimal_register_op(license_claims=[{"license": ""}]), "invalid_product_shape"),
        (
            _minimal_register_op(
                license_claims=[{"license": "MIT", "verification_state": "assumed"}]
            ),
            "invalid_product_shape",
        ),
        (
            _minimal_register_op(
                product_slug="bad-rel",
                product_kind="fork",
                derived_from=defaulted["record"]["product"]["product_id"],
                relationship="mirror",
            ),
            "invalid_relationship",
        ),
        (
            _minimal_register_op(
                publisher_id="pub-synth-self",
                product_slug="self-ref",
                product_kind="fork",
                derived_from=catalog_mod._product_id("pub-synth-self", "self-ref", "fork"),
                relationship="fork",
            ),
            "self_lineage_refused",
        ),
        (_minimal_register_op(operation="delete_product"), "unknown_operation"),
    ]
    for op, reason in invalid_cases:
        res = store.apply(op)
        assert res == {"disposition": "refused", "reason": reason}, (op, res)


def test_parent_test_suite_replays_same_fixture() -> None:
    parent_test_mod.test_schema_contract()
    parent_test_mod.test_fixture_cases_replay()
    parent_test_mod.test_upstream_fork_and_repack_have_distinct_durable_identity()
    parent_test_mod.test_self_lineage_refused()
    parent_test_mod.test_no_user_install_state_in_software_catalog()
