"""Offline contract tests for UAD-E14-WP13-T01-ST01 (#1097).

Exercises every synthetic fixture case, rollback/reproducibility scenario, and
negative control at ``tests/fixtures/uad/e14/catalog/updates/`` against the
parent T01 module (``database/catalog/updates/verify_db_catalog_updates.py``)
and DDL (``catalog_updates.sql`` / ``catalog_updates_rollback.sql``), covering:
  - approved + verified provenance-preserving hardware and software promotions
  - synthetic conflicting patches failing closed while remaining source-tagged
  - rejected updates (not approved, unverified, unknown verification, bad keys,
    NULL target, missing target FK, double approve, unit-data/provenance guards)
  - transaction rollback invariance and full DDL rollback + deterministic replay

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "catalog" / "updates"
VERIFY_MODULE_PATH = T01_DIR / "verify_db_catalog_updates.py"
FORWARD_SQL_PATH = T01_DIR / "catalog_updates.sql"
ROLLBACK_SQL_PATH = T01_DIR / "catalog_updates_rollback.sql"
PARENT_FIXTURE_PATH = T01_DIR / "fixtures" / "update-cases.json"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "catalog" / "updates"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-13-catalog-updates.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E14-WP13-T01-ST01.md"

UNIT_DATA_KEYS = frozenset({"serial_number", "device_id", "tenant_id", "raw_payload", "raw_value"})
VERIFICATION_STATES = ("verified", "unverified", "unknown")
UPDATE_STATES = ("staged", "approved", "applied", "rejected")
RIGHTS_BASIS_VALUES = ("cleared", "synthetic")
HW_ASSERTION_KEYS = frozenset({"title"})
SW_ASSERTION_KEYS = frozenset({"product_name", "publisher", "family"})


def _load_verifier(source: str | None = None, name: str = "verify_db_catalog_updates_st01_1097"):
    spec = importlib.util.spec_from_file_location(name, VERIFY_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(VERIFY_MODULE_PATH)
        exec(compile(source, str(VERIFY_MODULE_PATH), "exec"), mod.__dict__)
    return mod


v = _load_verifier()
FORWARD_SQL = FORWARD_SQL_PATH.read_text(encoding="utf-8")
ROLLBACK_SQL = ROLLBACK_SQL_PATH.read_text(encoding="utf-8")
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CASES_BY_ID = {c["case_id"]: c for c in CASES}
CONTROLS = CONTROLS_DATA["controls"]
CONTROLS_BY_ID = {c["control_id"]: c for c in CONTROLS}


class CatalogUpdateConstraintError(Exception):
    """Raised by the offline catalog updates engine when SQL/PLpgSQL rejects an operation."""

    def __init__(self, sqlstate: str, constraint_or_code: str, detail: str) -> None:
        super().__init__(f"{sqlstate} ({constraint_or_code}): {detail}")
        self.sqlstate = sqlstate
        self.constraint = constraint_or_code
        self.detail = detail


def _contains_forbidden_key(obj: object, forbidden: frozenset[str]) -> str | None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in forbidden:
                return key
            nested = _contains_forbidden_key(value, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_forbidden_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class OfflineCatalogUpdatesEngine:
    """In-memory offline mirror of ``catalog_updates.sql`` and ``catalog_updates_rollback.sql``."""

    def __init__(self) -> None:
        self.hardware_vendors: dict[str, dict[str, Any]] = {}
        self.hardware_products: dict[str, dict[str, Any]] = {}
        self.software_products: dict[str, dict[str, Any]] = {}
        self.staged_updates: dict[str, list[dict[str, Any]]] = {
            "hardware": [],
            "software": [],
        }
        self.applied_updates: dict[str, list[dict[str, Any]]] = {
            "hardware": [],
            "software": [],
        }
        self.ddl_installed = True
        self._seq = 0

    def load_seed(self, seed: dict[str, Any]) -> None:
        for vendor in seed["hardware_catalog"]["vendors"]:
            self.hardware_vendors[vendor["vendor_id"]] = copy.deepcopy(vendor)
        for product in seed["hardware_catalog"]["products"]:
            self.hardware_products[product["product_id"]] = copy.deepcopy(product)
        for sw_product in seed["software_catalog"]["software_products"]:
            self.software_products[sw_product["product_id"]] = copy.deepcopy(sw_product)

    def _next_uuid(self) -> str:
        self._seq += 1
        return str(uuid.UUID(int=0x109700000000 + self._seq))

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "hardware_vendors": self.hardware_vendors,
                "hardware_products": self.hardware_products,
                "software_products": self.software_products,
                "staged_updates": self.staged_updates,
                "applied_updates": self.applied_updates,
                "ddl_installed": self.ddl_installed,
            }
        )

    def restore(self, snap: dict[str, Any]) -> None:
        self.hardware_vendors = copy.deepcopy(snap["hardware_vendors"])
        self.hardware_products = copy.deepcopy(snap["hardware_products"])
        self.software_products = copy.deepcopy(snap["software_products"])
        self.staged_updates = copy.deepcopy(snap["staged_updates"])
        self.applied_updates = copy.deepcopy(snap["applied_updates"])
        self.ddl_installed = snap["ddl_installed"]

    def rollback_ddl(self) -> None:
        self.staged_updates = {"hardware": [], "software": []}
        self.applied_updates = {"hardware": [], "software": []}
        self.ddl_installed = False

    def apply_ddl(self) -> None:
        self.staged_updates = {"hardware": [], "software": []}
        self.applied_updates = {"hardware": [], "software": []}
        self.ddl_installed = True

    def stage_update(self, plane: str, raw_row: dict[str, Any]) -> str:
        assert self.ddl_installed, "catalog_updates DDL is not installed"
        assert plane in ("hardware", "software"), f"unknown plane {plane!r}"
        row = copy.deepcopy(raw_row)

        if row.get("target") != "product":
            raise CatalogUpdateConstraintError("23514", "staged_updates_target_check", "target must be 'product'")
        assertion_version = row.get("assertion_version")
        if not isinstance(assertion_version, str) or len(assertion_version) < 1:
            raise CatalogUpdateConstraintError(
                "23514", "staged_updates_assertion_version_check", "assertion_version must be non-empty"
            )

        assertion = row.get("assertion")
        if not isinstance(assertion, dict):
            raise CatalogUpdateConstraintError(
                "23514", "staged_updates_assertion_object", "assertion must be a JSON object"
            )

        provenance = row.get("provenance")
        if not isinstance(provenance, dict):
            raise CatalogUpdateConstraintError(
                "23514", "staged_updates_provenance_object", "provenance must be a JSON object"
            )
        for pkey in v.PROVENANCE_KEYS:
            if not isinstance(provenance.get(pkey), str):
                raise CatalogUpdateConstraintError(
                    "23514", "staged_updates_provenance_fields", f"provenance missing string {pkey}"
                )
        if provenance["rights_basis"] not in RIGHTS_BASIS_VALUES:
            raise CatalogUpdateConstraintError(
                "23514",
                "staged_updates_provenance_fields",
                f"invalid rights_basis {provenance['rights_basis']!r}",
            )

        bad_unit_key = _contains_forbidden_key(assertion, UNIT_DATA_KEYS)
        if bad_unit_key is not None:
            raise CatalogUpdateConstraintError(
                "23514",
                "staged_updates_no_unit_data",
                f"forbidden unit-data key {bad_unit_key!r} in assertion",
            )

        verification_state = row.get("verification_state", "unverified")
        if verification_state not in VERIFICATION_STATES:
            raise CatalogUpdateConstraintError(
                "23514",
                "staged_updates_verification_state_check",
                f"invalid verification_state {verification_state!r}",
            )

        update_state = row.get("update_state", "staged")
        if update_state not in UPDATE_STATES:
            raise CatalogUpdateConstraintError(
                "23514",
                "staged_updates_update_state_check",
                f"invalid update_state {update_state!r}",
            )

        update_id = row.get("update_id") or self._next_uuid()
        record = {
            "update_id": update_id,
            "target": "product",
            "target_id": row.get("target_id"),
            "assertion": assertion,
            "assertion_version": assertion_version,
            "provenance": provenance,
            "verification_state": verification_state,
            "update_state": update_state,
            "recorded_at": "2026-01-01T00:00:00Z",
            "approved_at": "2026-01-01T00:00:01Z" if update_state == "approved" else None,
            "applied_at": None,
        }
        self.staged_updates[plane].append(record)
        return update_id

    def _find_staged(self, plane: str, update_id: str) -> dict[str, Any] | None:
        for row in self.staged_updates[plane]:
            if row["update_id"] == update_id:
                return row
        return None

    def approve_update(self, plane: str, update_id: str) -> None:
        snap = self.snapshot()
        try:
            row = self._find_staged(plane, update_id)
            if row is None or row["update_state"] != "staged":
                raise CatalogUpdateConstraintError(
                    "23514",
                    "integrity_constraint_violation",
                    f"update {update_id} is not staged",
                )
            row["update_state"] = "approved"
            row["approved_at"] = "2026-01-01T00:00:01Z"
        except Exception:
            self.restore(snap)
            raise

    def apply_update(self, plane: str, update_id: str) -> None:
        snap = self.snapshot()
        try:
            rec = self._find_staged(plane, update_id)
            if rec is None:
                raise CatalogUpdateConstraintError(
                    "P0002",
                    "no_data_found",
                    f"unknown update {update_id}",
                )
            if rec["update_state"] != "approved":
                raise CatalogUpdateConstraintError(
                    "23514",
                    "integrity_constraint_violation",
                    f"update {update_id} is not approved (state {rec['update_state']})",
                )
            if rec["verification_state"] != "verified":
                raise CatalogUpdateConstraintError(
                    "23514",
                    "integrity_constraint_violation",
                    f"update {update_id} is not verified",
                )
            if rec["target_id"] is None or rec["target_id"] == "":
                raise CatalogUpdateConstraintError(
                    "23514",
                    "integrity_constraint_violation",
                    "new-subject promotion is out of scope for this release",
                )

            allowed_keys = HW_ASSERTION_KEYS if plane == "hardware" else SW_ASSERTION_KEYS
            for key in rec["assertion"]:
                if key not in allowed_keys:
                    noun = "hardware" if plane == "hardware" else "software"
                    raise CatalogUpdateConstraintError(
                        "23514",
                        "integrity_constraint_violation",
                        f"unsupported assertion key {key} for {noun} products",
                    )

            rec_canon = _canonical_json(rec["assertion"])
            competing_sources = [
                other["provenance"]["source_record_id"]
                for other in self.staged_updates[plane]
                if other["update_id"] != update_id
                and other["target"] == rec["target"]
                and other["target_id"] == rec["target_id"]
                and other["assertion_version"] == rec["assertion_version"]
                and other["update_state"] in ("staged", "approved", "applied")
                and _canonical_json(other["assertion"]) != rec_canon
            ]
            if competing_sources:
                raise CatalogUpdateConstraintError(
                    "23505",
                    "unique_violation",
                    f"catalog_update_conflict: conflicting claim(s) from {', '.join(competing_sources)}",
                )

            if plane == "hardware":
                product = self.hardware_products.get(rec["target_id"])
                if product is None:
                    raise CatalogUpdateConstraintError(
                        "23503",
                        "foreign_key_violation",
                        f"unknown product {rec['target_id']}",
                    )
                if "title" in rec["assertion"]:
                    product["title"] = rec["assertion"]["title"]
                    product["evidence"].append(
                        {
                            "kind": "catalog_update",
                            "source": rec["provenance"]["source_id"],
                            "rights": rec["provenance"]["rights_basis"],
                            "retrieved_at": "2026-01-01T00:00:02Z",
                        }
                    )
            else:
                sw_product = self.software_products.get(rec["target_id"])
                if sw_product is None:
                    raise CatalogUpdateConstraintError(
                        "23503",
                        "foreign_key_violation",
                        f"unknown software product {rec['target_id']}",
                    )
                for col in ("product_name", "publisher", "family"):
                    if col in rec["assertion"] and rec["assertion"][col] is not None:
                        sw_product[col] = rec["assertion"][col]

            self.applied_updates[plane].append(
                {
                    "update_id": rec["update_id"],
                    "target": rec["target"],
                    "target_id": rec["target_id"],
                    "assertion": copy.deepcopy(rec["assertion"]),
                    "assertion_version": rec["assertion_version"],
                    "provenance": copy.deepcopy(rec["provenance"]),
                    "applied_at": "2026-01-01T00:00:02Z",
                }
            )
            rec["update_state"] = "applied"
            rec["applied_at"] = "2026-01-01T00:00:02Z"
        except Exception:
            self.restore(snap)
            raise

    def update_applied(self, plane: str, update_id: str) -> None:
        schema = "hardware_catalog" if plane == "hardware" else "software_catalog"
        raise CatalogUpdateConstraintError(
            "42501",
            "insufficient_privilege",
            f"{schema}.applied_updates is append-only: UPDATE refused",
        )

    def delete_applied(self, plane: str, update_id: str) -> None:
        schema = "hardware_catalog" if plane == "hardware" else "software_catalog"
        raise CatalogUpdateConstraintError(
            "42501",
            "insufficient_privilege",
            f"{schema}.applied_updates is append-only: DELETE refused",
        )


def _fresh_engine() -> OfflineCatalogUpdatesEngine:
    engine = OfflineCatalogUpdatesEngine()
    engine.load_seed(CASES_DATA["seed"])
    return engine


def _run_case_step(engine: OfflineCatalogUpdatesEngine, case: dict[str, Any]) -> str:
    plane = case["plane"]
    update_id = engine.stage_update(
        plane,
        {
            "target": case["target"],
            "target_id": case["subject"],
            "assertion": case["assertion"],
            "assertion_version": case["assertion_version"],
            "provenance": case["provenance"],
            "verification_state": case["verification_state"],
        },
    )
    if case["approve"]:
        engine.approve_update(plane, update_id)

    try:
        engine.apply_update(plane, update_id)
        return "applied"
    except CatalogUpdateConstraintError as exc:
        if exc.sqlstate == "23505" and "catalog_update_conflict" in exc.detail:
            return "conflict"
        if exc.sqlstate == "23514" and "not approved" in exc.detail:
            return "rejected_not_approved"
        if exc.sqlstate == "23514" and "not verified" in exc.detail:
            return "rejected_unverified"
        raise


def test_fixture_layout_synthetic_markers_and_t01_alignment() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()
    assert VERIFY_MODULE_PATH.is_file()
    assert FORWARD_SQL_PATH.is_file()
    assert ROLLBACK_SQL_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    # Parent T01 static checks must pass for both parent fixtures and ST01 fixtures.
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, v.load()) == []
    assert v.check_static(FORWARD_SQL, ROLLBACK_SQL, CASES_DATA) == []

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.catalog.updates"
        assert payload["issue"] == 1097
        assert payload["work_item"] == "UAD-E14-WP13-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP13-T01"
        assert payload["parent_issue"] == 1026
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len(CASES_BY_ID) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    required_case_groups = {
        "provenance_promotion",
        "conflicting_patches",
        "rejected_update",
        "rollback",
        "reproducible_fixture",
    }
    assert required_case_groups <= {c["group"] for c in CASES}

    required_control_categories = {
        "conflicting_patches",
        "rejected_update",
        "unit_data_and_provenance",
        "rollback_and_immutability",
        "ddl_mutation",
        "module_mutation",
    }
    assert required_control_categories <= {c["category"] for c in CONTROLS}

    # Every ST01 case can be rendered to staging SQL by the parent T01 helper.
    for case in CASES:
        sql, schema = v.stage_sql(case)
        expected_schema = "hardware_catalog" if case["plane"] == "hardware" else "software_catalog"
        assert schema == expected_schema
        assert f"INSERT INTO {expected_schema}.staged_updates" in sql
        assert case["provenance"]["source_record_id"] in sql


def test_seed_contains_zero_unit_data_and_ddl_declares_all_guards() -> None:
    assert _contains_forbidden_key(CASES_DATA["seed"], UNIT_DATA_KEYS) is None

    statements = re.sub(r"--[^\n]*", "", FORWARD_SQL)
    assert "user_data" not in statements
    for schema in ("hardware_catalog", "software_catalog"):
        assert f"CREATE TABLE {schema}.staged_updates " in statements
        assert f"CREATE TABLE {schema}.applied_updates " in statements
        assert f"CREATE FUNCTION {schema}.approve_update(p_update_id uuid)" in statements
        assert f"CREATE FUNCTION {schema}.apply_update(p_update_id uuid)" in statements
        assert f"BEFORE UPDATE OR DELETE ON {schema}.applied_updates" in statements
        assert f"REVOKE EXECUTE ON FUNCTION {schema}.approve_update(uuid) FROM PUBLIC;" in statements
        assert f"REVOKE EXECUTE ON FUNCTION {schema}.apply_update(uuid) FROM PUBLIC;" in statements


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_catalog_update_fixture_cases(case: dict[str, Any]) -> None:
    engine = _fresh_engine()
    idx = CASES.index(case)
    # Replay preceding cases in order so conflict/post-promotion cases see realistic state.
    for prior in CASES[:idx]:
        _run_case_step(engine, prior)

    plane = case["plane"]
    before_applied = len(engine.applied_updates[plane])
    outcome = _run_case_step(engine, case)
    assert outcome == case["expectation"]

    expected = case["expected_outcome"]
    staged_row = [
        r
        for r in engine.staged_updates[plane]
        if r["provenance"]["source_record_id"] == case["provenance"]["source_record_id"]
    ][-1]
    assert staged_row["update_state"] == expected["staged_state_after"]
    assert len(engine.applied_updates[plane]) - before_applied == expected["applied_history_added"]

    if plane == "hardware":
        product = engine.hardware_products[case["subject"]]
        live_exp = expected["live_product_after"]
        assert product["title"] == live_exp["title"]
        assert len(product["evidence"]) == live_exp["evidence_count"]
        if expected["applied"]:
            last_ev = product["evidence"][-1]
            assert last_ev["kind"] == live_exp["last_evidence_kind"]
            assert last_ev["source"] == live_exp["last_evidence_source"]
            assert last_ev["rights"] == live_exp["last_evidence_rights"]
    else:
        sw_product = engine.software_products[case["subject"]]
        live_exp = expected["live_product_after"]
        assert sw_product["publisher"] == live_exp["publisher"]
        assert sw_product["product_name"] == live_exp["product_name"]
        assert sw_product["family"] == live_exp["family"]

    if expected.get("source_tagged_preserved"):
        assert staged_row["provenance"] == case["provenance"]
        assert staged_row["applied_at"] is None


def test_full_rollback_and_reproducible_replay() -> None:
    spec = CASES_DATA["rollback_and_reproducibility"]
    assert spec["reseed_produces_identical_replay"] is True

    # Verify rollback SQL drops every catalog_updates table, function, and trigger.
    for schema, objs in spec["rollback_drops_objects"].items():
        for table in objs["tables"]:
            assert f"DROP TABLE IF EXISTS {schema}.{table} CASCADE;" in ROLLBACK_SQL
        for fn in objs["functions"]:
            assert f"DROP FUNCTION IF EXISTS {schema}.{fn}" in ROLLBACK_SQL
        for trg in objs["triggers"]:
            assert f"DROP TRIGGER IF EXISTS {trg} ON {schema}.applied_updates;" in ROLLBACK_SQL

    def run_pass() -> tuple[dict[str, str], dict[str, Any]]:
        engine = _fresh_engine()
        outcomes: dict[str, str] = {}
        for case in CASES:
            outcomes[case["case_id"]] = _run_case_step(engine, case)
        return outcomes, engine.snapshot()

    first_outcomes, first_snapshot = run_pass()
    assert first_outcomes == spec["expected_replay_outcomes"]

    # Simulate DDL rollback + clean seed reset + re-apply DDL.
    engine = OfflineCatalogUpdatesEngine()
    engine.load_seed(CASES_DATA["seed"])
    for case in CASES:
        _run_case_step(engine, case)
    engine.rollback_ddl()
    assert engine.ddl_installed is False
    assert engine.staged_updates == {"hardware": [], "software": []}
    assert engine.applied_updates == {"hardware": [], "software": []}

    engine = OfflineCatalogUpdatesEngine()
    engine.load_seed(CASES_DATA["seed"])
    engine.apply_ddl()
    second_outcomes: dict[str, str] = {}
    for case in CASES:
        second_outcomes[case["case_id"]] = _run_case_step(engine, case)
    second_snapshot = engine.snapshot()

    assert second_outcomes == first_outcomes
    assert first_snapshot == second_snapshot

    counts = spec["expected_final_counts"]
    assert len(second_snapshot["staged_updates"]["hardware"]) == counts["hardware_staged_updates"]
    assert len(second_snapshot["applied_updates"]["hardware"]) == counts["hardware_applied_updates"]
    assert len(second_snapshot["staged_updates"]["software"]) == counts["software_staged_updates"]
    assert len(second_snapshot["applied_updates"]["software"]) == counts["software_applied_updates"]


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_catalog_update_negative_controls(control: dict[str, Any]) -> None:
    kind = control["kind"]
    expect = control.get("expect", {})

    if kind == "promotion_rejection":
        engine = _fresh_engine()
        plane = control["plane"]
        for pre in control["pre_stage"]:
            pre_id = engine.stage_update(plane, pre)
            if pre.get("approve"):
                engine.approve_update(plane, pre_id)
            if pre.get("apply"):
                engine.apply_update(plane, pre_id)

        cand = control["candidate"]
        cand_id = engine.stage_update(
            plane,
            {
                "target": cand["target"],
                "target_id": cand["target_id"],
                "assertion": cand["assertion"],
                "assertion_version": cand["assertion_version"],
                "provenance": cand["provenance"],
                "verification_state": cand["verification_state"],
                "update_state": cand.get("initial_update_state", "staged"),
            },
        )
        if cand.get("approve"):
            engine.approve_update(plane, cand_id)

        before_snap = engine.snapshot()
        before_applied = len(engine.applied_updates[plane])
        with pytest.raises(CatalogUpdateConstraintError) as exc_info:
            engine.apply_update(plane, cand_id)

        assert exc_info.value.sqlstate == expect["sqlstate"], control["control_id"]
        assert expect["message_substring"] in exc_info.value.detail, control["control_id"]
        assert len(engine.applied_updates[plane]) - before_applied == expect["applied_count_delta"]
        assert engine.snapshot() == before_snap

        cand_row = engine._find_staged(plane, cand_id)
        assert cand_row is not None
        assert cand_row["update_state"] == expect["candidate_state_after"]
        if "competing_state_after" in expect:
            competing_id = engine.staged_updates[plane][0]["update_id"]
            competing_row = engine._find_staged(plane, competing_id)
            assert competing_row is not None
            assert competing_row["update_state"] == expect["competing_state_after"]

    elif kind == "approve_rejection":
        engine = _fresh_engine()
        plane = control["plane"]
        cand = control["candidate"]
        cand_id = engine.stage_update(
            plane,
            {
                "target": cand["target"],
                "target_id": cand["target_id"],
                "assertion": cand["assertion"],
                "assertion_version": cand["assertion_version"],
                "provenance": cand["provenance"],
                "verification_state": cand["verification_state"],
                "update_state": cand.get("initial_update_state", "staged"),
            },
        )
        before_snap = engine.snapshot()
        with pytest.raises(CatalogUpdateConstraintError) as exc_info:
            engine.approve_update(plane, cand_id)
        assert exc_info.value.sqlstate == expect["sqlstate"]
        assert expect["message_substring"] in exc_info.value.detail
        assert engine.snapshot() == before_snap

    elif kind == "staging_constraint_violation":
        engine = _fresh_engine()
        before_snap = engine.snapshot()
        with pytest.raises(CatalogUpdateConstraintError) as exc_info:
            engine.stage_update(control["plane"], control["row"])
        assert exc_info.value.sqlstate == expect["sqlstate"]
        assert exc_info.value.constraint == expect["constraint"]
        assert engine.snapshot() == before_snap

    elif kind == "append_only_violation":
        engine = _fresh_engine()
        plane = control["plane"]
        seed_case = CASES_BY_ID[
            "upd-01-hw-apply-product-title" if plane == "hardware" else "upd-06-sw-apply-product-name"
        ]
        _run_case_step(engine, seed_case)
        applied_id = engine.applied_updates[plane][0]["update_id"]
        before_snap = engine.snapshot()
        with pytest.raises(CatalogUpdateConstraintError) as exc_info:
            if control["operation"] == "UPDATE":
                engine.update_applied(plane, applied_id)
            else:
                engine.delete_applied(plane, applied_id)
        assert exc_info.value.sqlstate == expect["sqlstate"]
        assert expect["message_substring"] in exc_info.value.detail
        assert engine.snapshot() == before_snap

    elif kind == "rollback_invariance":
        engine = _fresh_engine()
        _run_case_step(engine, CASES_BY_ID["upd-01-hw-apply-product-title"])
        pre_snap = engine.snapshot()
        # Attempt a conflicting promotion; transaction rollback must restore exact pre-attempt state.
        cand_id = engine.stage_update(
            "hardware",
            {
                "target": "product",
                "target_id": "uad-hw-prod:updates-1",
                "assertion": {"title": "Conflicting Rollback Probe"},
                "assertion_version": "2",
                "provenance": {
                    "source_id": "synthetic-rollback-probe",
                    "source_record_id": "nc-019-probe",
                    "rights_basis": "synthetic",
                    "evidence_checksum": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
                },
                "verification_state": "verified",
            },
        )
        engine.approve_update("hardware", cand_id)
        after_stage_snap = engine.snapshot()
        with pytest.raises(CatalogUpdateConstraintError) as exc_info:
            engine.apply_update("hardware", cand_id)
        assert exc_info.value.sqlstate == "23505"
        assert engine.snapshot() == after_stage_snap
        assert engine.hardware_products == pre_snap["hardware_products"]
        assert engine.applied_updates == pre_snap["applied_updates"]

    elif kind == "ddl_mutation":
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        if control["target"] == "forward":
            assert old_snippet in fwd, control["control_id"]
            if not control.get("replace_all", False):
                assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported ddl_mutation target: {control['target']!r}")

        problems = v.check_static(fwd, rb, CASES_DATA)
        assert problems, control["control_id"]
        assert any(control["expected_problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )

    elif kind == "module_mutation":
        source = VERIFY_MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_verifier(
            source.replace(old_snippet, new_snippet),
            name=f"verify_db_catalog_updates_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        paired = CONTROLS_BY_ID[control["paired_ddl_control"]]
        broken_fwd = FORWARD_SQL.replace(paired["old_snippet"], paired["new_snippet"])

        baseline_problems = v.check_static(broken_fwd, ROLLBACK_SQL, CASES_DATA)
        mutant_problems = mutant.check_static(broken_fwd, ROLLBACK_SQL, CASES_DATA)
        assert any(paired["expected_problem_substring"] in p for p in baseline_problems)
        assert not any(paired["expected_problem_substring"] in p for p in mutant_problems), (
            control["control_id"],
            mutant_problems,
        )

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
