"""Offline contract tests for UAD-E14-WP04-T01-ST01 (#1047).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e14/software_catalog/tables/`` against the parent T01 module
(``database/software_catalog/tables/software_catalog_tables.py``) and DDL
(``software_catalog_tables.sql`` / ``software_catalog_tables_rollback.sql``),
covering product aliases across ecosystems, version schemes and build identity,
canonical PURL package collisions, multi-license and unknown-license evidence,
and catalog unit-data isolation.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
T01_DIR = ROOT / "database" / "software_catalog" / "tables"
MODULE_PATH = T01_DIR / "software_catalog_tables.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e14" / "software_catalog" / "tables"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e14-04-software_catalog-tables.md"

LIFECYCLE_STATES = ("active", "eol", "preview", "unknown")
VERIFICATION_STATES = ("verified", "unverified", "unknown")


def _load_t01_module(source: str | None = None, name: str = "software_catalog_tables_st01_1047"):
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


sct = _load_t01_module()
FORWARD_SQL = sct.load_sql()
ROLLBACK_SQL = sct.load_rollback()
CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CASES_BY_NAME = {c["name"]: c for c in CASES}
CONTROLS = CONTROLS_DATA["controls"]
CONTROLS_BY_ID = {c["control_id"]: c for c in CONTROLS}


class CatalogConstraintError(Exception):
    """Raised by the offline catalog store when a DDL constraint would fail."""

    def __init__(self, sqlstate: str, constraint: str, detail: str) -> None:
        super().__init__(f"{sqlstate} ({constraint}): {detail}")
        self.sqlstate = sqlstate
        self.constraint = constraint
        self.detail = detail


def _contains_forbidden_key(obj: object, forbidden: tuple[str, ...]) -> str | None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in forbidden:
                return k
            nested = _contains_forbidden_key(v, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_forbidden_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def _substitute_ids(sql: str, ids: dict[str, str]) -> str:
    for key, val in ids.items():
        sql = sql.replace("{" + key + "}", val)
    return sql


class OfflineSoftwareCatalog:
    """In-memory offline mirror of the 8 software_catalog tables and constraints."""

    def __init__(self, module=sct) -> None:
        self._mod = module
        self.tables: dict[str, list[dict]] = {name: [] for name in module.TABLES}

    def load_seed(self, seed: dict[str, list[dict]]) -> None:
        for table in self._mod.TABLES:
            for row in seed[table]:
                self.insert(table, copy.deepcopy(row))

    def _require_nonempty(self, table: str, row: dict, col: str, min_len: int = 1) -> None:
        val = row.get(col)
        if val is None:
            raise CatalogConstraintError("23502", f"{table}_{col}_not_null", f"{col} is NULL")
        if not isinstance(val, str) or len(val) < min_len:
            raise CatalogConstraintError("23514", f"{table}_{col}_check", f"length({col}) < {min_len}")

    def _check_unique(
        self,
        table: str,
        constraint: str,
        key: tuple,
        existing_keys: set[tuple],
    ) -> None:
        if key in existing_keys:
            raise CatalogConstraintError("23505", constraint, f"duplicate key {key!r} in {table}")

    def _fk_exists(self, target_table: str, pk_col: str, value: object) -> bool:
        return any(r[pk_col] == value for r in self.tables[target_table])

    def insert(self, table: str, raw_row: dict) -> None:
        row = copy.deepcopy(raw_row)
        rows = self.tables[table]

        if table == "software_products":
            for col in ("product_id", "publisher", "product_name", "source_id", "source_record_id"):
                if row.get(col) is None:
                    raise CatalogConstraintError("23502", f"{table}_{col}_not_null", f"{col} is NULL")
            row.setdefault("family", None)
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            if row["lifecycle_state"] not in LIFECYCLE_STATES:
                raise CatalogConstraintError("23514", "software_products_lifecycle_state_check", "bad lifecycle_state")
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError("23514", "software_products_verification_state_check", "bad verification_state")
            self._check_unique(table, "software_products_pkey", (row["product_id"],), {(r["product_id"],) for r in rows})
            self._check_unique(
                table,
                "software_products_identity",
                (row["publisher"], row["product_name"], row["family"]),
                {(r["publisher"], r["product_name"], r["family"]) for r in rows},
            )

        elif table == "software_product_aliases":
            self._require_nonempty(table, row, "ecosystem")
            self._require_nonempty(table, row, "alias")
            if not self._fk_exists("software_products", "product_id", row.get("product_id")):
                raise CatalogConstraintError("23503", "software_product_aliases_product_id_fkey", "missing product_id")
            self._check_unique(
                table,
                "software_product_aliases_pkey",
                (row["product_id"], row["ecosystem"], row["alias"]),
                {(r["product_id"], r["ecosystem"], r["alias"]) for r in rows},
            )

        elif table == "software_editions":
            self._require_nonempty(table, row, "edition_name")
            if not self._fk_exists("software_products", "product_id", row.get("product_id")):
                raise CatalogConstraintError("23503", "software_editions_product_id_fkey", "missing product_id")
            row.setdefault("verification_state", "unverified")
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError("23514", "software_editions_verification_state_check", "bad verification_state")
            self._check_unique(table, "software_editions_pkey", (row["edition_id"],), {(r["edition_id"],) for r in rows})
            self._check_unique(
                table,
                "software_editions_identity",
                (row["product_id"], row["edition_name"]),
                {(r["product_id"], r["edition_name"]) for r in rows},
            )

        elif table == "software_release_versions":
            self._require_nonempty(table, row, "version")
            if not self._fk_exists("software_editions", "edition_id", row.get("edition_id")):
                raise CatalogConstraintError("23503", "software_release_versions_edition_id_fkey", "missing edition_id")
            row.setdefault("version_scheme", "unknown")
            row.setdefault("build", None)
            row.setdefault("release_date", None)
            row.setdefault("lifecycle_state", "unknown")
            row.setdefault("verification_state", "unverified")
            if row["version_scheme"] not in self._mod.VERSION_SCHEMES:
                raise CatalogConstraintError(
                    "23514", "software_release_versions_version_scheme_check", f"bad version_scheme {row['version_scheme']!r}"
                )
            if row["lifecycle_state"] not in LIFECYCLE_STATES:
                raise CatalogConstraintError("23514", "software_release_versions_lifecycle_state_check", "bad lifecycle_state")
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError("23514", "software_release_versions_verification_state_check", "bad verification_state")
            self._check_unique(table, "software_release_versions_pkey", (row["release_id"],), {(r["release_id"],) for r in rows})
            self._check_unique(
                table,
                "software_release_versions_identity",
                (row["edition_id"], row["version_scheme"], row["version"], row["build"]),
                {(r["edition_id"], r["version_scheme"], r["version"], r["build"]) for r in rows},
            )

        elif table == "software_release_platforms":
            self._require_nonempty(table, row, "platform")
            self._require_nonempty(table, row, "architecture")
            if not self._fk_exists("software_release_versions", "release_id", row.get("release_id")):
                raise CatalogConstraintError("23503", "software_release_platforms_release_id_fkey", "missing release_id")
            self._check_unique(
                table,
                "software_release_platforms_pkey",
                (row["release_id"], row["platform"], row["architecture"]),
                {(r["release_id"], r["platform"], r["architecture"]) for r in rows},
            )

        elif table == "software_packages":
            self._require_nonempty(table, row, "package_type")
            self._require_nonempty(table, row, "name")
            self._require_nonempty(table, row, "canonical_purl", min_len=4)
            if not self._fk_exists("software_release_versions", "release_id", row.get("release_id")):
                raise CatalogConstraintError("23503", "software_packages_release_id_fkey", "missing release_id")
            row.setdefault("qualifiers", {})
            row.setdefault("verification_state", "unverified")
            if not isinstance(row["qualifiers"], dict):
                raise CatalogConstraintError("23514", "software_packages_qualifiers_object", "qualifiers must be object")
            bad_key = _contains_forbidden_key(row["qualifiers"], self._mod.FORBIDDEN_COLUMNS)
            if bad_key is not None:
                raise CatalogConstraintError(
                    "23514", "software_packages_qualifiers_no_unit_data", f"forbidden unit key {bad_key!r}"
                )
            if row["verification_state"] not in VERIFICATION_STATES:
                raise CatalogConstraintError("23514", "software_packages_verification_state_check", "bad verification_state")
            self._check_unique(table, "software_packages_pkey", (row["package_id"],), {(r["package_id"],) for r in rows})
            self._check_unique(
                table,
                "software_packages_canonical_purl_unique",
                (row["canonical_purl"],),
                {(r["canonical_purl"],) for r in rows},
            )

        elif table == "software_licenses":
            self._require_nonempty(table, row, "name")
            row.setdefault("spdx_id", None)
            row.setdefault("license_ref", None)
            if row["spdx_id"] is None and row["license_ref"] is None:
                raise CatalogConstraintError("23514", "software_licenses_spdx_or_ref", "spdx_id and license_ref both NULL")
            self._check_unique(table, "software_licenses_pkey", (row["license_id"],), {(r["license_id"],) for r in rows})
            self._check_unique(
                table,
                "software_licenses_identity",
                (row["spdx_id"], row["license_ref"]),
                {(r["spdx_id"], r["license_ref"]) for r in rows},
            )

        elif table == "software_release_licenses":
            if not self._fk_exists("software_release_versions", "release_id", row.get("release_id")):
                raise CatalogConstraintError("23503", "software_release_licenses_release_id_fkey", "missing release_id")
            row.setdefault("license_id", None)
            row.setdefault("license_expression", None)
            if row["license_id"] is not None and not self._fk_exists("software_licenses", "license_id", row["license_id"]):
                raise CatalogConstraintError("23503", "software_release_licenses_license_id_fkey", "missing license_id")
            if row.get("license_state") not in self._mod.LICENSE_STATES:
                raise CatalogConstraintError(
                    "23514", "software_release_licenses_license_state_check", f"bad license_state {row.get('license_state')!r}"
                )
            self._check_unique(
                table, "software_release_licenses_pkey", (row["release_license_id"],), {(r["release_license_id"],) for r in rows}
            )
            self._check_unique(
                table,
                "software_release_licenses_identity",
                (row["release_id"], row["license_id"], row["license_expression"]),
                {(r["release_id"], r["license_id"], r["license_expression"]) for r in rows},
            )
        else:
            raise AssertionError(f"Unknown table: {table!r}")

        rows.append(row)


def _fresh_catalog() -> OfflineSoftwareCatalog:
    cat = OfflineSoftwareCatalog(sct)
    cat.load_seed(CASES_DATA["seed"])
    return cat


def test_fixture_layout_synthetic_markers_and_coverage() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert sct.SQL_PATH.is_file()
    assert sct.ROLLBACK_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert sct.static_checks(FORWARD_SQL, ROLLBACK_SQL) == []

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e14.software_catalog.tables"
        assert payload["issue"] == 1047
        assert payload["work_item"] == "UAD-E14-WP04-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E14-WP04-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert len(CASES_BY_NAME) == len(CASES)
    assert len(CONTROLS_BY_ID) == len(CONTROLS)
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)

    required_groups = {
        "product_aliases_ecosystems",
        "version_scheme_identity",
        "package_collision",
        "multi_license_evidence",
        "unknown_license_state",
        "platform_compatibility",
        "no_unit_data",
    }
    assert required_groups <= {c["group"] for c in CASES}
    assert required_groups <= {c["category"] for c in CONTROLS}

    # Verify DDL declares all explicit named constraints exercised by fixtures.
    for constraint_name in (
        "software_products_identity",
        "software_editions_identity",
        "software_release_versions_identity",
        "software_packages_qualifiers_object",
        "software_packages_qualifiers_no_unit_data",
        "software_packages_canonical_purl_unique",
        "software_licenses_spdx_or_ref",
        "software_licenses_identity",
        "software_release_licenses_identity",
    ):
        assert f"CONSTRAINT {constraint_name}" in FORWARD_SQL, constraint_name


def test_seed_loads_cleanly_and_contains_zero_unit_data() -> None:
    cat = _fresh_catalog()
    assert tuple(cat.tables.keys()) == sct.TABLES
    assert len(cat.tables["software_products"]) == 2
    assert len(cat.tables["software_product_aliases"]) == 4
    assert len(cat.tables["software_editions"]) == 3
    assert len(cat.tables["software_release_versions"]) == 6
    assert len(cat.tables["software_release_platforms"]) == 4
    assert len(cat.tables["software_packages"]) == 4
    assert len(cat.tables["software_licenses"]) == 3
    assert len(cat.tables["software_release_licenses"]) == 5

    for table_rows in cat.tables.values():
        for row in table_rows:
            assert _contains_forbidden_key(row, sct.FORBIDDEN_COLUMNS) is None


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_software_catalog_fixture_cases(case: dict) -> None:
    cat = _fresh_catalog()
    ids = CASES_DATA["ids"]
    resolved_sql = _substitute_ids(case["sql"], ids)
    assert not re.search(r"\{[a-zA-Z0-9_]+\}", resolved_sql), case["name"]
    assert case["table"] in sct.TABLES, case["name"]

    if case["operation"] == "insert":
        assert f"INSERT INTO software_catalog.{case['table']}" in resolved_sql
        cat.insert(case["table"], case["row"])
    elif case["operation"] == "query":
        assert f"software_catalog.{case['table']}" in resolved_sql
    else:
        pytest.fail(f"Unsupported operation: {case['operation']!r}")

    expect = case["expect"]
    assert expect["ok"] is True

    if case["name"] == "alias-same-string-distinct-ecosystems":
        ecosystems = sorted(
            r["ecosystem"]
            for r in cat.tables["software_product_aliases"]
            if r["product_id"] == ids["prod_workbench"] and r["alias"] == "synth-workbench"
        )
        assert ecosystems == expect["ecosystems_for_alias"]
        assert str(len(ecosystems)) == expect["then"]

    elif case["name"] == "alias-same-ecosystem-distinct-product":
        matches = [
            r
            for r in cat.tables["software_product_aliases"]
            if r["ecosystem"] == "debian" and r["alias"] == "synth-workbench"
        ]
        assert len(matches) == expect["matching_rows"]
        assert str(len(matches)) == expect["then"]

    elif case["name"] == "version-scheme-disambiguates-identical-version-string":
        ed_releases = [
            r for r in cat.tables["software_release_versions"] if r["edition_id"] == ids["ed_wb_community"]
        ]
        same_ver = [r for r in ed_releases if r["version"] == "2026.04"]
        assert len(ed_releases) == expect["edition_release_count"]
        assert str(len(same_ver)) == expect["then"]

    elif case["name"] == "version-null-build-distinct-from-explicit-builds":
        matches = [
            r
            for r in cat.tables["software_release_versions"]
            if r["edition_id"] == ids["ed_wb_community"]
            and r["version"] == "1.2.3"
            and r["version_scheme"] == "semver"
        ]
        assert len(matches) == expect["matching_rows"]
        assert str(len(matches)) == expect["then"]

    elif case["name"] == "version-schemes-all-allowed-states-seeded":
        schemes = sorted({r["version_scheme"] for r in cat.tables["software_release_versions"]})
        assert schemes == expect["schemes"]
        assert schemes == sorted(sct.VERSION_SCHEMES)
        assert ",".join(schemes) == expect["then"]

    elif case["name"] == "package-distinct-canonical-purl-qualifier-allowed":
        pkgs = [r for r in cat.tables["software_packages"] if r["release_id"] == ids["rel_wb_semver_b1"]]
        assert len(pkgs) == expect["release_package_count"]
        assert str(len(pkgs)) == expect["then"]

    elif case["name"] == "package-nested-non-unit-qualifiers-allowed":
        pkgs = [
            r
            for r in cat.tables["software_packages"]
            if r["canonical_purl"] == "pkg:pypi/synthetic-agent@2.0.0"
        ]
        assert len(pkgs) == expect["matching_rows"]
        assert str(len(pkgs)) == expect["then"]

    elif case["name"] == "platform-multiple-architectures-per-release":
        plats = [
            r for r in cat.tables["software_release_platforms"] if r["release_id"] == ids["rel_wb_semver_b1"]
        ]
        assert len(plats) == expect["matching_rows"]
        assert str(len(plats)) == expect["then"]

    elif case["name"] == "multi-license-evidence-compound-expression-allowed":
        lics = [
            r for r in cat.tables["software_release_licenses"] if r["release_id"] == ids["rel_wb_semver_b1"]
        ]
        assert len(lics) == expect["release_license_count"]
        assert str(len(lics)) == expect["then"]

    elif case["name"] == "unknown-license-is-valid-unresolved-state":
        rows = [
            r for r in cat.tables["software_release_licenses"] if r["release_id"] == ids["rel_wb_semver_b2"]
        ]
        assert len(rows) == 1
        row = rows[0]
        assert row["license_state"] == expect["license_state"]
        assert (row["license_id"] is None) is expect["license_id_is_null"]
        assert (row["license_expression"] is None) is expect["license_expression_is_null"]
        assert row["license_state"] == expect["then"]

    elif case["name"] == "seed-unknown-and-unresolved-licenses-present":
        states = sorted(
            r["license_state"]
            for r in cat.tables["software_release_licenses"]
            if r["license_id"] is None and r["license_expression"] is None
        )
        assert states == expect["states"]
        assert ",".join(states) == expect["then"]

    else:
        pytest.fail(f"Unhandled case assertion logic for {case['name']!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_software_catalog_negative_controls(control: dict) -> None:
    kind = control["kind"]

    if kind == "constraint_violation":
        cat = _fresh_catalog()
        resolved_sql = _substitute_ids(control["sql"], CASES_DATA["ids"])
        assert not re.search(r"\{[a-zA-Z0-9_]+\}", resolved_sql), control["control_id"]
        assert f"INSERT INTO software_catalog.{control['table']}" in resolved_sql
        expected = control["expect"]
        assert expected["ok"] is False

        with pytest.raises(CatalogConstraintError) as exc_info:
            cat.insert(control["table"], control["row"])
        assert exc_info.value.sqlstate == expected["sqlstate"], control["control_id"]
        assert exc_info.value.constraint == expected["constraint"], control["control_id"]

    elif kind == "ddl_mutation":
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        fwd, rb = FORWARD_SQL, ROLLBACK_SQL
        if control["target"] == "forward":
            assert fwd.count(old_snippet) == 1, control["control_id"]
            fwd = fwd.replace(old_snippet, new_snippet)
        elif control["target"] == "rollback":
            assert rb.count(old_snippet) == 1, control["control_id"]
            rb = rb.replace(old_snippet, new_snippet)
        else:
            pytest.fail(f"Unsupported ddl_mutation target: {control['target']!r}")

        problems = sct.static_checks(fwd, rb)
        assert problems, control["control_id"]
        assert any(control["expected_problem_substring"] in p for p in problems), (
            control["control_id"],
            problems,
        )

    elif kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_t01_module(
            source.replace(old_snippet, new_snippet),
            name=f"sct_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        paired = CONTROLS_BY_ID[control["paired_ddl_control"]]
        broken_fwd = FORWARD_SQL.replace(paired["old_snippet"], paired["new_snippet"])

        baseline_problems = sct.static_checks(broken_fwd, ROLLBACK_SQL)
        mutant_problems = mutant.static_checks(broken_fwd, ROLLBACK_SQL)
        assert any(paired["expected_problem_substring"] in p for p in baseline_problems)
        assert not any(paired["expected_problem_substring"] in p for p in mutant_problems), (
            control["control_id"],
            mutant_problems,
        )

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
