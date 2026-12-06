"""Validate synthetic datasets against the three-collection contract (UAD-E02-WP02-T01).

Standard library only; compatible with Python 3.12+.

A dataset is ``{schema: {table: [record, ...]}}``. Every record has a string ``id``.
The checks enforce docs/adrs/0001-separate-collections.md:

* only the three declared schemas exist;
* catalog records carry no tenant, user, device, observation, raw payload or serial field,
  at any nesting depth;
* user_data records carry ``tenant_id``; references point only in the declared directions,
  resolve to an existing record, and user_data-to-user_data references stay in one tenant;
* one device record belongs to exactly one tenant (no shared device records);
* migration SQL for one schema does not name another schema.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

CONTRACT_PATH = Path(__file__).resolve().with_name("contract.json")


@dataclass(frozen=True)
class Violation:
    code: str
    path: str
    message: str


def load_contract(path: Path = CONTRACT_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _forbidden_keys(value, path, contract):
    fields = set(contract["catalog_forbidden_fields"])
    substrings = [s.lower() for s in contract["catalog_forbidden_substrings"]]
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}"
            lowered = key.lower()
            if lowered in fields or any(s in lowered for s in substrings):
                yield Violation("catalog_forbidden_field", here, f"catalog record contains '{key}'")
            yield from _forbidden_keys(item, here, contract)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _forbidden_keys(item, f"{path}[{index}]", contract)


def validate_dataset(dataset: dict, contract: dict | None = None) -> list[Violation]:
    contract = contract or load_contract()
    schemas = contract["schemas"]
    violations: list[Violation] = []

    index: dict[str, dict[str, dict]] = {name: {} for name in schemas}
    device_tenants: dict[str, set] = {}
    for schema, tables in dataset.items():
        if schema not in schemas:
            violations.append(Violation("unknown_schema", schema, f"schema '{schema}' is not declared"))
            continue
        for table, records in tables.items():
            for position, record in enumerate(records):
                path = f"{schema}.{table}[{position}]"
                record_id = record.get("id")
                if not isinstance(record_id, str) or not record_id:
                    violations.append(Violation("missing_id", path, "record has no string id"))
                    continue
                if record_id in index[schema]:
                    violations.append(Violation("duplicate_id", path, f"id {record_id} repeats in {schema}"))
                index[schema][record_id] = record
                if schemas[schema]["tenant_scoped"]:
                    if not record.get("tenant_id"):
                        violations.append(Violation("missing_tenant", path, "user_data record lacks tenant_id"))
                    if table == "device":
                        device_tenants.setdefault(record_id, set()).add(record.get("tenant_id"))
                else:
                    violations.extend(_forbidden_keys(record, path, contract))

    for device_id, tenants in device_tenants.items():
        if len(tenants) > 1:
            violations.append(Violation("shared_device", f"user_data.device:{device_id}",
                                        "one device record appears under several tenants"))

    rules = {}
    for rule in contract["references"]:
        rules.setdefault(rule["field"], []).append(rule)
    for schema, tables in dataset.items():
        if schema not in schemas:
            continue
        for table, records in tables.items():
            for position, record in enumerate(records):
                path = f"{schema}.{table}[{position}]"
                for field, target_id in record.items():
                    if field not in rules or (table == "device" and field == "device_id"):
                        continue
                    allowed = [r for r in rules[field] if r["from"] == schema]
                    if not allowed:
                        violations.append(Violation("reference_direction", f"{path}.{field}",
                                                    f"{schema} may not reference via '{field}'"))
                        continue
                    rule = allowed[0]
                    target = index[rule["to"]].get(target_id)
                    if target is None:
                        violations.append(Violation("dangling_reference", f"{path}.{field}",
                                                    f"{target_id} not found in {rule['to']}"))
                    elif rule.get("same_tenant") and target.get("tenant_id") != record.get("tenant_id"):
                        violations.append(Violation("cross_tenant_reference", f"{path}.{field}",
                                                    "reference crosses tenants"))
    return violations


def validate_migration_sql(schema: str, sql: str, contract: dict | None = None) -> list[Violation]:
    """Reject migration SQL for ``schema`` that names another declared schema."""
    contract = contract or load_contract()
    violations = []
    for other in contract["schemas"]:
        if other != schema and re.search(rf"\b{re.escape(other)}\s*\.", sql, re.IGNORECASE):
            violations.append(Violation("cross_schema_migration", schema,
                                        f"migration for {schema} names {other}"))
    return violations


def run_fixture(path: Path, contract: dict | None = None) -> list[str]:
    """Return failures for every case whose result differs from its declared expectation."""
    contract = contract or load_contract()
    failures = []
    for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
        codes = {v.code for v in validate_dataset(case["dataset"], contract)}
        if case["expect"] == "accept" and codes:
            failures.append(f"{case['name']}: expected accept, got {sorted(codes)}")
        if case["expect"] == "reject" and not set(case["expect_codes"]) <= codes:
            failures.append(f"{case['name']}: expected {case['expect_codes']}, got {sorted(codes)}")
    return failures


if __name__ == "__main__":
    fixture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tests/fixtures/planning/e02/collections.json")
    problems = run_fixture(fixture)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {fixture}")
    sys.exit(1 if problems else 0)
