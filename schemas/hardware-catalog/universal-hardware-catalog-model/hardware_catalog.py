"""Validate the universal hardware catalog model (UAD-E02-WP04-T01, #239).

Standard library only; compatible with Python 3.12+. Checks a catalog dataset
``{entity: [record, ...]}`` against ``contract.json``:

* no unit, device, tenant, network-address or serial field at any depth;
* composite unique keys: (vendor, title) for products, (product, label) for evidenced
  revisions, (namespace, value) for identifiers, (vendor, alias) for governed aliases,
  (subject, name) for specifications;
* namespaced identifiers in normalized form (lowercase hex PCI and USB IDs, SMBIOS
  product-level strings only);
* specifications in normalized units, with explicit unknown values and evidence that
  matches how the value was obtained (published or measured);
* rights-cleared provenance: every evidence item is `cleared` (with terms) or `synthetic`.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTRACT_PATH = HERE / "contract.json"


def load_contract(path: Path = CONTRACT_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _leaks(value, path, contract):
    fields = set(contract["forbidden_fields"])
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = key.lower()
            if lowered in fields or any(s in lowered for s in contract["forbidden_substrings"]):
                yield f"leak: {path}.{key}"
            yield from _leaks(item, f"{path}.{key}", contract)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaks(item, f"{path}[{index}]", contract)


def _evidence_errors(where, evidence, contract):
    if not evidence:
        return [f"no evidence: {where}"]
    errors = []
    for index, item in enumerate(evidence):
        at = f"{where}.evidence[{index}]"
        for key in ("kind", "source", "rights", "retrieved_at"):
            if not item.get(key):
                errors.append(f"evidence field missing: {at}.{key}")
        rights = item.get("rights")
        if rights not in contract["evidence_rights"]["publishable"]:
            errors.append(f"rights not cleared: {at} ({rights})")
        elif rights == "cleared" and not item.get("terms"):
            errors.append(f"terms missing: {at}")
    return errors


def validate(dataset: dict, contract: dict | None = None) -> list[str]:
    contract = contract or load_contract()
    entities = contract["entities"]
    errors = list(_leaks(dataset, "$", contract))
    index = {name: {} for name in entities}

    for name, records in dataset.items():
        if name not in entities:
            errors.append(f"unknown entity: {name}")
            continue
        spec = entities[name]
        for position, record in enumerate(records):
            where = f"{name}[{position}]"
            for field in spec["required"]:
                if field not in record:
                    errors.append(f"missing field: {where}.{field}")
            record_id = record.get("id", "")
            if not str(record_id).startswith(spec["id_prefix"]):
                errors.append(f"bad id: {where}")
            if record_id in index[name]:
                errors.append(f"duplicate: id {record_id}")
            index[name][record_id] = record
            errors += _evidence_errors(where, record.get("evidence"), contract)

    for name, spec in entities.items():
        seen = set()
        for position, record in enumerate(dataset.get(name, [])):
            where = f"{name}[{position}]"
            for field, targets in spec.get("refs", {}).items():
                targets = targets if isinstance(targets, list) else [targets]
                if not any(record.get(field) in index[t] for t in targets):
                    errors.append(f"dangling reference: {where}.{field} -> {record.get(field)}")
            if "unique_together" in spec:
                key = tuple(record.get(f) for f in spec["unique_together"])
                if key in seen:
                    errors.append(f"duplicate: {name} {key}")
                seen.add(key)

    for position, product in enumerate(dataset.get("products", [])):
        if product.get("category") not in contract["categories"]:
            errors.append(f"bad category: products[{position}]")

    labels = set()
    unresolved = set()
    for position, revision in enumerate(dataset.get("revisions", [])):
        where = f"revisions[{position}]"
        status, label = revision.get("revision_status"), revision.get("revision_label")
        if status == "evidenced":
            if not isinstance(label, str) or not label:
                errors.append(f"revision: {where} evidenced revision needs a label")
            elif (revision.get("product_id"), label) in labels:
                errors.append(f"duplicate: revision label {label} for {revision.get('product_id')}")
            labels.add((revision.get("product_id"), label))
        elif status == "unresolved":
            if label is not None:
                errors.append(f"revision: {where} unresolved revision must have a null label")
            if revision.get("product_id") in unresolved:
                errors.append(f"duplicate: second unresolved revision for {revision.get('product_id')}")
            unresolved.add(revision.get("product_id"))
        else:
            errors.append(f"revision: {where} bad status {status!r}")

    patterns = contract["identifier_patterns"]
    for position, identifier in enumerate(dataset.get("identifiers", [])):
        where = f"identifiers[{position}]"
        pattern = patterns.get(identifier.get("namespace"))
        if pattern is None or not re.fullmatch(pattern, str(identifier.get("value", ""))):
            errors.append(f"bad identifier: {where} {identifier.get('namespace')}={identifier.get('value')}")

    products = index["products"]
    alias_keys = {(p.get("vendor_id"), p.get("title", "").casefold()): pid for pid, p in products.items()}
    seen_alias = set()
    for position, alias in enumerate(dataset.get("aliases", [])):
        product = products.get(alias.get("product_id"))
        if not product:
            continue
        key = (product.get("vendor_id"), alias.get("alias", "").casefold())
        owner = alias_keys.get(key)
        if key in seen_alias or (owner and owner != alias.get("product_id")):
            errors.append(f"duplicate: alias {alias.get('alias')!r} is ambiguous within vendor {product.get('vendor_id')}")
        seen_alias.add(key)

    units, statuses = contract["spec_units"], contract["value_statuses"]
    present = {}
    for position, spec in enumerate(dataset.get("specifications", [])):
        where = f"specifications[{position}]"
        name, status, value = spec.get("name"), spec.get("value_status"), spec.get("value")
        present.setdefault(spec.get("subject_id"), set()).add(name)
        if name not in units:
            errors.append(f"unknown spec: {where} {name}")
            continue
        if spec.get("unit") != units[name]:
            errors.append(f"unit: {where} {name} must be in {units[name]}, got {spec.get('unit')}")
        if status not in statuses:
            errors.append(f"unknown value: {where} bad status {status!r}")
        elif status == "unknown":
            if value is not None:
                errors.append(f"unknown value: {where} unknown spec must have a null value")
        else:
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                errors.append(f"unknown value: {where} {status} spec needs a non-negative number (use value_status unknown)")
            kinds = {e.get("kind") for e in spec.get("evidence", [])}
            if statuses[status] not in kinds:
                errors.append(f"evidence kind: {where} {status} value needs {statuses[status]} evidence")

    for product_id, product in products.items():
        for name in contract["required_specs"].get(product.get("category"), []):
            if name not in present.get(product_id, set()):
                errors.append(f"missing required spec: {product_id} {name} (record it, as unknown if needed)")
    return errors


def apply_patch(dataset: dict, patch: list[dict]) -> dict:
    """Fixture mutations: {"op": "set"|"delete"|"append", "path": [...], "value": ...}."""
    result = copy.deepcopy(dataset)
    for change in patch:
        node = result
        for key in change["path"][:-1]:
            node = node[key]
        last = change["path"][-1]
        if change["op"] == "set":
            node[last] = change["value"]
        elif change["op"] == "delete":
            del node[last]
        elif change["op"] == "append":
            node[last].append(change["value"])
    return result


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    base = validate(fixture["catalog"])
    if base:
        failures.append(f"base catalog: {base}")
    for case in fixture["negative_cases"]:
        errors = validate(apply_patch(fixture["catalog"], case["patch"]))
        if not any(e.startswith(case["expect_error"]) for e in errors):
            failures.append(f"{case['name']}: expected '{case['expect_error']}', got {errors}")
    return failures


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/hardware-catalog.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
