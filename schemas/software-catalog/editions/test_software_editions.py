"""Tests for the software editions contract (UAD-E10-WP04-T01, #670).

Standard library only; Python 3.12+. Flat module in a hyphenated directory with zero
__init__.py files, imported after inserting its directory into sys.path (repo convention).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import software_editions as se  # noqa: E402
from software_editions import SoftwareEditionsStore  # noqa: E402

REPO_ROOT = HERE.parents[2]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "editions.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCHEMA = json.loads((HERE / "software-editions.schema.json").read_text(encoding="utf-8"))
CASES = {c["case_id"]: c for c in FIXTURE["cases"]}


def _sub(value, refs):
    if isinstance(value, str) and value.startswith("$"):
        return refs.get(value[1:], value)
    if isinstance(value, dict):
        return {k: _sub(v, refs) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(v, refs) for v in value]
    return value


def _saved_id(result: dict) -> str | None:
    record = result.get("record") or {}
    if "product" in record:
        return record["product"]["product_id"]
    if "edition" in record:
        return record["edition"]["edition_id"]
    return (result.get("variant") or {}).get("variant_id")


def run_case(case: dict) -> tuple[list[str], SoftwareEditionsStore, dict]:
    store, refs, failures = SoftwareEditionsStore(), {}, []
    for index, operation in enumerate(case["operations"]):
        op = _sub({k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect") and k != "save_as"}, refs)
        result = store.apply(op)
        where = f"{case['case_id']} op {index}"
        if result["disposition"] != operation["expect"]:
            failures.append(f"{where}: {result.get('reason')}")
            continue
        if "expect_reason" in operation and result["reason"] != operation["expect_reason"]:
            failures.append(f"{where}: reason {result['reason']}")
        if result["disposition"] == "accepted" and "save_as" in operation:
            refs[operation["save_as"]] = _saved_id(result)
        variant = result.get("variant") or {}
        edition = (result.get("record") or {}).get("edition") or {}
        view = {**result, **variant, **edition, "name_history": [n["name"] for n in edition.get("names", [])]}
        for key, value in operation.get("expect_fields", {}).items():
            if view.get(key) != value:
                failures.append(f"{where}: {key}={view.get(key)!r}")
        for axis, (value, status) in operation.get("expect_qualifiers", {}).items():
            got = variant["qualifiers"][axis]
            if (got["value"], got["status"]) != (_sub(value, refs), status):
                failures.append(f"{where}: {axis}=({got['value']}, {got['status']})")
        for key, value in operation.get("expect_edition", {}).items():
            if variant["qualifiers"]["ui_edition"].get(key) != value:
                failures.append(f"{where}: ui_edition.{key}")
    if "expect_edition_count" in case and len(store.editions) != case["expect_edition_count"]:
        failures.append(f"{case['case_id']}: {len(store.editions)} editions")
    return failures, store, refs


def test_fixture_metadata_matches_contract() -> None:
    assert FIXTURE["contract_version"] == se.CONTRACT_VERSION
    assert FIXTURE["collection"] == se.COLLECTION and FIXTURE["synthetic_only"] is True
    assert FIXTURE["input_contract"] and FIXTURE["output_shape"]
    for case in FIXTURE["cases"]:
        assert case["description"] and case["disposition"], case["case_id"]


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["case_id"] for c in FIXTURE["cases"]])
def test_each_case(case: dict) -> None:
    assert run_case(case)[0] == []


def _conforms(value, schema, path="$") -> list[str]:
    if "$ref" in schema:
        schema = SCHEMA["$defs"][schema["$ref"].rsplit("/", 1)[-1]]
    types = schema.get("type")
    if types is not None:
        names = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
        allowed = types if isinstance(types, list) else [types]
        if not any(isinstance(value, names[t]) for t in allowed):
            return [f"{path}: type"]
    errors = []
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: enum")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: const")
    if isinstance(value, dict):
        errors += [f"{path}.{k}: missing" for k in schema.get("required", []) if k not in value]
        if schema.get("additionalProperties") is False:
            errors += [f"{path}.{k}: extra" for k in value if k not in schema.get("properties", {})]
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                errors += _conforms(value[key], sub, f"{path}.{key}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errors += _conforms(item, schema["items"], f"{path}[{i}]")
    return errors


def test_stored_editions_and_variants_conform_to_the_schema() -> None:
    for case in FIXTURE["cases"]:
        store = run_case(case)[1]
        for record in store.editions.values():
            assert _conforms(record, {"$ref": "#/$defs/edition_record"}) == []
        for bucket in store.variants.values():
            for variant in bucket["variants"]:
                assert _conforms(variant, {"$ref": "#/$defs/variant"}) == []


def test_same_version_different_edition_is_never_one_variant() -> None:
    _, store, refs = run_case(CASES["free_and_commercial_same_version"])
    assert refs["v-community"] != refs["v-pro"]
    assert store.apply({"operation": "compare_variants", "variant_a": refs["v-community"],
                        "variant_b": refs["v-pro"]})["consolidation"] == "not_automatic"


def test_unknown_is_never_equal_to_a_known_edition() -> None:
    _, store, refs = run_case(CASES["unknown_edition_remains_unknown"])
    for name in ("v-none", "v-unregistered", "v-inferred", "v-conflict", "v-na-version", "v-na-platform"):
        variant = store.variants[refs[name]]["variants"][0]
        assert variant["qualifiers"]["ui_edition"]["value"] == "unknown", name
        assert refs[name] != refs["v-known"]


class TestNegativeControls:
    """Weakened implementations must fail the fixture."""

    def _fixture_fails(self) -> bool:
        return any(run_case(case)[0] for case in FIXTURE["cases"])

    def test_variant_keyed_by_version_only_is_caught(self, monkeypatch) -> None:
        original = se.SoftwareEditionsStore.qualify_release

        def by_version(self, operation):
            result = original(self, operation)
            variant = result["variant"]
            variant["variant_id"] = str(se.uuid.uuid5(se.VARIANT_NAMESPACE, variant["product_id"] + variant["version"]))
            self.variants.setdefault(variant["variant_id"], {"variants": []})["variants"].insert(0, variant)
            return result
        monkeypatch.setattr(se.SoftwareEditionsStore, "qualify_release", by_version)
        assert self._fixture_fails()

    def test_defaulting_an_unknown_edition_is_caught(self, monkeypatch) -> None:
        original = se.SoftwareEditionsStore._qualifier

        def default(self, axis, claims, product_id, version, platform):
            result = original(self, axis, claims, product_id, version, platform)
            if axis == "ui_edition" and result["value"] == "unknown":
                first = next(iter(self.editions.values()))["edition"]
                result.update(value=first["edition_id"], status="evidenced", edition_slug=first["edition_slug"],
                              current_name=first["current_name"], matched_names=["current_name"],
                              license_rights_offered=first["license_rights_offered"])
            return result
        monkeypatch.setattr(se.SoftwareEditionsStore, "_qualifier", default)
        assert self._fixture_fails()

    def test_counting_inferred_claims_is_caught(self, monkeypatch) -> None:
        monkeypatch.setattr(se, "EVIDENCE_ORIGINS", se.CLAIM_ORIGINS)
        assert self._fixture_fails()

    def test_filling_license_rights_from_the_edition_is_caught(self, monkeypatch) -> None:
        original = se.SoftwareEditionsStore.qualify_release

        def fill(self, operation):
            result = original(self, operation)
            qualifiers = result["variant"]["qualifiers"]
            if qualifiers["license_rights"]["value"] == "unknown" and qualifiers["ui_edition"]["status"] == "evidenced":
                qualifiers["license_rights"].update(value=qualifiers["ui_edition"]["license_rights_offered"][0], status="evidenced")
            return result
        monkeypatch.setattr(se.SoftwareEditionsStore, "qualify_release", fill)
        assert self._fixture_fails()
