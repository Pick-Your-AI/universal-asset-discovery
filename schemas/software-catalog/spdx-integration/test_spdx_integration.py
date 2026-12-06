"""Tests for the SPDX integration contract (UAD-E10-WP14-T01, #723).

Standard library only; Python 3.12+. Flat module in a hyphenated directory with zero
__init__.py files, imported after inserting its directory into sys.path (repo convention).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import spdx_integration as si  # noqa: E402
from spdx_integration import SpdxClaimStore, SpdxRefused, parse_expression  # noqa: E402

REPO_ROOT = MODULE_DIR.parents[2]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "spdx-integration.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCHEMA = json.loads((MODULE_DIR / "spdx-integration.schema.json").read_text(encoding="utf-8"))
NS = "https://synthetic.invalid/spdx/doc-1"


def _result_view(result: dict) -> dict:
    return result.get("parsed") or (result.get("record") or {}).get("claim") or {}


def run_case(case: dict) -> tuple[list[str], SpdxClaimStore, list[dict]]:
    store, failures, accepted = SpdxClaimStore(), [], []
    for index, operation in enumerate(case["operations"]):
        result = store.apply({k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect")})
        where = f"{case['case_id']} op {index}"
        if result["disposition"] != operation["expect"]:
            failures.append(f"{where}: {result}")
            continue
        if "expect_reason" in operation and result["reason"] != operation["expect_reason"]:
            failures.append(f"{where}: reason {result['reason']}")
        view = _result_view(result)
        for key, value in operation.get("expect_fields", {}).items():
            if view.get(key) != value:
                failures.append(f"{where}: {key}={view.get(key)!r}")
        if "expect_tree" in operation and view.get("tree") != operation["expect_tree"]:
            failures.append(f"{where}: tree {view.get('tree')}")
        if result["disposition"] == "accepted":
            accepted.append(view)
    if "expect_claim_count" in case and len(store.claims) != case["expect_claim_count"]:
        failures.append(f"{case['case_id']}: {len(store.claims)} claims")
    return failures, store, accepted


def test_fixture_metadata_matches_contract() -> None:
    assert FIXTURE["contract_version"] == si.CONTRACT_VERSION
    assert FIXTURE["collection"] == si.COLLECTION and FIXTURE["synthetic_only"] is True
    assert FIXTURE["license_list_version"] == si.LICENSE_LIST_VERSION
    assert FIXTURE["input_contract"] and FIXTURE["output_shape"]
    for case in FIXTURE["cases"]:
        assert case["description"] and case["disposition"], case["case_id"]


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["case_id"] for c in FIXTURE["cases"]])
def test_each_case(case: dict) -> None:
    assert run_case(case)[0] == []


def test_accepted_expressions_round_trip_and_keep_operators() -> None:
    checked = 0
    for case in FIXTURE["cases"]:
        for view in run_case(case)[2]:
            if view["assertion_kind"] != "expression":
                continue
            policy = {"unknown_id": "flag", "deprecated_id": "flag"}
            scope = view["identifiers"][0].get("scope", "")
            again = parse_expression(view["canonical"], policy, scope.removeprefix("document:") if scope.startswith("document:") else NS)
            assert (again["canonical"], again["tree"], again["operators"]) == (view["canonical"], view["tree"], view["operators"])
            checked += 1
    assert checked >= 15


def test_every_pinned_identifier_parses_case_insensitively_to_its_canonical_form() -> None:
    policy = {"unknown_id": "refuse", "deprecated_id": "flag"}
    for license_id, deprecated in si.SPDX_LIST["licenses"].items():
        base = license_id[:-1] if license_id.endswith("+") else license_id
        parsed = parse_expression(license_id.lower(), policy)
        assert parsed["canonical"] == base + ("+" if license_id.endswith("+") else ""), license_id
        if not license_id.endswith("+"):
            assert parsed["identifiers"][0]["status"] == ("deprecated" if deprecated else "listed"), license_id
    for exception_id, deprecated in si.SPDX_LIST["exceptions"].items():
        parsed = parse_expression(f"MIT WITH {exception_id.lower()}", policy)
        assert parsed["canonical"] == f"MIT WITH {exception_id}"
        assert parsed["identifiers"][1]["status"] == ("deprecated" if deprecated else "listed"), exception_id


def test_pinned_snapshot_is_complete_and_traceable() -> None:
    source = si.SPDX_LIST["source"]
    assert si.SPDX_LIST["license_list_version"] == "3.29.0" and source["tag"] == "v3.29.0"
    assert len(source["commit"]) == 40 and len(si.SPDX_LIST["grammar"]["commit"]) == 40
    assert len(si.SPDX_LIST["licenses"]) == source["files"]["json/licenses.json"]["entries"] == 740
    assert len(si.SPDX_LIST["exceptions"]) == source["files"]["json/exceptions.json"]["entries"] == 86
    assert all(len(f["sha256"]) == 64 for f in source["files"].values())
    lowered = [i.lower() for i in si.SPDX_LIST["licenses"]]
    assert len(set(lowered)) == len(lowered)  # case-insensitive matching is unambiguous


def _conforms(value, schema, path="$") -> list[str]:
    types = schema.get("type")
    if types is not None:
        names = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None), "integer": int}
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


def test_every_stored_record_conforms_to_the_schema() -> None:
    for case in FIXTURE["cases"]:
        for record in run_case(case)[1].claims.values():
            assert _conforms(record, SCHEMA) == [], record["claim"]["claim_id"]


def test_parsed_claims_never_become_an_approved_licensing_decision() -> None:
    licensing = sys.modules["uad_licensing_metadata_for_spdx"]
    store = licensing.LicensingStore()
    for n, value in enumerate(("NOASSERTION", "NONE", "GPL-2.0-or-later WITH Classpath-exception-2.0 OR MIT")):
        parsed = parse_expression(value)
        result = store.apply({"operation": "submit_claim", "license_claim_id": f"lc-spdx-{n}", "product_id": "prod-synthetic",
                              "source": "observed", "declared_license": si.to_licensing_declared_license(parsed)})
        assert result["disposition"] == "accepted"
        claim = result["claim"]
        assert claim["redistribution_decision"]["decision"] == "held"
        assert claim["license_kind"] == ("declared" if parsed["assertion_kind"] == "expression" else "missing")
        assert parsed["permission"] == "not_verified"


def test_deep_nesting_fails_closed() -> None:
    with pytest.raises(SpdxRefused) as error:
        parse_expression("(" * 65 + "MIT" + ")" * 65)
    assert error.value.reason == "expression_too_deep"
    with pytest.raises(SpdxRefused):
        parse_expression("MIT OR " * 1000 + "MIT")


class TestNegativeControls:
    """Weakened parsers must fail the fixture."""

    def _fixture_fails(self) -> bool:
        return any(run_case(case)[0] for case in FIXTURE["cases"])

    def test_left_to_right_precedence_is_caught(self, monkeypatch) -> None:
        def flat(self):  # treat AND and OR with equal precedence, left to right
            node = self.with_expr()
            while si._OPERATORS.get(self.peek()) in ("AND", "OR"):
                op = si._OPERATORS[self.take()].lower()
                node = {"type": op, "args": [node, self.with_expr()]}
            return node
        monkeypatch.setattr(si._Parser, "or_expr", flat)
        assert self._fixture_fails()

    def test_dropping_document_scope_is_caught(self, monkeypatch) -> None:
        original = si._Parser._ref

        def unscoped(self, token, kind):
            node = original(self, token, kind)
            node["scope"] = "global"
            return node
        monkeypatch.setattr(si._Parser, "_ref", unscoped)
        assert self._fixture_fails()

    def test_treating_noassertion_as_an_expression_is_caught(self, monkeypatch) -> None:
        monkeypatch.setattr(si, "_SPECIAL", ())
        monkeypatch.setitem(si._LICENSES, "noassertion", ("NOASSERTION", False))
        assert self._fixture_fails()

    def test_ignoring_the_policy_is_caught(self, monkeypatch) -> None:
        monkeypatch.setattr(si._Parser, "_status", lambda self, deprecated, known, what:
                            "unknown" if not known else ("deprecated" if deprecated else "listed"))
        assert self._fixture_fails()
