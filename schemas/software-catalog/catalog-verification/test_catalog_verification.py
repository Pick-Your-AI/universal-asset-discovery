"""Tests for the catalog verification contract (UAD-E10-WP23-T01, #732).

Standard library only; Python 3.12+. Flat module in a hyphenated directory with zero
__init__.py files, imported after inserting its directory into sys.path (repo convention).
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import catalog_verification as cv  # noqa: E402
from catalog_verification import CatalogVerificationStore  # noqa: E402

REPO_ROOT = MODULE_DIR.parents[2]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "catalog-verification.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCHEMA = json.loads((MODULE_DIR / "catalog-verification.schema.json").read_text(encoding="utf-8"))
CASES = {c["case_id"]: c for c in FIXTURE["cases"]}


def _view(result: dict) -> dict:
    review = result.get("review")
    if not review:
        return {}
    return {**review,
            "digest_status": {f"{d['scope']['artifact_id']}/{d['scope']['covers']}": d["status"] for d in review["digests"]},
            "license_status": review["license"]["status"], "license_value": review["license"]["value"],
            "license_declaration_ids": [d["claim_id"] for d in review["license"]["declarations"]],
            "signature_status": [s["status"] for s in review["signatures"]],
            "unsupported": [[u["claim_id"], u["reason"]] for u in review["unsupported_claims"]],
            "version_status": review["version"]["status"], "version_id": review["version"]["version_id"],
            "version": {k: review["version"][k] for k in ("status", "version_id", "build_id", "match_outcome", "match_method")}}


def run_case(case: dict) -> tuple[list[str], CatalogVerificationStore]:
    store, failures = CatalogVerificationStore(), []
    for index, operation in enumerate(case["operations"]):
        result = store.apply({k: copy.deepcopy(v) for k, v in operation.items() if not k.startswith("expect")})
        where = f"{case['case_id']} op {index}"
        if result["disposition"] != operation["expect"]:
            failures.append(f"{where}: {result.get('reason')} {result.get('blocking')}")
            continue
        if "expect_reason" in operation and result["reason"] != operation["expect_reason"]:
            failures.append(f"{where}: reason {result['reason']}")
        if "expect_blocking" in operation and result.get("blocking") != operation["expect_blocking"]:
            failures.append(f"{where}: blocking {result.get('blocking')}")
        view = _view(result)
        for key, value in operation.get("expect_fields", {}).items():
            if view.get(key) != value:
                failures.append(f"{where}: {key}={view.get(key)!r}")
        verified = result.get("verified") or {}
        for key, value in operation.get("expect_verified", {}).items():
            if verified.get(key) != value:
                failures.append(f"{where}: verified.{key}={verified.get(key)!r}")
        if "expect_verified_license" in operation:
            license_ = verified["license"]
            got = {"value": license_["value"], "selected_claim_id": license_["selected_claim_id"],
                   "competing_ids": [d["claim_id"] for d in license_["competing_declarations"]]}
            if got != operation["expect_verified_license"]:
                failures.append(f"{where}: verified license {got}")
        if "expect_verified_unsupported" in operation:
            if [u["claim_id"] for u in verified["unsupported_claims"]] != operation["expect_verified_unsupported"]:
                failures.append(f"{where}: verified unsupported claims")
    if "expect_review_count" in case and len(store.reviews) != case["expect_review_count"]:
        failures.append(f"{case['case_id']}: {len(store.reviews)} reviews")
    return failures, store


def test_fixture_metadata_matches_contract() -> None:
    assert FIXTURE["contract_version"] == cv.CONTRACT_VERSION
    assert FIXTURE["collection"] == cv.COLLECTION and FIXTURE["synthetic_only"] is True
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


def test_every_stored_review_conforms_to_the_schema() -> None:
    for case in FIXTURE["cases"]:
        for record in run_case(case)[1].reviews.values():
            assert _conforms(record, SCHEMA) == [], record["review"]["review_id"]


def test_unknown_values_are_never_filled_in() -> None:
    store = run_case(CASES["incomplete_version_match"])[1]
    for record in store.reviews.values():
        review = record["review"]
        assert review["version"]["version_id"] is None and review["version"]["build_id"] is None
        if review["license"]["status"] == "unknown":
            assert review["license"]["value"] is None and review["license"]["selected_claim_id"] is None


def test_verified_record_cites_a_promoted_ingestion_stage() -> None:
    ingestion = sys.modules["uad_catalog_ingestion_for_verification"]
    staging = ingestion.CatalogIngestionStore()
    snapshot = {"version": "2.1.3", "license": "MIT"}
    checksum = hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    staged = staging.apply({"operation": "ingest", "feed": {"rows": [{
        "publisher_id": "pub-syn", "package_id": "prod-syn-widget", "source_id": "synthetic-publisher-feed", "source": "submitted",
        "mapping_version": "1.0.0", "snapshot": snapshot, "checksum": checksum, "provenance": {"version": "feed", "license": "feed"},
        "consent": {"metadata_consent": True}, "redistribution_policy": {"authorized": True, "license": "MIT"}}]}})
    stage_id = staged["stages"][0]["stage_id"]
    assert staging.apply({"operation": "promote", "stage_id": stage_id})["disposition"] == "accepted"

    operations = copy.deepcopy(CASES["paired_matching_source_digests"]["operations"][:2])
    for claim in operations[0]["claims"]:
        if claim["source_id"] == "synthetic-publisher-feed":
            claim["ingestion_stage_id"] = stage_id
    store = CatalogVerificationStore()
    for operation in operations:
        assert store.apply({k: v for k, v in operation.items() if not k.startswith("expect")})["disposition"] == "accepted"
    verified = store.apply({"operation": "verified_record", "review_id": "rv-match"})["verified"]
    cited = {s["ingestion_stage_id"] for s in verified["version_sources"] + verified["license"]["sources"]}
    assert stage_id in cited


class TestNegativeControls:
    """Weakened implementations must fail the fixture."""

    def _fixture_fails(self) -> bool:
        return any(run_case(case)[0] for case in FIXTURE["cases"])

    def test_counting_inferred_claims_as_evidence_is_caught(self, monkeypatch) -> None:
        monkeypatch.setattr(cv, "EVIDENCE_ORIGINS", cv.CLAIM_ORIGINS)
        assert self._fixture_fails()

    def test_auto_selecting_a_license_is_caught(self, monkeypatch) -> None:
        original = cv.CatalogVerificationStore._license

        def first_wins(claims):
            result = original(claims)
            if result["declarations"]:
                result.update(status="consistent", value=result["declarations"][0]["value"])
            return result
        monkeypatch.setattr(cv.CatalogVerificationStore, "_license", staticmethod(first_wins))
        assert self._fixture_fails()

    def test_filling_in_an_incomplete_version_is_caught(self, monkeypatch) -> None:
        original = cv.CatalogVerificationStore._version

        def fill(matcher, subject, version_claims, build_claims):
            result = original(matcher, subject, version_claims, build_claims)
            if result["status"] == "incomplete":
                result.update(status="matched", version_id="v-2.1.3", build_id="b-2.1.3-amd64")
            return result
        monkeypatch.setattr(cv.CatalogVerificationStore, "_version", staticmethod(fill))
        assert self._fixture_fails()

    def test_merging_digest_scopes_is_caught(self, monkeypatch) -> None:
        original = cv.CatalogVerificationStore._digests
        monkeypatch.setattr(cv.CatalogVerificationStore, "_digests", staticmethod(
            lambda claims: original([dict(c, scope=dict(c["scope"], covers="artifact")) for c in claims])))
        assert self._fixture_fails()
