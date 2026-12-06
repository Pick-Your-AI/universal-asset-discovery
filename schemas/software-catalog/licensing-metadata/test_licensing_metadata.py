"""Tests for the licensing metadata contract (UAD-E10-WP13-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory with zero __init__.py files and is imported flat after
inserting its directory into sys.path (repo convention).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "software-catalog").is_dir(), "repo root resolution is off"

from licensing_metadata import LicensingStore, find_forbidden_keys  # noqa: E402

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "licensing-metadata.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        store = LicensingStore()
        for position, operation in enumerate(case["ops"]):
            result = store.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            claim = result.get("claim")
            if claim is None:
                continue
            if "decision" in expect:
                assert claim["redistribution_decision"]["decision"] == expect["decision"], case_id
            if "license_kind" in expect:
                assert claim["license_kind"] == expect["license_kind"], case_id
            if "declared_spdx" in expect:
                assert claim["declared_license"]["spdx"] == expect["declared_spdx"], case_id
            if "concluded_kind" in expect:
                assert claim["concluded_review"]["concluded"]["license_kind"] == expect["concluded_kind"], case_id
            if "declared_spdx_still" in expect:
                assert claim["declared_license"]["spdx"] == expect["declared_spdx_still"], case_id
            if "public_access_is_not_a_grant" in expect:
                assert result["public_access_is_not_a_grant"] is True, case_id
            if "source_revision" in expect:
                assert claim["source_revision"] == expect["source_revision"], case_id
            if "claim_text_ref" in expect:
                assert claim["claim_text_ref"] == expect["claim_text_ref"], case_id
            if "attribution" in expect:
                assert claim["attribution"] == expect["attribution"], case_id


def test_declared_mit_vs_source_custom_license() -> None:
    store = LicensingStore()
    store.apply({
        "operation": "submit_claim", "license_claim_id": "lc-mit-custom", "product_id": "prod-x",
        "source": "submitted", "declared_license": {"spdx": "MIT"}, "public_access": True,
        "source_revision": "rev-x", "claim_text_ref": "licenses/lc-x.txt",
    })
    reviewed = store.apply({
        "operation": "record_review", "license_claim_id": "lc-mit-custom", "reviewer": "rev-1",
        "at": "2026-02-01T00:00:00Z",
        "concluded": {"license_kind": "custom", "custom_text_ref": "licenses/custom-x.txt",
                      "note": "source text is custom, not MIT"},
    })
    claim = reviewed["claim"]
    # Declared claim survives the review unchanged.
    assert claim["declared_license"]["spdx"] == "MIT"
    # Conclusion is stored separately and holds the decision.
    assert claim["concluded_review"]["concluded"]["license_kind"] == "custom"
    assert claim["redistribution_decision"]["decision"] == "held"
    # Public access never becomes a grant.
    assert claim["public_access"] is True
    assert claim["redistribution_decision"]["decision"] != "approved"


def test_missing_license_and_marketing_label_hold_decisions() -> None:
    store = LicensingStore()
    for claim_id, declared, kind in (
        ("lc-missing", {}, "missing"),
        ("lc-marketing", {"marketing_label": "Free Edition"}, "marketing_label_only"),
    ):
        submitted = store.apply({
            "operation": "submit_claim", "license_claim_id": claim_id, "product_id": "prod-y",
            "source": "observed", "declared_license": declared, "public_access": True,
        })
        assert submitted["claim"]["license_kind"] == kind
        assert submitted["claim"]["redistribution_decision"]["decision"] == "held"
    # Without a review, no decision can ever be set (no auto-approval path).
    denied = store.apply({
        "operation": "set_decision", "license_claim_id": "lc-marketing", "decision": "approved",
        "reason": "auto", "actor": "x", "at": "2026-02-02T00:00:00Z",
    })
    assert denied["reason"] == "decision_without_review"


def test_forbidden_keys_refused_at_any_depth() -> None:
    assert find_forbidden_keys({"installed_count": 3}) == ["installed_count"]
    assert find_forbidden_keys({"meta": {"nested": [{"tenant_id": "t"}]}}) == ["tenant_id"]
    assert find_forbidden_keys({"unit_serial": "SN-1", "device_id": "d-1"}) == ["device_id", "unit_serial"]
    assert find_forbidden_keys({"spdx": "MIT", "source_revision": "rev"}) == []
    store = LicensingStore()
    refused = store.apply({
        "operation": "submit_claim", "license_claim_id": "lc-secret", "product_id": "prod-z",
        "source": "submitted", "declared_license": {"spdx": "MIT"}, "public_access": False,
        "user_data": {"deep": {"installation": "i-1"}},
    })
    assert refused["disposition"] == "refused"
    assert refused["reason"] == "forbidden_keys_found"
    assert "license_claim_id" not in store.claims


def test_unknown_license_traceability() -> None:
    store = LicensingStore()
    store.apply({
        "operation": "submit_claim", "license_claim_id": "lc-unknown", "product_id": "prod-w",
        "source": "inferred", "declared_license": {}, "public_access": False,
        "source_revision": "rev-w", "claim_text_ref": "licenses/unknown-w.txt",
    })
    reviewed = store.apply({
        "operation": "record_review", "license_claim_id": "lc-unknown", "reviewer": "rev-1",
        "at": "2026-02-01T00:00:00Z", "concluded": {"license_kind": "unknown", "note": "unrecognized"},
    })
    assert reviewed["claim"]["redistribution_decision"]["decision"] == "held"
    view = store.apply({"operation": "view_claim", "license_claim_id": "lc-unknown"})
    assert view["claim"]["claim_text_ref"] == "licenses/unknown-w.txt"
    assert view["claim"]["source_revision"] == "rev-w"
