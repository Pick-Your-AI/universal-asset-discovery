"""Offline contract tests for UAD-E16-WP09-T01-ST01 (#1231).

Exercises every synthetic store mapping, key-custody invariant, rollout
inventory case, and provider-status scenario/negative control in
``tests/fixtures/security/encryption-rest.json`` and
``docs/security/encryption-rest.md`` against the parent T01 evaluator and
``FakeStorageProvider`` in
``docs/security/test_e16_wp09_at_rest_encryption_and_keys_by_data_class.py``:
  - Every durable store specifies key owner, key reference, failure behavior,
    and verification evidence under three-collection isolation
  - FakeStorageProvider uses nonproduction policy metadata and reports store
    encryption state without exposing key material
  - Key-material field names and secret-shaped value patterns are rejected
  - Unavailable storage providers fail closed (``custody_unverified``)
  - Rollout inventory gate blocks missing backup/queue claims, unverified
    custody, missing key-custody metadata, admitted unsupported stores, and
    catalog boundary violations
  - Exact doc-sync between ``docs/security/encryption-rest.md`` and the fixture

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_T01_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp09_at_rest_encryption_and_keys_by_data_class.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "encryption-rest.json"
DOC_PATH = ROOT / "docs" / "security" / "encryption-rest.md"


def _load_parent_t01(module_name: str = "uad_e16_wp09_t01_encryption_rest") -> Any:
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_T01_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_parent_t01()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
STORES: list[dict[str, Any]] = FIXTURE["stores"]
INVENTORY_CASES: list[dict[str, Any]] = FIXTURE["inventory_cases"]
PROVIDER_STATUS_CASES: list[dict[str, Any]] = FIXTURE["provider_status_cases"]

# Runtime-assembled synthetic secret-shaped samples; never stored as literals.
RUNTIME_SECRET_SAMPLES: list[tuple[str, str]] = [
    (
        "pem_private_key",
        "-----BEGIN " + "PRIVATE KEY-----\nsynthetic-test-only\n-----END " + "PRIVATE KEY-----",
    ),
    ("aws_access_key_id", "AKIA" + "0" * 16),
    ("github_token", "ghp" + "_" + "syntheticTestOnly0123456789"),
    ("slack_token", "xoxb" + "-synthetic-test-only-0001"),
    ("stripe_live_key", "sk_" + "live_" + "syntheticTestOnly01234"),
    (
        "jwt_token",
        "eyJ" + "syntheticHeader01.eyJ" + "syntheticPayload01.syntheticSig01",
    ),
]


def _doc_text() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Layout, synthetic markers, and doc-sync guarantees
# ---------------------------------------------------------------------------


def test_layout_synthetic_markers_and_no_package_inits() -> None:
    assert PARENT_T01_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "docs" / "security",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "nonprod" in FIXTURE["policy_environment"]
    assert "UAD-E16-WP09-T01" in FIXTURE["issue_refs"]
    assert "UAD-E16-WP09-T01-ST01" in FIXTURE["issue_refs"]
    assert not parent_t01._contains_key_material(FIXTURE)

    assert len({s["store_id"] for s in STORES}) == len(STORES)
    assert len({c["case_id"] for c in INVENTORY_CASES}) == len(INVENTORY_CASES)
    assert len({c["case_id"] for c in PROVIDER_STATUS_CASES}) == len(PROVIDER_STATUS_CASES)


def test_doc_store_matrix_and_st01_contract_alignment() -> None:
    doc = _doc_text()
    assert "#1231" in doc
    assert "UAD-E16-WP09-T01-ST01" in doc
    assert "FakeStorageProvider" not in doc or "nonproduction" in doc.lower() or "non-leaking" in doc.lower()

    block = doc.split("<!-- BEGIN store-matrix -->", 1)[1].split("<!-- END store-matrix -->", 1)[0]
    parsed_rows: list[tuple[str, ...]] = []
    for line in block.strip().splitlines():
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != 9 or cells[0].startswith("-") or cells[0] == "Store ID" or not cells[0]:
            continue
        parsed_rows.append(tuple(cells))

    expected_rows = [
        (
            s["store_id"],
            s["data_class"],
            s["store_kind"],
            s["collection"],
            s["disposition"],
            s["key_owner"],
            s["key_ref"],
            s["failure_behavior"],
            s["evidence"],
        )
        for s in STORES
    ]
    assert parsed_rows == expected_rows

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------------------------------------
# 2. Durable store custody, failure behavior, and evidence mapping (ST01)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("store", STORES, ids=[s["store_id"] for s in STORES])
def test_every_durable_store_maps_owner_failure_behavior_and_evidence(store: dict[str, Any]) -> None:
    assert store["data_class"] in FIXTURE["data_classes"], store["store_id"]
    assert store["platform"] in FIXTURE["platform_responsibilities"], store["store_id"]
    assert store["store_kind"] in parent_t01.SENSITIVE_STORE_KINDS, store["store_id"]
    assert store["disposition"] in parent_t01.VALID_DISPOSITIONS, store["store_id"]

    for field in ("store_id", "collection", "key_owner", "key_ref", "key_version", "failure_behavior", "evidence"):
        val = store.get(field)
        assert isinstance(val, str) and val.strip(), (store["store_id"], field)

    if store["disposition"] == "encrypted_controlled":
        assert store["encrypted"] is True, store["store_id"]
        assert store["custody_verified"] is True, store["store_id"]
        assert store["admitted_for_rollout"] is True, store["store_id"]
        assert store["cipher"] != "none", store["store_id"]
        assert store["key_ref"] != "none" and "synthetic-example" in store["key_ref"], store["store_id"]
        assert store["key_version"] != "none", store["store_id"]
        assert "fail_closed" in store["failure_behavior"], store["store_id"]
    else:
        assert store["encrypted"] is False, store["store_id"]
        assert store["custody_verified"] is False, store["store_id"]
        assert store["admitted_for_rollout"] is False, store["store_id"]
        assert store["cipher"] == "none", store["store_id"]
        assert store["key_ref"] == "none", store["store_id"]
        assert store["key_version"] == "none", store["store_id"]
        assert "not_admitted_fail_closed" in store["failure_behavior"], store["store_id"]


def test_collections_store_kinds_and_platforms_fully_covered() -> None:
    collections = {s["collection"] for s in STORES}
    assert {"user_data", "hardware_catalog", "software_catalog", "all_collections_platform_artifact"} <= collections

    kinds = {s["store_kind"] for s in STORES}
    assert kinds == parent_t01.SENSITIVE_STORE_KINDS

    platforms = {s["platform"] for s in STORES}
    assert platforms == set(FIXTURE["platform_responsibilities"].keys())

    # Catalog stores share curated catalog custody and never use user_data key_refs.
    user_store = next(s for s in STORES if s["store_id"] == "pg_user_data")
    hw_store = next(s for s in STORES if s["store_id"] == "pg_hardware_catalog")
    sw_store = next(s for s in STORES if s["store_id"] == "pg_software_catalog")
    assert hw_store["key_ref"] == sw_store["key_ref"]
    assert user_store["key_ref"] != hw_store["key_ref"]


# ---------------------------------------------------------------------------
# 3. FakeStorageProvider & nonproduction policy metadata (ST01)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_env", ["production", "prod", "staging", ""])
def test_fake_storage_provider_requires_nonproduction_policy_metadata(bad_env: str) -> None:
    with pytest.raises(AssertionError):
        parent_t01.FakeStorageProvider(bad_env, STORES)


@pytest.mark.parametrize("store", STORES, ids=[s["store_id"] for s in STORES])
def test_fake_storage_provider_reports_each_store_without_key_material(store: dict[str, Any]) -> None:
    provider = parent_t01.FakeStorageProvider(FIXTURE["policy_environment"], STORES)
    decision, report = provider.report_state(store["store_id"])
    assert decision == "reported"
    assert isinstance(report, dict)
    assert set(report.keys()) == set(provider.SAFE_FIELDS) | {"policy_environment"}
    assert report["policy_environment"] == FIXTURE["policy_environment"]
    assert report["store_id"] == store["store_id"]
    assert report["key_owner"] == store["key_owner"]
    assert report["key_ref"] == store["key_ref"]
    assert report["key_version"] == store["key_version"]
    assert report["custody_verified"] is store["custody_verified"]
    assert report["evidence"] == store["evidence"]
    assert report["encrypted"] is store["encrypted"]
    assert report["disposition"] == store["disposition"]
    assert not parent_t01._contains_key_material(report)


@pytest.mark.parametrize(
    "case",
    PROVIDER_STATUS_CASES,
    ids=[c["case_id"] for c in PROVIDER_STATUS_CASES],
)
def test_fixture_provider_status_cases(case: dict[str, Any]) -> None:
    snapshot = copy.deepcopy(case)
    provider = parent_t01.FakeStorageProvider(FIXTURE["policy_environment"], STORES)
    provider.unavailable = bool(case.get("simulate_provider_unavailable"))
    raw_override = (
        {"key_material": "synthetic-test-leak-never-allowed"}
        if case.get("simulate_material_leak")
        else None
    )
    decision, result = provider.report_state(case["store_id"], raw_override=raw_override)
    expected = case["expected"]

    assert decision == expected["decision"], case["case_id"]
    if decision == "reported":
        assert isinstance(result, dict)
        assert result["encrypted"] is expected["encrypted"], case["case_id"]
        assert result["disposition"] == expected["disposition"], case["case_id"]
        assert parent_t01._contains_key_material(result) is expected["key_material_exposed"]
    else:
        assert result == expected["reason"], case["case_id"]
    assert case == snapshot


@pytest.mark.parametrize(
    "forbidden_field",
    sorted(parent_t01.FORBIDDEN_KEY_NAMES),
)
def test_provider_rejects_every_forbidden_key_material_field(forbidden_field: str) -> None:
    provider = parent_t01.FakeStorageProvider(FIXTURE["policy_environment"], STORES)
    # Direct top-level injection
    decision, reason = provider.report_state(
        "pg_user_data",
        raw_override={forbidden_field: "synthetic-placeholder-value"},
    )
    assert (decision, reason) == ("rejected", "key_material_exposure_detected")

    # Nested mixed-case injection inside an otherwise benign metadata field
    decision_nested, reason_nested = provider.report_state(
        "backup_object_storage",
        raw_override={"evidence": [{"nested": {forbidden_field.upper(): "synthetic-placeholder"}}]},
    )
    assert (decision_nested, reason_nested) == ("rejected", "key_material_exposure_detected")


@pytest.mark.parametrize(
    ("sample_name", "sample_value"),
    RUNTIME_SECRET_SAMPLES,
    ids=[name for name, _ in RUNTIME_SECRET_SAMPLES],
)
def test_provider_rejects_secret_shaped_values_in_safe_fields(
    sample_name: str,
    sample_value: str,
) -> None:
    provider = parent_t01.FakeStorageProvider(FIXTURE["policy_environment"], STORES)
    decision, reason = provider.report_state(
        "collector_queue_macos",
        raw_override={"evidence": f"synthetic-check-{sample_name}:{sample_value}"},
    )
    assert (decision, reason) == ("rejected", "key_material_exposure_detected")


def test_provider_unavailable_fails_closed_for_all_stores_and_unknown_store_fails() -> None:
    provider = parent_t01.FakeStorageProvider(FIXTURE["policy_environment"], STORES)
    provider.unavailable = True
    for store in STORES:
        decision, reason = provider.report_state(store["store_id"])
        assert (decision, reason) == ("failed_closed", "custody_unverified"), store["store_id"]

    provider.unavailable = False
    with pytest.raises(KeyError):
        provider.report_state("synthetic_unknown_store")


# ---------------------------------------------------------------------------
# 4. Rollout inventory gate and ST01 negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    INVENTORY_CASES,
    ids=[c["case_id"] for c in INVENTORY_CASES],
)
def test_fixture_inventory_cases_against_parent_evaluator(case: dict[str, Any]) -> None:
    snapshot = copy.deepcopy(STORES)
    mutated = parent_t01._apply_inventory_mutation(STORES, case["mutation"])
    review = parent_t01.evaluate_storage_inventory(mutated)
    expected = case["expected"]

    assert review.rollout_allowed is expected["rollout_allowed"], case["case_id"]
    assert list(review.blocking_reasons) == expected["blocking_reasons"], case["case_id"]
    assert STORES == snapshot


@pytest.mark.parametrize(
    ("case_id", "store_id", "patch", "expected_reason"),
    [
        (
            "missing_encryption_claim_on_database",
            "pg_user_data",
            {"encrypted": None},
            "missing_encryption_claim",
        ),
        (
            "missing_encryption_claim_on_object_staging",
            "export_staging_encrypted",
            {"encrypted": None},
            "missing_encryption_claim",
        ),
        (
            "invalid_disposition_on_backup_storage",
            "backup_object_storage",
            {"disposition": "unverified"},
            "missing_backup_encryption_claim",
        ),
        (
            "invalid_disposition_on_local_queue",
            "collector_queue_windows",
            {"disposition": "unverified"},
            "missing_local_queue_encryption_claim",
        ),
        (
            "not_admitted_store_marked_admitted",
            "scratch_unencrypted_spool",
            {"admitted_for_rollout": True},
            "unsupported_store_admitted",
        ),
        (
            "missing_evidence_on_controlled_store",
            "export_staging_encrypted",
            {"evidence": ""},
            "missing_key_custody_metadata",
        ),
        (
            "none_key_version_on_controlled_store",
            "collector_queue_linux",
            {"key_version": "none"},
            "missing_key_custody_metadata",
        ),
        (
            "software_catalog_unit_field_violation",
            "pg_software_catalog",
            {"declared_fields": ["catalog_id", "device_id"]},
            "catalog_boundary_violation",
        ),
    ],
    ids=[
        "missing_encryption_claim_on_database",
        "missing_encryption_claim_on_object_staging",
        "invalid_disposition_on_backup_storage",
        "invalid_disposition_on_local_queue",
        "not_admitted_store_marked_admitted",
        "missing_evidence_on_controlled_store",
        "none_key_version_on_controlled_store",
        "software_catalog_unit_field_violation",
    ],
)
def test_additional_st01_negative_controls_fail_closed(
    case_id: str,
    store_id: str,
    patch: dict[str, Any],
    expected_reason: str,
) -> None:
    mutated = parent_t01._apply_inventory_mutation(
        STORES,
        {"target_store_id": store_id, "patch": patch},
    )
    review = parent_t01.evaluate_storage_inventory(mutated)
    assert review.rollout_allowed is False, case_id
    assert review.blocking_reasons == (expected_reason,), case_id


def test_unknown_store_kind_and_empty_inventory_fail_closed() -> None:
    empty_review = parent_t01.evaluate_storage_inventory([])
    assert empty_review.rollout_allowed is False
    assert empty_review.blocking_reasons == ("empty_storage_inventory",)

    unknown_kind_stores = copy.deepcopy(STORES)
    unknown_kind_stores.append({
        "store_id": "synthetic_ephemeral_cache",
        "data_class": "user_data_restricted",
        "store_kind": "unrecognized_store_kind",
        "collection": "user_data",
        "disposition": "encrypted_controlled",
        "encrypted": True,
    })
    review = parent_t01.evaluate_storage_inventory(unknown_kind_stores)
    assert review.rollout_allowed is False
    assert review.blocking_reasons == ("unknown_store_kind",)
