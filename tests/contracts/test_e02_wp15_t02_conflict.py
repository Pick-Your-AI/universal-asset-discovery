"""Offline contract tests for UAD-E02-WP15-T02 (#283) and UAD-E02-WP15-T02-ST01 (#323).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/conflict.json` against the conflict resolution
contract (`packages/uad_conflict_resolution/conflict_resolution.py`,
`docs/planning/e02/conflict.md`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract`, `contract_version`,
  `policy_version`, `synthetic`, `note`, `scenarios`) and all 10 T01 scenarios
- Verifies newer low-confidence claim never overrides an older authoritative
  claim (`confidence_tier` > `source_authority` > `precision` > `freshness` >
  `tie_break`), while preserving all competing claims and raw digests
- Verifies `observed_at=None` is treated as oldest without inventing timestamps,
  and full ties resolve deterministically by smallest `claim_id` regardless of
  input order
- Verifies explicit user choice and explicit user correction (`user_correction`)
  are reversible via `revert()` with append-only history and zero loss of
  losing evidence
- Verifies agreement is not a conflict (`quality.state == "observed"`) and
  negative/boundary guards fail closed (`AdjudicationRefused`, `ValueError`)
- Enforces tenant isolation, PostgreSQL three-collection boundaries (`user_data`,
  `hardware_catalog`, `software_catalog`), explicit unverified fields,
  preserved source payload lineage, and separate compute opt-in gating
- Verifies ST01 separate `preconditions`, `input`, `expected`, `failure_state`,
  and `observed_outcome` records with `live_pass=False` and zero credentials,
  live operations, or real telemetry

Standard library only (Python >= 3.12) + pytest; 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import itertools
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "conflict.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "conflict.md"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_conflict_resolution" / "conflict_resolution.py"
)
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_conflict_resolution" / "tests" / "test_conflict_resolution.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
FIELD_CPU = "cpu.logical_processors"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
EXPECTED_T01_SCENARIOS = (
    "newer-low-confidence-vs-older-authoritative",
    "source-authority-decides-at-equal-tier",
    "precision-decides-before-freshness",
    "freshness-decides-when-all-else-equal",
    "full-tie-is-deterministic",
    "explicit-user-choice-then-revert",
    "explicit-user-correction-adds-a-claim",
    "agreement-is-not-a-conflict",
    "adjudication-guards",
    "tenant-scope",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 conflict_resolution module with sys.modules registered pre-exec."""
    packages_dir = str(ROOT / "packages")
    if packages_dir not in sys.path:
        sys.path.insert(0, packages_dir)
    mod_name = "uad_e02_wp15_t01_conflict_resolution"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cr = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenario_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in fixture["scenarios"]}


def _boundary_case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["boundary_cases"]}


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _make_claim(
    claim_id: str,
    value: Any,
    source_kind: str,
    confidence_tier: str,
    observed_at: str | None,
    precision: str = "exact",
    tenant_id: str = TENANT_A,
    device_id: str = DEVICE_1,
    field: str = FIELD_CPU,
) -> dict[str, Any]:
    return {
        "claim_id": claim_id,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "field": field,
        "value": value,
        "source_kind": source_kind,
        "confidence_tier": confidence_tier,
        "precision": precision,
        "observed_at": observed_at,
        "raw_digest": f"sha256:{claim_id}-synthetic-digest",
    }


def test_deliverable_paths_and_no_unexpected_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_preserves_t01_contract_and_is_synthetic_without_secrets() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text)

    fixture = _load_fixture()
    assert fixture["contract"] == "uad.conflict-resolution"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["policy_version"] == cr.POLICY["id"]
    assert fixture["synthetic"] is True
    assert isinstance(fixture["note"], str) and "Synthetic only" in fixture["note"]

    assert fixture["fixture_id"] == "conflict.v1"
    assert fixture["work_item"] == "UAD-E02-WP15-T02"
    assert fixture["issue"] == 283
    assert fixture["parent"] == {"id": "UAD-E02-WP15", "issue": 90}
    assert fixture["subtask"] == {"id": "UAD-E02-WP15-T02-ST01", "issue": 323}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False

    scenarios = _scenario_map(fixture)
    for name in EXPECTED_T01_SCENARIOS:
        assert name in scenarios, f"Missing preserved T01 scenario: {name}"

    keys, strings = _walk_keys_and_strings(fixture)
    for key in keys:
        assert key.lower() not in FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text)


def test_all_fixture_scenarios_pass_parent_contract() -> None:
    assert cr.run_fixture(FIXTURE_PATH) == []


@pytest.mark.parametrize(
    "scenario_name",
    [
        *EXPECTED_T01_SCENARIOS,
        "claim-validation-and-revert-guards",
        "user-correction-on-single-claim-and-revert",
    ],
)
def test_each_named_scenario_passes_individually(scenario_name: str) -> None:
    fixture = _load_fixture()
    scenarios = _scenario_map(fixture)
    assert scenario_name in scenarios
    assert cr.run_scenario(scenarios[scenario_name]) == []


def test_newer_low_confidence_versus_older_authoritative_preserves_all_claims() -> None:
    store = cr.ClaimStore()
    older_mdm = _make_claim(
        "claim-a",
        8,
        "mdm",
        "verified",
        "2026-01-01T00:00:00+00:00",
    )
    newer_boinc = _make_claim(
        "claim-b",
        16,
        "boinc",
        "evidence_backed",
        "2026-01-05T00:00:00+00:00",
    )
    store.add_claim(older_mdm)
    store.add_claim(newer_boinc)

    view = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert view is not None
    assert view["value"] == 8
    assert view["quality"] == {"state": "conflicting"}
    assert view["supporting_claims"] == ["claim-a"]

    conflict = view["conflict"]
    assert conflict is not None
    assert conflict["policy_version"] == cr.POLICY["id"]
    assert conflict["claim_ids"] == ["claim-a", "claim-b"]
    assert conflict["preferred_claim_id"] == "claim-a"
    assert conflict["status"] == "resolved_by_policy"
    assert conflict["decided_by"] == "confidence_tier"
    assert conflict["tie"] is False
    assert conflict["policy_choice"] == "claim-a"
    assert conflict["trace"][0] == {"criterion": "confidence_tier", "kept": ["claim-a"]}
    assert len(store.claims) == 2
    assert all(c["raw_digest"].startswith("sha256:") for c in store.claims)


def test_criteria_precedence_and_null_freshness_boundary() -> None:
    from uad_confidence.confidence_model import TIERS

    assert cr.TIERS == TIERS
    assert cr.POLICY["criteria"] == [
        "confidence_tier",
        "source_authority",
        "precision",
        "freshness",
    ]
    assert cr.POLICY["source_authority"]["user_correction"] > cr.POLICY["source_authority"]["mdm"]
    assert cr.POLICY["source_authority"]["mdm"] > cr.POLICY["source_authority"]["osquery"]
    assert cr.POLICY["source_authority"]["osquery"] > cr.POLICY["source_authority"]["boinc"]

    # Source authority beats newer claim at equal confidence tier
    auth_res = cr.arbitrate(
        [
            _make_claim("claim-a", 8, "osquery", "evidence_backed", "2026-01-01T00:00:00+00:00"),
            _make_claim("claim-b", 16, "boinc", "evidence_backed", "2026-01-05T00:00:00+00:00"),
        ]
    )
    assert auth_res["claim_id"] == "claim-a"
    assert auth_res["decided_by"] == "source_authority"
    assert auth_res["tie"] is False

    # Precision beats newer claim at equal tier and equal source authority
    prec_res = cr.arbitrate(
        [
            _make_claim("claim-a", 8, "osquery", "evidence_backed", "2026-01-01T00:00:00+00:00", precision="exact"),
            _make_claim("claim-b", 16, "fleet", "evidence_backed", "2026-01-05T00:00:00+00:00", precision="rounded"),
        ]
    )
    assert prec_res["claim_id"] == "claim-a"
    assert prec_res["decided_by"] == "precision"
    assert prec_res["tie"] is False

    # Freshness decides last; observed_at=None is oldest without inventing a timestamp
    fresh_res = cr.arbitrate(
        [
            _make_claim("claim-a", 8, "boinc", "evidence_backed", "2026-01-01T00:00:00+00:00"),
            _make_claim("claim-b", 16, "fah", "evidence_backed", "2026-01-05T00:00:00+00:00"),
            _make_claim("claim-c", 4, "boinc", "evidence_backed", None),
        ]
    )
    assert fresh_res["claim_id"] == "claim-b"
    assert fresh_res["decided_by"] == "freshness"
    assert fresh_res["tie"] is False


def test_full_tie_is_deterministic_across_all_input_permutations() -> None:
    claims = [
        _make_claim("claim-z", 16, "boinc", "evidence_backed", "2026-01-03T00:00:00+00:00"),
        _make_claim("claim-m", 8, "fah", "evidence_backed", "2026-01-03T00:00:00+00:00"),
        _make_claim("claim-q", 4, "boinc", "evidence_backed", "2026-01-03T00:00:00+00:00"),
    ]
    serialized = {
        json.dumps(cr.arbitrate(list(order)), sort_keys=True)
        for order in itertools.permutations(claims)
    }
    assert len(serialized) == 1
    chosen = json.loads(serialized.pop())
    assert chosen["claim_id"] == "claim-m"
    assert chosen["decided_by"] == "tie_break"
    assert chosen["tie"] is True


def test_explicit_user_choice_and_user_correction_are_reversible_without_losing_evidence() -> None:
    store = cr.ClaimStore()
    store.add_claim(_make_claim("claim-a", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00"))
    store.add_claim(_make_claim("claim-b", 16, "boinc", "evidence_backed", "2026-01-05T00:00:00+00:00"))
    initial_claims = copy.deepcopy(store.claims)

    store.adjudicate(
        TENANT_A,
        DEVICE_1,
        FIELD_CPU,
        "adj-1",
        "synthetic-admin",
        "synthetic review",
        [{"source": "synthetic-ticket-1"}],
        "2026-01-10T00:00:00+00:00",
        chosen_claim_id="claim-b",
    )
    adjudicated = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert adjudicated is not None
    assert adjudicated["value"] == 16
    assert adjudicated["conflict"]["preferred_claim_id"] == "claim-b"
    assert adjudicated["conflict"]["status"] == "adjudicated"
    assert adjudicated["conflict"]["decided_by"] == "adjudication"
    assert adjudicated["conflict"]["tie"] is False

    store.revert(
        TENANT_A,
        DEVICE_1,
        FIELD_CPU,
        "adj-1",
        "rev-1",
        "synthetic-admin",
        "wrong choice",
        "2026-01-11T00:00:00+00:00",
    )
    reverted = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert reverted is not None
    assert reverted["value"] == 8
    assert reverted["conflict"]["preferred_claim_id"] == "claim-a"
    assert reverted["conflict"]["status"] == "resolved_by_policy"
    assert [e["action"] for e in reverted["conflict"]["history"]] == ["adjudicate", "revert"]
    assert store.claims == initial_claims

    # User correction adds its own append-only claim and remains reversible
    store.adjudicate(
        TENANT_A,
        DEVICE_1,
        FIELD_CPU,
        "adj-2",
        "synthetic-admin",
        "synthetic bench verification",
        [{"source": "synthetic-ticket-2"}],
        "2026-01-12T00:00:00+00:00",
        corrected_value=12,
        correction_claim_id="claim-user-1",
    )
    corrected = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert corrected is not None
    assert corrected["value"] == 12
    assert corrected["conflict"]["preferred_claim_id"] == "claim-user-1"
    assert corrected["conflict"]["claim_ids"] == ["claim-a", "claim-b", "claim-user-1"]
    user_claim = next(c for c in store.claims if c["claim_id"] == "claim-user-1")
    assert user_claim["source_kind"] == "user_correction"
    assert user_claim["raw_digest"] == "user-correction:adj-2"
    assert user_claim["asserted_by"] == "synthetic-admin"

    store.revert(
        TENANT_A,
        DEVICE_1,
        FIELD_CPU,
        "adj-2",
        "rev-2",
        "synthetic-admin",
        "undo correction",
        "2026-01-13T00:00:00+00:00",
    )
    after_corr_revert = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert after_corr_revert is not None
    assert after_corr_revert["value"] == 8
    assert after_corr_revert["conflict"]["preferred_claim_id"] == "claim-a"
    assert after_corr_revert["conflict"]["status"] == "resolved_by_policy"
    assert len(store.claims) == 3
    assert [e["action"] for e in after_corr_revert["conflict"]["history"]] == [
        "adjudicate",
        "revert",
        "adjudicate",
        "revert",
    ]


def test_agreement_and_negative_refusal_guards() -> None:
    agree_store = cr.ClaimStore()
    agree_store.add_claim(_make_claim("claim-a", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00"))
    agree_store.add_claim(_make_claim("claim-b", 8, "boinc", "evidence_backed", "2026-01-05T00:00:00+00:00"))

    view = agree_store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert view == {
        "value": 8,
        "quality": {"state": "observed"},
        "conflict": None,
        "supporting_claims": ["claim-a", "claim-b"],
    }
    with pytest.raises(cr.AdjudicationRefused, match="no conflict"):
        agree_store.adjudicate(
            TENANT_A,
            DEVICE_1,
            FIELD_CPU,
            "adj-agree",
            "synthetic-admin",
            "synthetic review",
            [{"source": "synthetic-ticket-1"}],
            "2026-01-10T00:00:00+00:00",
            chosen_claim_id="claim-a",
        )

    store = cr.ClaimStore()
    assert store.view(TENANT_A, DEVICE_1, FIELD_CPU) is None

    # Invalid claims are rejected atomically before storage
    with pytest.raises(ValueError):
        store.add_claim(_make_claim("bad-tier", 8, "mdm", "bogus_tier", "2026-01-01T00:00:00+00:00"))
    bad_missing = _make_claim("missing-obs", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00")
    del bad_missing["observed_at"]
    with pytest.raises(ValueError):
        store.add_claim(bad_missing)
    assert store.claims == []

    store.add_claim(_make_claim("claim-a", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00"))
    store.add_claim(_make_claim("claim-b", 16, "boinc", "evidence_backed", "2026-01-05T00:00:00+00:00"))

    with pytest.raises(ValueError):
        store.add_claim(_make_claim("claim-a", 9, "mdm", "verified", "2026-01-02T00:00:00+00:00"))

    # Refused adjudications & reverts leave claims and adjudication history untouched
    for kwargs in (
        {"actor": "", "reason": "r", "evidence": [{"s": 1}], "chosen_claim_id": "claim-b"},
        {"actor": "synthetic-admin", "reason": "", "evidence": [{"s": 1}], "chosen_claim_id": "claim-b"},
        {"actor": "synthetic-admin", "reason": "r", "evidence": [], "chosen_claim_id": "claim-b"},
        {"actor": "synthetic-admin", "reason": "r", "evidence": [{"s": 1}], "corrected_value": 12},
        {"actor": "synthetic-admin", "reason": "r", "evidence": [{"s": 1}], "chosen_claim_id": "claim-elsewhere"},
    ):
        with pytest.raises(cr.AdjudicationRefused):
            store.adjudicate(
                TENANT_A,
                DEVICE_1,
                FIELD_CPU,
                "adj-bad",
                at="2026-01-10T00:00:00+00:00",
                **kwargs,
            )
    with pytest.raises(cr.AdjudicationRefused):
        store.revert(
            TENANT_A,
            DEVICE_1,
            FIELD_CPU,
            "adj-none",
            "rev-none",
            "synthetic-admin",
            "undo",
            "2026-01-11T00:00:00+00:00",
        )
    assert len(store.claims) == 2
    assert store.adjudications == []


def test_tenant_isolation_and_conflict_id_determinism() -> None:
    store = cr.ClaimStore()
    store.add_claim(_make_claim("claim-a", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00", tenant_id=TENANT_A))
    store.add_claim(_make_claim("claim-b", 16, "boinc", "evidence_backed", "2026-01-05T00:00:00+00:00", tenant_id=TENANT_B))

    view_a = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    view_b = store.view(TENANT_B, DEVICE_1, FIELD_CPU)
    assert view_a is not None and view_a["value"] == 8 and view_a["quality"] == {"state": "observed"}
    assert view_b is not None and view_b["value"] == 16 and view_b["quality"] == {"state": "observed"}
    assert store.conflict_id(TENANT_A, DEVICE_1, FIELD_CPU) != store.conflict_id(TENANT_B, DEVICE_1, FIELD_CPU)

    # Even if tenant A has a conflict, tenant A cannot pick tenant B's claim
    store.add_claim(_make_claim("claim-c", 4, "fah", "evidence_backed", "2026-01-06T00:00:00+00:00", tenant_id=TENANT_A))
    with pytest.raises(cr.AdjudicationRefused):
        store.adjudicate(
            TENANT_A,
            DEVICE_1,
            FIELD_CPU,
            "adj-cross",
            "synthetic-admin",
            "cross tenant check",
            [{"source": "synthetic-ticket"}],
            "2026-01-10T00:00:00+00:00",
            chosen_claim_id="claim-b",
        )


def test_architectural_constraints_and_st01_boundary_cases() -> None:
    fixture = _load_fixture()
    preconditions = fixture["preconditions"]
    assert preconditions["network_access"] == "disabled"
    assert preconditions["live_operations_allowed"] is False
    assert preconditions["live_pass"] is False
    assert preconditions["offline_replay_only"] is True
    assert preconditions["telemetry_present"] is False
    assert preconditions["credentials_present"] is False

    boundaries = preconditions["collection_boundaries"]
    assert boundaries["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = preconditions["unsupported_platforms_or_permissions"]
    for key in (
        "live_host_telemetry_or_database",
        "unsupported_platform_collector",
        "unauthorized_or_anonymous_adjudication",
        "adjudication_without_conflict_or_correction",
        "cross_tenant_claim_selection",
        "revert_inactive_or_unknown_adjudication",
        "duplicate_claim_or_unknown_confidence_tier",
        "compute_participation_without_separate_opt_in",
    ):
        assert isinstance(unsupported[key], str) and unsupported[key]

    scenarios = _scenario_map(fixture)
    cases = fixture["boundary_cases"]
    assert len(cases) == 12
    assert {c["kind"] for c in cases} == ALLOWED_KINDS

    for case in cases:
        assert case["scenario_ref"] in scenarios
        assert isinstance(case["preconditions"], dict) and case["preconditions"]
        assert isinstance(case["input"], dict) and case["input"]
        assert isinstance(case["expected"], dict) and case["expected"]
        assert isinstance(case["failure_state"], dict)
        assert case["failure_state"]["not_a_live_pass"] is True
        assert isinstance(case["observed_outcome"], dict)
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["telemetry_present"] is False
        assert case["observed_outcome"]["credentials_present"] is False
        assert cr.run_scenario(scenarios[case["scenario_ref"]]) == []

    by_id = _boundary_case_map(fixture)
    assert by_id["CNF-001-NEWER-LOW-CONFIDENCE-VS-OLDER-AUTHORITATIVE"]["observed_outcome"]["preferred"] == "claim-a"
    assert by_id["CNF-005-FULL-TIE-DETERMINISTIC"]["observed_outcome"]["tie"] is True
    assert by_id["CNF-007-EXPLICIT-USER-CORRECTION-ADDS-CLAIM"]["observed_outcome"]["claim_count"] == 3
    assert by_id["CNF-008-AGREEMENT-NOT-CONFLICT-REFUSES-ADJUDICATION"]["observed_outcome"]["adjudicate_error"] == "AdjudicationRefused"


def test_negative_controls_detect_policy_regressions() -> None:
    fixture = _load_fixture()
    scenarios = _scenario_map(fixture)

    # 1. Freshness before confidence_tier must fail newer-low-confidence-vs-older-authoritative
    orig_criteria = cr.POLICY["criteria"]
    cr.POLICY["criteria"] = ["freshness", "confidence_tier", "source_authority", "precision"]
    try:
        assert cr.run_scenario(scenarios["newer-low-confidence-vs-older-authoritative"])
    finally:
        cr.POLICY["criteria"] = orig_criteria

    # 2. Input-order tie break must fail full-tie-is-deterministic
    orig_arbitrate = cr.arbitrate

    def order_dependent(claims: list[dict[str, Any]]) -> dict[str, Any]:
        result = orig_arbitrate(claims)
        if result["tie"]:
            result["claim_id"] = claims[0]["claim_id"]
        return result

    cr.arbitrate = order_dependent
    try:
        assert cr.run_scenario(scenarios["full-tie-is-deterministic"])
    finally:
        cr.arbitrate = orig_arbitrate

    # 3. Revert that erases history must fail explicit-user-choice-then-revert
    orig_revert = cr.ClaimStore.revert

    def erase_history(
        self: Any,
        tenant_id: str,
        device_id: str,
        field: str,
        adjudication_id: str,
        revert_id: str,
        actor: str,
        reason: str,
        at: str,
    ) -> None:
        orig_revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at)
        self.adjudications = []

    cr.ClaimStore.revert = erase_history
    try:
        assert cr.run_scenario(scenarios["explicit-user-choice-then-revert"])
    finally:
        cr.ClaimStore.revert = orig_revert
