"""Offline contract tests for UAD-E07-WP16-T01-ST01 (#553).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/user-data-correction.json`` against
``services/api/user-data/user-data-correction/user_data_correction.py`` and
validates every planned positive, negative/refusal, and boundary/edge case:

- All 16 documented ST01 cases (``UC-001`` through ``UC-016``) replay cleanly
  with exact expected disposition, reason, version progression, corrected
  values, ``rollback_of`` linkage, and final observation state
- Authorized roles (``owner``, ``admin``, ``operator``) may correct and roll
  back within their tenant; ``member`` and other unauthorized roles fail with
  ``unauthorized_role``
- Cross-tenant and unknown observations return the identical fail-closed
  refusal ``cross_tenant_or_unknown`` across ``correct_observation``,
  ``view_observation``, and ``as_of``
- Concurrent / stale-base edits fail with ``stale_version`` and never
  overwrite the first writer's value
- Rollback creates a superseding correction entry that restores the previous
  value while preserving the original observation, original correction,
  evidence, and rollback chain
- Deterministic ``as_of`` queries return the original value prior to
  correction, the corrected value at/after ``corrected_at``, and the restored
  value at/after ``rolled_back_at``
- Shared catalog mutation operations are refused with ``unknown_operation``
- All documented shape, evidence, duplicate, and unknown-correction refusals
  fail closed without mutating stored state

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-data-correction.json"
MODULE_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-correction" / "user_data_correction.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-data-correction.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP16-T01-ST01.md"
PARENT_TEST_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-correction" / "test_user_data_correction.py"
)

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e07_wp16_t01_user_data_correction", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_UDC_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _UDC_MOD
_MOD_SPEC.loader.exec_module(_UDC_MOD)

CorrectionStore = _UDC_MOD.CorrectionStore
COLLECTION: str = _UDC_MOD.COLLECTION
CONTRACT_VERSION: str = _UDC_MOD.CONTRACT_VERSION
CORRECTION_ROLES: frozenset[str] = _UDC_MOD.CORRECTION_ROLES

EXPECTED_CASE_NAMES = (
    "UC-001-VALID-CORRECTION",
    "UC-002-AS-OF-PRECEDING-CORRECTION",
    "UC-003-STALE-VERSION-REFUSED",
    "UC-004-CROSS-TENANT-DENIAL",
    "UC-005-UNKNOWN-OBSERVATION-SAME-REFUSAL",
    "UC-006-MEMBER-UNAUTHORIZED",
    "UC-007-MISSING-EVIDENCE-REFUSED",
    "UC-008-ROLLBACK-PRESERVES-EVIDENCE",
    "UC-009-ROLLBACK-UNAUTHORIZED",
    "UC-010-ROLLBACK-UNKNOWN-CORRECTION",
    "UC-011-ORIGINAL-NEVER-OVERWRITTEN",
    "UC-012-CATALOG-MUTATION-REFUSED",
    "UC-013-ACTOR-REASON-REQUIRED",
    "UC-014-VIEW-SCOPE",
    "UC-015-CONCURRENT-NO-OVERWRITE",
    "UC-016-INVALID-EVIDENCE-SHAPE",
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _seed_op(
    observation_id: str = "obs-synthetic-example-1",
    tenant_id: str = "tenant-synthetic-a",
    device_uuid: str = "dev-synthetic-a1",
    subject: str = "os_name",
    value: Any = "SynthOS 1.0",
    observed_at: str = "2026-01-01T00:00:00Z",
) -> dict[str, Any]:
    return {
        "operation": "seed_observation",
        "observation": {
            "observation_id": observation_id,
            "tenant_id": tenant_id,
            "device_uuid": device_uuid,
            "subject": subject,
            "value": value,
            "observed_at": observed_at,
        },
    }


def _correct_op(**overrides: Any) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operation": "correct_observation",
        "claim": {"tenant_id": "tenant-synthetic-a", "role": "owner"},
        "observation_id": "obs-synthetic-example-1",
        "correction_id": "corr-synthetic-example-1",
        "field": "value",
        "corrected_value": "SynthOS 1.1",
        "base_version": 1,
        "actor": "synthetic-owner-example",
        "reason": "synthetic test correction",
        "evidence": [
            {
                "source_id": "synthetic:correction-ticket-example",
                "recorded_at": "2026-01-05T00:00:00Z",
            }
        ],
        "corrected_at": "2026-01-05T00:00:00Z",
    }
    op.update(overrides)
    return op


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    store = CorrectionStore()
    results: list[dict[str, Any]] = []
    for position, raw_op in enumerate(case["ops"]):
        operation = copy.deepcopy(raw_op)
        result = store.apply(operation)
        expect = case["expects"][position]
        assert result["disposition"] == expect["disposition"], (
            f"{case['name']} op[{position}] expected disposition "
            f"{expect['disposition']!r}, got {result!r}"
        )
        assert result["reason"] == expect.get("reason", "ok"), (
            f"{case['name']} op[{position}] expected reason "
            f"{expect.get('reason', 'ok')!r}, got {result!r}"
        )
        if result["disposition"] == "accepted":
            if "new_version" in expect:
                assert result["correction"]["new_version"] == expect["new_version"], case["name"]
            if "corrected_value" in expect:
                assert result["correction"]["corrected_value"] == expect["corrected_value"], case["name"]
            if "rollback_of" in expect:
                assert result["correction"]["rollback_of"] == expect["rollback_of"], case["name"]
            if "value" in expect and "record" in result:
                assert result["record"]["value"] == expect["value"], case["name"]
            if "version" in expect and "record" in result:
                assert result["record"]["version"] == expect["version"], case["name"]
        results.append(result)

    if "final" in case:
        observation_id: str | None = None
        for op in reversed(case["ops"]):
            if op.get("observation_id") is not None:
                observation_id = str(op["observation_id"])
                break
        if observation_id is None and case["ops"]:
            seed = case["ops"][0].get("observation") or {}
            observation_id = str(seed.get("observation_id") or "")
        assert observation_id
        record = store.observations[observation_id]
        assert record["value"] == case["final"]["value"], case["name"]
        assert record["version"] == case["final"]["version"], case["name"]

    return store, results


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["fixture_id"] == "uad.user-data-correction.v1"
    assert FIXTURE_DATA["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["collection"] == COLLECTION == "user_data"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["ops"], list) and len(case["ops"]) > 0
        assert isinstance(case["expects"], list)
        assert len(case["ops"]) == len(case["expects"]), case["name"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "user-data-correction.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "user-data-correction.json" in doc_text
    assert "16 cases" in doc_text
    for prefix in tuple(f"UC-{idx:03d}" for idx in range(1, 17)):
        assert prefix in doc_text, f"{prefix} missing from {DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    _replay_case(case)


def test_full_fixture_replay_determinism_and_digest() -> None:
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)
    assert PARENT_TEST_PATH.is_file()

    run_1 = [_replay_case(case)[1] for case in CASES]
    run_2 = [_replay_case(case)[1] for case in CASES]
    assert run_1 == run_2


def test_authorized_roles_and_append_only_lineage_retention() -> None:
    assert CORRECTION_ROLES == frozenset({"owner", "admin", "operator"})

    for role in ("owner", "admin", "operator"):
        store = CorrectionStore()
        assert store.apply(_seed_op())["disposition"] == "accepted"
        res = store.apply(
            _correct_op(
                claim={"tenant_id": "tenant-synthetic-a", "role": role},
                correction_id=f"corr-role-{role}",
                corrected_value=f"SynthOS-{role}",
            )
        )
        assert res["disposition"] == "accepted"
        assert res["correction"]["role"] == role
        assert res["correction"]["previous_value"] == "SynthOS 1.0"
        assert res["correction"]["corrected_value"] == f"SynthOS-{role}"
        assert res["correction"]["base_version"] == 1
        assert res["correction"]["new_version"] == 2
        assert res["correction"]["rollback_of"] is None

        rec = store.observations["obs-synthetic-example-1"]
        assert rec["original_value"] == "SynthOS 1.0"
        assert rec["original_version"] == 1
        assert rec["observed_at"] == "2026-01-01T00:00:00Z"
        assert rec["device_uuid"] == "dev-synthetic-a1"
        assert rec["value"] == f"SynthOS-{role}"
        assert rec["version"] == 2

    # Unauthorized roles refuse without mutating state
    for bad_role in ("member", "viewer", "guest", "auditor"):
        store = CorrectionStore()
        assert store.apply(_seed_op())["disposition"] == "accepted"
        refused = store.apply(
            _correct_op(
                claim={"tenant_id": "tenant-synthetic-a", "role": bad_role},
                correction_id=f"corr-bad-{bad_role}",
            )
        )
        assert refused == {"disposition": "refused", "reason": "unauthorized_role"}
        assert store.corrections == {}
        assert store.entries == []
        assert store.observations["obs-synthetic-example-1"]["version"] == 1


def test_cross_tenant_and_unknown_refusals_are_identical_across_ops() -> None:
    store = CorrectionStore()
    assert store.apply(_seed_op())["disposition"] == "accepted"
    assert store.apply(_correct_op())["disposition"] == "accepted"

    cross_correct = store.apply(
        _correct_op(
            claim={"tenant_id": "tenant-synthetic-b", "role": "owner"},
            correction_id="corr-cross-tenant",
            base_version=2,
        )
    )
    unknown_correct = store.apply(
        _correct_op(
            claim={"tenant_id": "tenant-synthetic-a", "role": "owner"},
            observation_id="obs-synthetic-unknown",
            correction_id="corr-unknown-obs",
        )
    )
    assert cross_correct == unknown_correct == {
        "disposition": "refused",
        "reason": "cross_tenant_or_unknown",
    }

    cross_view = store.apply(
        {
            "operation": "view_observation",
            "claim": {"tenant_id": "tenant-synthetic-b", "role": "owner"},
            "observation_id": "obs-synthetic-example-1",
        }
    )
    unknown_view = store.apply(
        {
            "operation": "view_observation",
            "claim": {"tenant_id": "tenant-synthetic-a", "role": "owner"},
            "observation_id": "obs-synthetic-unknown",
        }
    )
    assert cross_view == unknown_view == {
        "disposition": "refused",
        "reason": "cross_tenant_or_unknown",
    }

    cross_as_of = store.apply(
        {
            "operation": "as_of",
            "claim": {"tenant_id": "tenant-synthetic-b", "role": "owner"},
            "observation_id": "obs-synthetic-example-1",
            "at": "2026-01-02T00:00:00Z",
        }
    )
    unknown_as_of = store.apply(
        {
            "operation": "as_of",
            "claim": {"tenant_id": "tenant-synthetic-a", "role": "owner"},
            "observation_id": "obs-synthetic-unknown",
            "at": "2026-01-02T00:00:00Z",
        }
    )
    assert cross_as_of == unknown_as_of == {
        "disposition": "refused",
        "reason": "cross_tenant_or_unknown",
    }

    cross_rollback = store.apply(
        {
            "operation": "rollback_correction",
            "claim": {"tenant_id": "tenant-synthetic-b", "role": "owner"},
            "correction_id": "corr-synthetic-example-1",
            "rollback_id": "rollback-cross-tenant",
            "actor": "synthetic-other-owner",
            "reason": "cross tenant rollback attempt",
            "rolled_back_at": "2026-01-06T00:00:00Z",
        }
    )
    assert cross_rollback == {"disposition": "refused", "reason": "cross_tenant_or_unknown"}


def test_stale_version_and_multi_step_version_progression() -> None:
    store = CorrectionStore()
    assert store.apply(_seed_op())["disposition"] == "accepted"

    first = store.apply(_correct_op(correction_id="corr-step-1", base_version=1, corrected_value="V2"))
    assert first["disposition"] == "accepted"
    assert first["correction"]["new_version"] == 2

    # Stale, future, and non-integer base_version values are all refused
    for bad_base in (0, 1, 3, "2", None):
        refused = store.apply(
            _correct_op(
                correction_id=f"corr-bad-base-{bad_base}",
                base_version=bad_base,
                corrected_value="Bad",
            )
        )
        assert refused == {"disposition": "refused", "reason": "stale_version"}

    second = store.apply(
        _correct_op(
            correction_id="corr-step-2",
            base_version=2,
            corrected_value="V3",
            corrected_at="2026-01-06T00:00:00Z",
        )
    )
    assert second["disposition"] == "accepted"
    assert second["correction"]["previous_value"] == "V2"
    assert second["correction"]["new_version"] == 3
    assert store.observations["obs-synthetic-example-1"]["value"] == "V3"
    assert store.observations["obs-synthetic-example-1"]["original_value"] == "SynthOS 1.0"


def test_rollback_preserves_evidence_and_as_of_timeline() -> None:
    store, results = _replay_case(CASES_BY_NAME["UC-008-ROLLBACK-PRESERVES-EVIDENCE"])
    corr = store.corrections["corr-syn-8"]
    rb = store.corrections["rollback-syn-8"]

    assert corr["previous_value"] == "SynthOS 7.0"
    assert corr["corrected_value"] == "SynthOS 7.1-wrong"
    assert corr["new_version"] == 2
    assert corr["rollback_of"] is None

    assert rb["rollback_of"] == "corr-syn-8"
    assert rb["previous_value"] == "SynthOS 7.1-wrong"
    assert rb["corrected_value"] == "SynthOS 7.0"
    assert rb["base_version"] == 2
    assert rb["new_version"] == 3
    assert rb["evidence"] == corr["evidence"]
    assert len(store.entries) == 2
    assert results[2]["correction"]["new_version"] == 3

    # Deterministic as-of checks across seed, correction, and rollback boundaries
    claim = {"tenant_id": "tenant-syn-a", "role": "owner"}
    before_corr = store.apply(
        {"operation": "as_of", "claim": claim, "observation_id": "obs-syn-8", "at": "2026-01-04T23:59:59Z"}
    )
    at_corr = store.apply(
        {"operation": "as_of", "claim": claim, "observation_id": "obs-syn-8", "at": "2026-01-05T00:00:00Z"}
    )
    at_rb = store.apply(
        {"operation": "as_of", "claim": claim, "observation_id": "obs-syn-8", "at": "2026-01-06T00:00:00Z"}
    )
    assert before_corr["record"]["value"] == "SynthOS 7.0"
    assert before_corr["record"]["version"] == 1
    assert at_corr["record"]["value"] == "SynthOS 7.1-wrong"
    assert at_corr["record"]["version"] == 2
    assert at_rb["record"]["value"] == "SynthOS 7.0"
    assert at_rb["record"]["version"] == 3

    # Attempting to roll back the rollback record itself is refused
    double_rb = store.apply(
        {
            "operation": "rollback_correction",
            "claim": claim,
            "correction_id": "rollback-syn-8",
            "rollback_id": "rollback-syn-8-again",
            "actor": "synthetic-owner",
            "reason": "cannot roll back a rollback",
            "rolled_back_at": "2026-01-07T00:00:00Z",
        }
    )
    assert double_rb == {"disposition": "refused", "reason": "already_rolled_back"}

    # Reusing an existing rollback_id fails with duplicate_correction_id
    dup_rb = store.apply(
        {
            "operation": "rollback_correction",
            "claim": claim,
            "correction_id": "corr-syn-8",
            "rollback_id": "rollback-syn-8",
            "actor": "synthetic-owner",
            "reason": "duplicate rollback id",
            "rolled_back_at": "2026-01-07T00:00:00Z",
        }
    )
    assert dup_rb == {"disposition": "refused", "reason": "duplicate_correction_id"}


def test_shape_evidence_duplicate_and_catalog_refusals() -> None:
    store = CorrectionStore()

    # Observation shape & duplicate refusals
    assert store.apply({"operation": "seed_observation", "observation": "bad"}) == {
        "disposition": "refused",
        "reason": "invalid_observation_shape",
    }
    assert store.apply({"operation": "seed_observation", "observation": {"observation_id": "o1"}}) == {
        "disposition": "refused",
        "reason": "invalid_observation_shape",
    }
    assert store.apply(_seed_op())["disposition"] == "accepted"
    assert store.apply(_seed_op()) == {
        "disposition": "refused",
        "reason": "duplicate_observation",
    }

    # Claim shape refusals
    for bad_claim in (None, "owner", {}, {"tenant_id": "tenant-synthetic-a"}):
        assert store.apply(_correct_op(claim=bad_claim)) == {
            "disposition": "refused",
            "reason": "invalid_claim_shape",
        }

    # Correction shape refusals (missing actor/reason/field/value, naive/bad timestamp)
    for bad_fields in (
        {"actor": "   "},
        {"reason": ""},
        {"field": ""},
        {"corrected_value": None},
        {"corrected_at": "2026-01-05T00:00:00"},
        {"corrected_at": "not-a-timestamp"},
    ):
        assert store.apply(_correct_op(**bad_fields)) == {
            "disposition": "refused",
            "reason": "invalid_correction_shape",
        }

    # Evidence refusals
    assert store.apply(_correct_op(evidence=[])) == {
        "disposition": "refused",
        "reason": "missing_evidence",
    }
    for bad_evidence in (
        ["not-a-dict"],
        [{"source_id": "  ", "recorded_at": "2026-01-05T00:00:00Z"}],
        [{"source_id": "synthetic:ticket", "recorded_at": "2026-01-05T00:00:00"}],
    ):
        assert store.apply(_correct_op(evidence=bad_evidence)) == {
            "disposition": "refused",
            "reason": "invalid_evidence_shape",
        }

    # Invalid as_of and rollback_correction shapes
    assert store.apply(
        {
            "operation": "as_of",
            "claim": {"tenant_id": "tenant-synthetic-a", "role": "owner"},
            "observation_id": "obs-synthetic-example-1",
            "at": "2026-01-05T00:00:00",
        }
    ) == {"disposition": "refused", "reason": "invalid_correction_shape"}

    assert store.apply(_correct_op())["disposition"] == "accepted"
    assert store.apply(_correct_op(base_version=2)) == {
        "disposition": "refused",
        "reason": "duplicate_correction_id",
    }

    assert store.apply(
        {
            "operation": "rollback_correction",
            "claim": {"tenant_id": "tenant-synthetic-a", "role": "owner"},
            "correction_id": "corr-synthetic-example-1",
            "actor": "",
            "reason": "missing actor",
            "rolled_back_at": "2026-01-06T00:00:00Z",
        }
    ) == {"disposition": "refused", "reason": "invalid_correction_shape"}

    # Catalog mutation and unknown operations never touch store state
    before_obs = copy.deepcopy(store.observations)
    before_corr = copy.deepcopy(store.corrections)
    for op_name in (
        "correct_catalog_record",
        "mutate_hardware_catalog",
        "delete_software_release",
        "unexpected_operation",
    ):
        assert store.apply({"operation": op_name}) == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }
    assert store.observations == before_obs
    assert store.corrections == before_corr


def test_fixture_and_docs_have_no_secrets_or_live_identifiers() -> None:
    for path in (FIXTURE_PATH, DOC_PATH, PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
