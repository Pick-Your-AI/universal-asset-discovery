"""Offline ST01 contract tests for consent revocation and package version typing (UAD-E18-WP15-T01-ST01, #1379).

Exercises the parent T01 Android profile/package visibility verifier
(`tests/contracts/e18_wp15_verify_android_profile_package_v.py`) and parent fixture
(`tests/fixtures/uad/e18/android/e18-wp15-android-profile-package-visibility.json`)
against the ST01 synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp15-st01/test_revocation_package_version.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Switches fixture consent to revoked, retains historical grant metadata, and
    asserts zero collection (and zero new records in `user_data`,
    `hardware_catalog`, `software_catalog`) at and after revocation.
  - Distinguishes integer `versionCode` from string/null display `versionName`
    without coercion or fabrication, preserving `version_name_state` and raw
    payload SHA-256 lineage.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed negative controls: cross-tenant/scope/policy/expiry consent
    denials, invalid `versionCode`/`versionName` types, unsupported context and
    grade mismatches, passive Phase 1 compute/control refusals, three-collection
    catalog leakage, and hygiene mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp15_verify_android_profile_package_v.py"
)
PARENT_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "e18"
    / "android"
    / "e18-wp15-android-profile-package-visibility.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp15-st01"
    / "test_revocation_package_version.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP15-T01-ST01.md"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp15_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
IDENTITIES: dict[str, str] = ST01_FIXTURE["identities"]
LIFECYCLE: dict[str, str] = ST01_FIXTURE["consent_lifecycle"]
PRIMARY_PACKAGES: list[dict[str, Any]] = ST01_FIXTURE["positive_controls"][0][
    "installed_packages"
]


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only, PII-free, passive-only, and approval boundaries."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    if fixture.get("pinned_platform") != V.capability_registry.PINNED_PLATFORM:
        errors.append("pinned_platform_mismatch")
    return errors


def _make_verifier(
    *,
    withdrawn_at: str | None = None,
    expires_at: str | None = None,
    grant_id: str | None = None,
) -> Any:
    """Build an AndroidProfileVisibilityVerifier with an explicit synthetic grant."""
    registry = V.consent_management.ConsentRegistry(
        [
            V.consent_management.Grant(
                grant_id=grant_id or IDENTITIES["grant_id"],
                schema_version="1.0.0",
                tenant_id=IDENTITIES["tenant_id"],
                actor="example-android-owner",
                purpose="passive_discovery",
                category="software",
                policy_version=LIFECYCLE["policy_version"],
                effective_at=LIFECYCLE["effective_at"],
                device_id=IDENTITIES["device_id"],
                expires_at=expires_at,
                withdrawn_at=withdrawn_at,
            )
        ]
    )
    return V.AndroidProfileVisibilityVerifier(consent_registry=registry)


def _make_context(**overrides: Any) -> Any:
    """Build a valid passive AndroidCollectionContext anchored to ST01 fixture."""
    primary = ST01_FIXTURE["positive_controls"][0]
    params: dict[str, Any] = {
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": IDENTITIES["device_id"],
        "enrollment_uuid": IDENTITIES["enrollment_uuid"],
        "profile_id": primary["profile_id"],
        "profile_kind": primary["profile_kind"],
        "enrollment": primary["enrollment"],
        "api_level": primary["api_level"],
        "target_sdk": primary["target_sdk"],
        "queried_at": primary["queried_at"],
        "evidence_grade": primary["evidence_grade"],
        "actual_environment": primary["actual_environment"],
        "policy_version": LIFECYCLE["policy_version"],
        "granted_permissions": (),
        "declared_queries_packages": tuple(primary["declared_queries_packages"]),
        "declared_queries_intents": tuple(primary["declared_queries_intents"]),
        "explicit_queries": tuple(primary["explicit_queries"]),
        "requested_actions": (),
        "compute_opt_in_granted": False,
        "build_info": copy.deepcopy(ST01_FIXTURE["build_info"]),
    }
    params.update(overrides)
    return V.AndroidCollectionContext(**params)


def _assert_version_typing(pkg: Mapping[str, Any], expected: Mapping[str, Any]) -> None:
    """Assert version_code is strict int and version_name is strict str or None."""
    assert type(pkg["version_code"]) is int
    assert pkg["version_code"] == expected["version_code"]
    assert pkg["version_name_state"] == expected["version_name_state"]

    expected_type = expected["version_name_type"]
    if expected_type == "str":
        assert type(pkg["version_name"]) is str
        assert pkg["version_name"] == expected["version_name"]
    elif expected_type == "none":
        assert pkg["version_name"] is None
    else:
        raise AssertionError(f"Unsupported expected version_name_type: {expected_type!r}")


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, and repo boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()
    assert not (ST01_FIXTURE_PATH.parent / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP15-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP15-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP15"
    assert ST01_FIXTURE["issue"] == 1379
    assert ST01_FIXTURE["parent_issue"] == 1357
    assert ST01_FIXTURE["epic_issue"] == 1336
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    raw_text = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
    assert not LOCAL_HOME_PATH_RE.search(raw_text)
    assert "BEGIN " not in raw_text
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw_text)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw_text)


# ---------------------------------------------------------------------------
# 2. Positive controls: typed version fields, lineage, and separate grades
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_retain_typed_versions_and_lineage(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = _make_verifier()
    ctx = _make_context(
        evidence_grade=control["evidence_grade"],
        actual_environment=control["actual_environment"],
        profile_id=control["profile_id"],
        profile_kind=control["profile_kind"],
        enrollment=control["enrollment"],
        api_level=control["api_level"],
        target_sdk=control["target_sdk"],
        queried_at=control["queried_at"],
        declared_queries_packages=tuple(control["declared_queries_packages"]),
        declared_queries_intents=tuple(control["declared_queries_intents"]),
        explicit_queries=tuple(control["explicit_queries"]),
    )

    outcome = verifier.collect_profile_inventory(ctx, copy.deepcopy(PRIMARY_PACKAGES))
    expected = control["expected"]

    assert outcome["status"] == expected["status"]
    assert outcome["collection_performed"] is expected["collection_performed"] is True
    assert outcome["evidence_grade"] == control["evidence_grade"]
    assert outcome["actual_environment"] == control["actual_environment"]
    assert outcome["tier"] == control["tier"]
    assert outcome["visibility_limited"] is expected["visibility_limited"] is True
    assert outcome["all_app_enumeration_assumed"] is False
    assert outcome["cross_profile_visibility"] == "unknown"
    assert outcome["unrelated_profiles_excluded_count"] == expected["unrelated_profiles_excluded_count"]
    assert outcome["passive_discovery_only"] is True
    assert outcome["compute_opt_in_granted"] is False

    got_names = [pkg["package_name"] for pkg in outcome["eligible_packages"]]
    assert got_names == expected["eligible_package_names"]

    by_name = {pkg["package_name"]: pkg for pkg in outcome["eligible_packages"]}
    raw_by_name = {pkg["package_name"]: pkg for pkg in PRIMARY_PACKAGES}
    for pkg_name, ver_spec in expected["expected_versions"].items():
        pkg_out = by_name[pkg_name]
        _assert_version_typing(pkg_out, ver_spec)
        expected_sha = V.sha256(V.canonical(raw_by_name[pkg_name]["raw_payload"]))
        assert pkg_out["raw_sha256"] == expected_sha

    # Explicit query results also preserve distinct typed version fields for allowed targets.
    allowed_target = control["declared_queries_packages"][0]
    query_ver = outcome["explicit_query_results"][allowed_target]["version"]
    _assert_version_typing(query_ver, expected["expected_versions"][allowed_target])

    # Three-collection projections contain zero user_data leaks and retain exact version types.
    sw_proj = outcome["software_catalog_projection"]
    hw_proj = outcome["hardware_catalog_projection"]
    assert V.catalog_projection_leaks(sw_proj) == []
    assert V.catalog_projection_leaks(hw_proj) == []
    for sw_pkg in sw_proj["packages"]:
        _assert_version_typing(sw_pkg, expected["expected_versions"][sw_pkg["package_name"]])

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_separate_evidence_buckets_pass_qa_policy_oracle(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = _make_verifier()
    outcomes = []
    for control in ST01_FIXTURE["positive_controls"]:
        ctx = _make_context(
            evidence_grade=control["evidence_grade"],
            actual_environment=control["actual_environment"],
            declared_queries_packages=tuple(control["declared_queries_packages"]),
            declared_queries_intents=tuple(control["declared_queries_intents"]),
            explicit_queries=tuple(control["explicit_queries"]),
        )
        outcomes.append(verifier.collect_profile_inventory(ctx, copy.deepcopy(PRIMARY_PACKAGES)))

    report = V.build_evidence_report(outcomes)
    assert report["oracle_passed"] is True
    assert report["oracle_violations"] == []
    buckets = report["separate_buckets"]
    assert buckets["offline_synthetic"]["tier"] == "F0"
    assert buckets["offline_synthetic"]["run_count"] == 1
    assert buckets["emulator"]["tier"] == "F2"
    assert buckets["emulator"]["run_count"] == 1
    assert buckets["approved_native"]["tier"] == "F3"
    assert buckets["approved_native"]["status"] == "not_run"
    assert buckets["approved_native"]["run_count"] == 0
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Consent revocation lifecycle with frozen UTC clock & logical ticks
# ---------------------------------------------------------------------------


def test_st01_revocation_sequence_stops_collection_across_logical_ticks(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = _make_verifier()
    start_tick = int(ST01_FIXTURE["logical_tick_start"])
    tick_step = int(ST01_FIXTURE["tick_step"])

    trace: list[dict[str, Any]] = []
    for idx, step in enumerate(ST01_FIXTURE["revocation_sequence"]):
        tick = start_tick + idx * tick_step
        action = step["action"]

        if action == "withdraw":
            verifier.consent_registry.withdraw(IDENTITIES["grant_id"], step["withdrawn_at"])
            retained = verifier.consent_registry.history(IDENTITIES["grant_id"])
            assert retained is not None
            assert retained.withdrawn_at == step["expected_retained_withdrawn_at"]
            trace.append(
                {
                    "action": "withdraw",
                    "clock_utc": FROZEN_CLOCK_UTC,
                    "logical_tick": tick,
                    "step_id": step["step_id"],
                    "withdrawn_at": retained.withdrawn_at,
                }
            )
            continue

        assert action == "collect"
        ud_before = len(verifier.user_data_records)
        hw_before = len(verifier.hardware_catalog_records)
        sw_before = len(verifier.software_catalog_records)

        ctx = _make_context(queried_at=step["queried_at"])
        outcome = verifier.collect_profile_inventory(ctx, copy.deepcopy(PRIMARY_PACKAGES))

        assert outcome["status"] == step["expected_status"]
        assert outcome["collection_performed"] is step["expected_collection_performed"]
        assert outcome["packages_collected_count"] == step["expected_packages_count"]
        assert len(outcome["eligible_packages"]) == step["expected_packages_count"]
        assert len(verifier.user_data_records) - ud_before == step["expected_new_store_records"]
        assert len(verifier.hardware_catalog_records) - hw_before == step["expected_new_store_records"]
        assert len(verifier.software_catalog_records) - sw_before == step["expected_new_store_records"]
        assert verifier.audit_log[-1]["event"] == step["expected_audit_event"]
        assert verifier.audit_log[-1]["packages_collected"] == step["expected_packages_count"]

        if outcome["status"] == "denied":
            assert outcome["reason"] == step["expected_reason"]
            assert outcome["eligible_packages"] == []
            assert outcome["visibility_limited"] is None
            assert outcome["all_app_enumeration_assumed"] is False
            for q in outcome["explicit_query_results"].values():
                assert q["outcome"] == "denied_no_consent"
                assert q["visible"] is False
                assert q["reason"] == step["expected_reason"]
        else:
            # Allowed collection retains both typed version fields on every package.
            for pkg in outcome["eligible_packages"]:
                assert type(pkg["version_code"]) is int
                assert pkg["version_name"] is None or type(pkg["version_name"]) is str

        trace.append(
            {
                "action": "collect",
                "clock_utc": FROZEN_CLOCK_UTC,
                "logical_tick": tick,
                "packages_collected_count": outcome["packages_collected_count"],
                "queried_at": step["queried_at"],
                "status": outcome["status"],
                "step_id": step["step_id"],
            }
        )

    assert [row["logical_tick"] for row in trace] == list(
        range(len(ST01_FIXTURE["revocation_sequence"]))
    )
    assert all(row["clock_utc"] == FROZEN_CLOCK_UTC for row in trace)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 4. Fixed-seed PRNG order-independence and canonical sorted JSON determinism
# ---------------------------------------------------------------------------


def test_st01_fixed_seed_prng_and_canonical_json_determinism(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    seed = int(ST01_FIXTURE["prng_seed"])
    rng = random.Random(seed)

    baseline_verifier = _make_verifier()
    baseline_ctx = _make_context()
    baseline_out = baseline_verifier.collect_profile_inventory(
        baseline_ctx, copy.deepcopy(PRIMARY_PACKAGES)
    )

    shuffled_pkgs = copy.deepcopy(PRIMARY_PACKAGES)
    shuffled_queries = list(ST01_FIXTURE["positive_controls"][0]["explicit_queries"])
    rng.shuffle(shuffled_pkgs)
    rng.shuffle(shuffled_queries)

    shuffled_verifier = _make_verifier()
    shuffled_ctx = _make_context(explicit_queries=tuple(shuffled_queries))
    shuffled_out = shuffled_verifier.collect_profile_inventory(shuffled_ctx, shuffled_pkgs)

    assert _canonical_json(baseline_out["eligible_packages"]) == _canonical_json(
        shuffled_out["eligible_packages"]
    )
    assert _sha256_digest(baseline_out["eligible_packages"]) == _sha256_digest(
        shuffled_out["eligible_packages"]
    )
    assert _canonical_json(baseline_out["software_catalog_projection"]) == _canonical_json(
        shuffled_out["software_catalog_projection"]
    )
    assert _canonical_json(baseline_out["explicit_query_results"]) == _canonical_json(
        shuffled_out["explicit_query_results"]
    )

    # Shuffling packages after consent withdrawal still produces identical empty denial payload.
    baseline_verifier.consent_registry.withdraw(IDENTITIES["grant_id"], LIFECYCLE["revoked_at"])
    shuffled_verifier.consent_registry.withdraw(IDENTITIES["grant_id"], LIFECYCLE["revoked_at"])
    revoked_a = baseline_verifier.collect_profile_inventory(
        _make_context(queried_at=LIFECYCLE["post_revocation_query_at"]),
        copy.deepcopy(PRIMARY_PACKAGES),
    )
    revoked_b = shuffled_verifier.collect_profile_inventory(
        _make_context(
            queried_at=LIFECYCLE["post_revocation_query_at"],
            explicit_queries=tuple(shuffled_queries),
        ),
        copy.deepcopy(shuffled_pkgs),
    )
    assert _canonical_json(revoked_a) == _canonical_json(revoked_b)
    assert _sha256_digest(revoked_a) == _sha256_digest(revoked_b)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 5. Fail-closed negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_controls"]["consent_denial_cases"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]["consent_denial_cases"]],
)
def test_st01_negative_consent_denials_fail_closed(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    if case.get("use_expiring_grant"):
        verifier = _make_verifier(
            grant_id=IDENTITIES["expiring_grant_id"],
            expires_at=LIFECYCLE["expires_at"],
        )
    else:
        verifier = _make_verifier()

    ctx = _make_context(**case["context_overrides"])
    outcome = verifier.collect_profile_inventory(ctx, copy.deepcopy(PRIMARY_PACKAGES))

    assert outcome["status"] == "denied"
    assert outcome["reason"] == case["expected_reason"]
    assert outcome["collection_performed"] is False
    assert outcome["packages_collected_count"] == 0
    assert outcome["eligible_packages"] == []
    assert len(verifier.user_data_records) == 0
    assert len(verifier.hardware_catalog_records) == 0
    assert len(verifier.software_catalog_records) == 0
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_unknown_grant_withdrawal_and_compute_refusal(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = _make_verifier()

    with pytest.raises(KeyError):
        verifier.consent_registry.withdraw("grant-nonexistent-st01", FROZEN_CLOCK_UTC)

    # Passive discovery grant never authorizes compute participation.
    compute_eval = verifier.consent_registry.evaluate(
        V.consent_management.EvaluationRequest(
            tenant_id=IDENTITIES["tenant_id"],
            purpose="compute_participation",
            category="compute",
            policy_version=LIFECYCLE["policy_version"],
            at=LIFECYCLE["pre_revocation_query_at"],
            device_id=IDENTITIES["device_id"],
        )
    )
    assert compute_eval.decision == "denied"
    assert compute_eval.reason == V.consent_management.REASON_NO_INVENTORY_WORK_AUTH
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_controls"]["invalid_version_cases"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]["invalid_version_cases"]],
)
def test_st01_negative_invalid_version_representations_fail_closed(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = _make_verifier()
    ctx = _make_context()

    with pytest.raises(V.InvalidVersionRepresentationError) as exc_info:
        verifier.collect_profile_inventory(ctx, [copy.deepcopy(case["package"])])

    assert exc_info.value.code == case["expected_error"]
    assert len(verifier.unsupported_inputs) == 1
    assert verifier.unsupported_inputs[0]["code"] == case["expected_error"]
    assert len(verifier.user_data_records) == 0
    assert len(verifier.software_catalog_records) == 0
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_controls"]["unsupported_context_cases"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]["unsupported_context_cases"]],
)
def test_st01_negative_unsupported_contexts_fail_closed(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = _make_verifier()
    ctx = _make_context(**case["context_overrides"])

    with pytest.raises(V.UnsupportedAndroidInputError) as exc_info:
        verifier.collect_profile_inventory(ctx, copy.deepcopy(PRIMARY_PACKAGES))

    assert exc_info.value.code == case["expected_error"]
    assert len(verifier.unsupported_inputs) == 1
    assert verifier.unsupported_inputs[0]["code"] == case["expected_error"]
    assert len(verifier.user_data_records) == 0
    assert len(verifier.hardware_catalog_records) == 0
    assert len(verifier.software_catalog_records) == 0
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_catalog_leaks_and_hygiene_mutations_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    for leak_case in ST01_FIXTURE["negative_controls"]["catalog_leak_cases"]:
        assert V.catalog_projection_leaks(leak_case["projection"]) == leak_case["expected_leaks"]

    for mutation in ST01_FIXTURE["negative_controls"]["hygiene_mutations"]:
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated[mutation["field"]] = mutation["value"]
        assert mutation["expected_error_token"] in _verify_st01_hygiene(mutated)

    assert _spy_forbid_network_exec_and_sleep == []
