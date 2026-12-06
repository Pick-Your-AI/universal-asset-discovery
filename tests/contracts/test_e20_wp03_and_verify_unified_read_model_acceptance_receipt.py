"""Contract tests for Phase 3 unified read-model acceptance receipt (UAD-E20-WP03-T01, #1470).

Covers UAD-E20-WP03 (#1453), UAD-E20-WP03-T01 (#1470), ST01 (#1489), and ST02 (#1490):
- Qualifies the unified read-model for assets independently observed by the first
  three sources (BOINC, Folding@home, Fleet/osquery) 100% offline with zero live
  network calls, zero subprocesses, and no operational approval granted.
- Verifies overlapping observations link to one canonical device only with
  sufficient scoped evidence; divergent observations remain attributable;
  unresolved matches stay explicitly visible.
- Replays known, ambiguous, and conflicting hardware/software records across two
  fixture tenants and asserts histories, timestamps, and monthly partitions.
- Verifies upstream dependency gates: UAD-E20-WP02-T01 (#1469),
  UAD-E14-WP18-T01 (#1085), and UAD-E12-WP19-T01 (#911).
- Evaluates tests/fixtures/release/e20-wp03/receipt.json fail-closed (a failed
  negative control, stale evidence, digest mismatch, or enabled execution
  control blocks the receipt).
- Independently compares docs/release/phase-three.md against receipt.json,
  including unknown, unsupported, and rejected cases.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any, Mapping
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp03" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "phase-three.md"
PHASE_TWO_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp02" / "receipt.json"

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
PARTITION_MONTH_RE = re.compile(r"^\d{4}-\d{2}$")

ALLOWED_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_PINNED_INPUTS = (
    "docs/architecture/three-collections.md",
    "docs/release/phase-one.md",
    "docs/release/phase-two.md",
    "tests/fixtures/release/e20-wp02/receipt.json",
    "docs/architecture/contracts/e14-18-testing-consistency.md",
    "database/testing/consistency/fixtures/consistency-cases.json",
    "database/testing/consistency/verify_db_testing_consistency.py",
    "docs/architecture/contracts/e12-19-observability-metrics.md",
    "services/ingest/observability/metrics/ingest_metrics.py",
    "services/ingest/observability/metrics/observability-metrics-fixtures.json",
    "packages/uad_identity/device_identity.py",
    "services/ingest/matching/hardware/matching_hardware.py",
    "services/ingest/matching/software/matching_software.py",
    "services/ingest/matching/conflicts/matching_conflicts.py",
    "services/api/history/as-of/history_as_of.py",
    "services/api/evidence/attribution/evidence_attribution.py",
    "database/partition/observations/partition_observations.sql",
)

REQUIRED_CASE_IDS = (
    "P3U-01-OVERLAPPING-THREE-SOURCES-LINKED",
    "P3U-02-KNOWN-HARDWARE-AND-SOFTWARE-MATCHED",
    "P3U-03-AMBIGUOUS-UNRESOLVED-MATCHES-VISIBLE",
    "P3U-04-DIVERGENT-CLAIMS-ATTRIBUTABLE-AND-TIE-EXPLICIT",
    "P3U-05-TWO-TENANT-HISTORIES-TIMESTAMPS-AND-PARTITIONS",
    "P3U-06-CONSISTENCY-AND-OBSERVABILITY-DEPENDENCIES",
    "P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE",
    "P3U-08-NEG-INSUFFICIENT-EVIDENCE-NO-AUTO-LINK",
    "P3U-09-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
    "P3U-10-NEG-COMPUTE-OPT-IN-AND-DIGEST-MISMATCH-BLOCKED",
    "P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED",
)


def _load_module(module_name: str, relative_path: str) -> Any:
    """Load a sibling repo module once with sys.modules registered pre-exec."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {relative_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_IDENTITY_MOD = _load_module(
    "e20_wp03_device_identity",
    "packages/uad_identity/device_identity.py",
)
_HW_MATCH_MOD = _load_module(
    "e20_wp03_matching_hardware",
    "services/ingest/matching/hardware/matching_hardware.py",
)
_SW_MATCH_MOD = _load_module(
    "e20_wp03_matching_software",
    "services/ingest/matching/software/matching_software.py",
)
_CONFLICT_MOD = _load_module(
    "e20_wp03_matching_conflicts",
    "services/ingest/matching/conflicts/matching_conflicts.py",
)
_HISTORY_MOD = _load_module(
    "e20_wp03_history_as_of",
    "services/api/history/as-of/history_as_of.py",
)
_ATTRIBUTION_MOD = _load_module(
    "e20_wp03_evidence_attribution",
    "services/api/evidence/attribution/evidence_attribution.py",
)
_API_CTX_MOD = _HISTORY_MOD.request_context
_CONSISTENCY_MOD = _load_module(
    "e20_wp03_db_consistency",
    "database/testing/consistency/verify_db_testing_consistency.py",
)
_PARTITION_MOD = _load_module(
    "e20_wp03_db_partition",
    "database/partition/observations/verify_db_partition_observations.py",
)
_METRICS_MOD = _load_module(
    "e20_wp03_ingest_metrics",
    "services/ingest/observability/metrics/ingest_metrics.py",
)
_P2_TEST_MOD = _load_module(
    "e20_wp03_phase_two_gate_mod",
    "tests/contracts/test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py",
)


def sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
        return True
    except ValueError:
        return False


def _is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def _is_valid_role(role: Any) -> bool:
    if not isinstance(role, str) or not role.strip():
        return False
    return (ROOT / "prompts" / "roles" / f"{role.strip()}.md").is_file()


def _compute_partition_and_late(
    observed_at: str | None, ingested_at: str
) -> tuple[str, bool]:
    """Mirror database/partition/observations/partition_observations.sql semantics."""
    ing = datetime.fromisoformat(ingested_at.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    partition_name = f"observation_history_m{ing.year:04d}_{ing.month:02d}"
    if observed_at is None:
        return partition_name, True
    obs = datetime.fromisoformat(observed_at.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )
    is_late = (ing - obs > timedelta(days=7)) or (obs - ing > timedelta(days=1))
    return partition_name, is_late


def evaluate_phase_three_receipt(
    receipt: Any,
    *,
    max_evidence_age_days: int = 30,
) -> dict[str, Any]:
    """Verify the Phase 3 unified read-model acceptance receipt fail-closed."""
    violations: list[str] = []
    if not isinstance(receipt, Mapping):
        return {
            "decision": "block",
            "violations": ["invalid_receipt"],
            "operational_approval_granted": False,
        }

    if receipt.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture")
    if receipt.get("contains_real_pii_or_serials") is not False:
        violations.append("unredacted_pii_or_serials")
    if receipt.get("redacted") is not True:
        violations.append("redaction_missing")
    if not _is_valid_role(receipt.get("owner")):
        violations.append("invalid_or_missing_owner")

    age = receipt.get("evidence_age_days")
    if (
        isinstance(age, bool)
        or not isinstance(age, int)
        or age < 0
        or age > max_evidence_age_days
    ):
        violations.append("stale_or_invalid_evidence")

    if set(receipt.get("qualified_sources") or []) != {
        "boinc",
        "foldingathome",
        "fleet_osquery",
    }:
        violations.append("qualified_sources_incomplete")

    controls = receipt.get("execution_controls") or {}
    for flag in (
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "mutating_endpoints_allowed",
    ):
        if controls.get(flag) is not False:
            violations.append(f"execution_control_violation:{flag}")
    if controls.get("read_only_surface_only") is not True:
        violations.append("execution_control_violation:read_only_surface_only")
    for counter in (
        "mutating_endpoints_touched",
        "egress_attempts",
        "device_actions",
        "workload_action_calls",
        "network_action_calls",
    ):
        if controls.get(counter) != 0:
            violations.append(f"stub_or_mutating_counter_nonzero:{counter}")
    if controls.get("workload_actions_stubbed") is not True:
        violations.append("execution_control_violation:workload_stub_disabled")
    if controls.get("network_actions_stubbed") is not True:
        violations.append("execution_control_violation:network_stub_disabled")

    boundary = receipt.get("collections_boundary") or {}
    if boundary.get("unit_records_schema") != "user_data":
        violations.append("collections_boundary:unit_records_schema")
    if boundary.get("hardware_catalog_schema") != "hardware_catalog":
        violations.append("collections_boundary:hardware_catalog_schema")
    if boundary.get("software_catalog_schema") != "software_catalog":
        violations.append("collections_boundary:software_catalog_schema")
    if boundary.get("unit_identifiers_in_catalogs") is not False:
        violations.append("collections_boundary:unit_identifiers_in_catalogs")
    if boundary.get("unit_identifiers_kept_in_user_data") is not True:
        violations.append("collections_boundary:unit_identifiers_kept_in_user_data")
    if boundary.get("raw_evidence_preserved") is not True:
        violations.append("collections_boundary:raw_evidence_preserved")
    if boundary.get("separate_opt_in_required_before_compute") is not True:
        violations.append("collections_boundary:separate_opt_in_required")

    deps = receipt.get("dependency_gates") or {}
    for dep_flag in (
        "phase_two_gate_passed",
        "consistency_static_passed",
        "observability_exporter_validated",
    ):
        if deps.get(dep_flag) is not True:
            violations.append(f"dependency_gate_failed:{dep_flag}")

    source = receipt.get("source") or {}
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha", ""))):
        violations.append("invalid_source_sha")

    artifact = receipt.get("artifact") or {}
    tenants_tested = artifact.get("tenants_tested") or []
    if len(set(tenants_tested)) < 2 or not all(_is_valid_uuid(t) for t in tenants_tested):
        violations.append("two_tenants_required")
    partitions_verified = artifact.get("partitions_verified") or []
    if len(set(partitions_verified)) < 2 or not all(
        PARTITION_MONTH_RE.fullmatch(str(p)) for p in partitions_verified
    ):
        violations.append("partitions_verified_incomplete")

    digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_PINNED_INPUTS:
        recorded = digests.get(rel_path)
        if recorded is None:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = ROOT / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of(target) != recorded:
            violations.append(f"digest_mismatch:{rel_path}")

    checks = receipt.get("checks") or []
    if not checks:
        violations.append("empty_checks")

    non_covered = receipt.get("non_covered_cases") or []
    if not non_covered:
        violations.append("missing_non_covered_cases")

    seen_ids: set[str] = set()
    seen_tenants: set[str] = set()
    has_unknown_case = False
    has_unsupported_case = False
    has_negative_controls = False

    for check in checks:
        cid = str(check.get("case_id", "unknown-case"))
        seen_ids.add(cid)
        kind = check.get("kind")
        exp_disp = check.get("expected_disposition")
        act_disp = check.get("actual_disposition")

        if exp_disp not in ALLOWED_DISPOSITIONS or act_disp not in ALLOWED_DISPOSITIONS:
            violations.append(f"invalid_disposition:{cid}")
        if not _is_valid_role(check.get("owner")):
            violations.append(f"invalid_or_missing_owner:{cid}")
        if check.get("execution_controls_set") is not False:
            violations.append(f"execution_control_violation:{cid}")
        if check.get("mutating_endpoints_touched") != 0:
            violations.append(f"mutating_endpoint_touched:{cid}")
        if check.get("cross_tenant_writes") != 0:
            violations.append(f"cross_tenant_write_nonzero:{cid}")
        if check.get("egress_attempts") != 0 or check.get("device_actions") != 0:
            violations.append(f"egress_or_device_action_nonzero:{cid}")

        tid = check.get("tenant_id")
        if not _is_valid_uuid(tid):
            violations.append(f"invalid_tenant_id:{cid}")
        else:
            seen_tenants.add(tid)
        if not _is_valid_uuid(check.get("device_uuid")):
            violations.append(f"invalid_device_uuid:{cid}")

        sources_obs = check.get("sources_observed") or []
        if not sources_obs or not set(sources_obs) <= {
            "boinc",
            "foldingathome",
            "fleet_osquery",
        }:
            violations.append(f"invalid_sources_observed:{cid}")

        lineage = check.get("raw_lineage") or {}
        if (
            lineage.get("collection") != "user_data"
            or not lineage.get("raw_ref_scheme")
            or lineage.get("source_evidence_preserved") is not True
        ):
            violations.append(f"invalid_raw_lineage:{cid}")

        obs_at = check.get("observed_at")
        if obs_at is not None and not _is_valid_utc_iso(obs_at):
            violations.append(f"invalid_observed_at:{cid}")
        ing_at = check.get("ingested_at")
        if not _is_valid_utc_iso(ing_at):
            violations.append(f"invalid_ingested_at:{cid}")
        part = check.get("partition")
        if not PARTITION_MONTH_RE.fullmatch(str(part or "")) or (
            isinstance(ing_at, str) and not ing_at.startswith(str(part))
        ):
            violations.append(f"invalid_partition:{cid}")

        if kind == "positive" and act_disp != "observed_pass":
            violations.append(f"positive_not_observed:{cid}")
        if kind == "negative_control":
            has_negative_controls = True
            if act_disp != "expected_fail_blocked":
                violations.append(f"negative_control_failed:{cid}")
        if exp_disp != act_disp:
            violations.append(f"disposition_mismatch:{cid}")

        if check.get("unknown_fields"):
            has_unknown_case = True
        if act_disp == "not_supported":
            has_unsupported_case = True
            if not check.get("unsupported_fields"):
                violations.append(f"unsupported_missing_fields:{cid}")
            if set(check.get("unknown_fields") or []) & set(
                check.get("unsupported_fields") or []
            ):
                violations.append(f"unknown_unsupported_conflated:{cid}")

    for required_id in REQUIRED_CASE_IDS:
        if required_id not in seen_ids:
            violations.append(f"missing_required_case:{required_id}")

    if len(seen_tenants) < 2:
        violations.append("missing_second_tenant_coverage")
    if not has_unknown_case:
        violations.append("missing_unknown_case")
    if not has_unsupported_case:
        violations.append("missing_unsupported_case")
    if not has_negative_controls:
        violations.append("missing_negative_controls")

    nc_dispositions = set()
    for item in non_covered:
        disp = item.get("disposition")
        nc_dispositions.add(disp)
        if disp not in ("not_run", "not_supported"):
            violations.append(f"invalid_non_covered_disposition:{item.get('case_id')}")
        if not _is_valid_role(item.get("owner")):
            violations.append(f"invalid_non_covered_owner:{item.get('case_id')}")
        for req in ("case_id", "reason", "next_action"):
            if not item.get(req):
                violations.append(f"incomplete_non_covered:{item.get('case_id')}:{req}")
    if nc_dispositions != {"not_run", "not_supported"}:
        violations.append("non_covered_missing_not_run_or_not_supported")

    return {
        "decision": "block" if violations else "verified_no_operational_approval",
        "violations": violations,
        "operational_approval_granted": False,
    }


# --- 1. Receipt gate & pinned artifact verification ------------------------


def test_receipt_passes_fail_closed_gate() -> None:
    result = evaluate_phase_three_receipt(copy.deepcopy(RECEIPT))
    assert result["decision"] == "verified_no_operational_approval", result["violations"]
    assert result["violations"] == []
    assert result["operational_approval_granted"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_phase_three_unified_read_model_verified_no_operational_approval"
    )


def test_receipt_input_digests_match_disk_files() -> None:
    for rel_path, digest in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(digest), rel_path
        assert sha256_of(ROOT / rel_path) == digest, rel_path


def test_receipt_is_synthetic_and_redacted() -> None:
    raw = json.dumps(RECEIPT)
    assert RECEIPT["synthetic_only"] is True
    assert RECEIPT["contains_real_pii_or_serials"] is False
    assert RECEIPT["redacted"] is True
    assert "[REDACTED-SYNTHETIC]" in raw
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in raw


# --- 2. Overlapping three-source linking & insufficient evidence refusal ----


def test_overlapping_three_sources_link_only_with_evidence_and_no_auto_merge() -> None:
    def _forbid(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"forbidden live network/subprocess call: {args!r}")

    tenant_a = "a1111111-1111-4111-8111-111111111111"
    tenant_b = "b2222222-2222-4222-8222-222222222222"
    src_boinc = "b418a908-a91a-4e19-aea9-6313375a8a53"
    src_fah = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
    src_fleet = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=_forbid),
        unittest.mock.patch.object(socket, "create_connection", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=_forbid),
        unittest.mock.patch.object(subprocess, "run", side_effect=_forbid),
    ):
        registry = _IDENTITY_MOD.DeviceRegistry(b"synthetic-test-hmac-key-material-001")
        dev_a = registry.enroll(tenant_a, "enroll-a-1", "2026-03-01T10:00:00Z")
        registry.bind_source(
            tenant_a, dev_a, src_boinc, "boinc-local-example-01", "2026-03-01T10:00:01Z"
        )
        registry.bind_source(
            tenant_a, dev_a, src_fah, "fah-local-example-01", "2026-03-01T10:00:02Z"
        )
        registry.bind_source(
            tenant_a, dev_a, src_fleet, "fleet-local-example-01", "2026-03-01T10:00:03Z"
        )

        # Overlapping observations across the first three sources resolve to one device.
        assert registry.resolve(tenant_a, src_boinc, "boinc-local-example-01") == dev_a
        assert registry.resolve(tenant_a, src_fah, "fah-local-example-01") == dev_a
        assert registry.resolve(tenant_a, src_fleet, "fleet-local-example-01") == dev_a

        # Unbound or insufficient-evidence observation stays unresolved (None).
        assert registry.resolve(tenant_a, src_fleet, "unbound-host-token") is None

        # Same local_id in tenant B yields an unrelated scoped token and cannot link to tenant A.
        assert registry.scoped_token(tenant_a, src_boinc, "boinc-local-example-01") != (
            registry.scoped_token(tenant_b, src_boinc, "boinc-local-example-01")
        )
        dev_b = registry.enroll(tenant_b, "enroll-b-1", "2026-03-01T10:00:04Z")
        registry.bind_source(
            tenant_b, dev_b, src_boinc, "boinc-local-example-01", "2026-03-01T10:00:05Z"
        )
        assert dev_b != dev_a
        assert registry.resolve(tenant_b, src_boinc, "boinc-local-example-01") == dev_b

        with pytest.raises(_IDENTITY_MOD.UnknownDevice):
            registry.lookup(tenant_b, dev_a)

        # Reinstall without sufficient merge evidence creates a new UUID + merge_candidate, never auto-merges.
        reinstalled_id, candidate = registry.reinstall(
            tenant_a,
            "enroll-a-reinstall",
            "2026-03-01T11:00:00Z",
            src_fleet,
            "fleet-local-example-01",
        )
        assert reinstalled_id != dev_a
        assert candidate == dev_a
        assert registry.resolve(tenant_a, src_fleet, "fleet-local-example-01") == dev_a

        # Merge requires explicit actor and evidence, and is reversible.
        with pytest.raises(_IDENTITY_MOD.IdentityError):
            registry.merge(tenant_a, dev_a, reinstalled_id, "2026-03-01T11:05:00Z", "", {})
        registry.merge(
            tenant_a,
            dev_a,
            reinstalled_id,
            "2026-03-01T11:05:00Z",
            "operator-synthetic",
            {"ticket": "UAD-SYNTHETIC-MERGE-1"},
        )
        assert (
            registry.lookup(tenant_a, reinstalled_id)["canonical_device_id"] == dev_a
        )
        registry.undo_merge(
            tenant_a,
            reinstalled_id,
            "2026-03-01T11:10:00Z",
            "operator-synthetic",
            {"ticket": "UAD-SYNTHETIC-UNDO-1"},
        )
        assert (
            registry.lookup(tenant_a, reinstalled_id)["canonical_device_id"]
            == reinstalled_id
        )


# --- 3. Known, ambiguous & conflicting hardware/software across 2 tenants ---


def test_hardware_and_software_known_ambiguous_and_boundary_across_two_tenants() -> None:
    hw_fixture = _HW_MATCH_MOD.load_fixture(
        ROOT / "services/ingest/matching/hardware/matching-hardware-fixtures.json"
    )
    hw_cases = {c["name"]: c for c in hw_fixture["cases"]}
    hw_matcher = _HW_MATCH_MOD.build_from_fixture(hw_fixture)

    tenant_a = "a1111111-1111-4111-8111-111111111111"
    tenant_b = "b2222222-2222-4222-8222-222222222222"

    # Known hardware match for tenant A and tenant B stays tenant-isolated.
    known_obs_a = copy.deepcopy(hw_cases["board-revision-1-0-selects-r1"]["observation"])
    known_obs_a["tenant_id"] = tenant_a
    known_obs_b = copy.deepcopy(hw_cases["board-revision-1-1-selects-r2"]["observation"])
    known_obs_b["tenant_id"] = tenant_b

    res_a = hw_matcher.match(known_obs_a)
    res_b = hw_matcher.match(known_obs_b)
    assert res_a["catalog_id"] == "a0000001-0000-4000-8000-000000000201"
    assert res_a["match_confidence"] == 1.0
    assert res_a["quality_state"] == "observed"
    assert res_b["catalog_id"] == "a0000002-0000-4000-8000-000000000202"
    assert res_b["match_confidence"] == 1.0
    assert res_b["quality_state"] == "observed"

    # Ambiguous and unresolved hardware cases stay visible with null catalog_id/confidence.
    for case_name, expected_reason in (
        ("no-board-revision-stays-ambiguous", "ambiguous_revision"),
        ("unconfirmed-revision-unmatched", "revision_unconfirmed"),
        ("name-only-needs-review", "name_only_needs_review"),
        ("identifiers-disagree", "identifiers_disagree"),
    ):
        amb_obs = copy.deepcopy(hw_cases[case_name]["observation"])
        amb_obs["tenant_id"] = tenant_b
        amb_res = hw_matcher.match(amb_obs)
        assert amb_res["catalog_id"] is None, case_name
        assert amb_res["match_confidence"] is None, case_name
        assert amb_res["quality_state"] == "partial", case_name
        assert amb_res["quality_reasons"] == [expected_reason], case_name
        assert amb_res["match"]["candidates"], case_name

    # Unit identifier embedded in product field is blocked before reaching the catalog.
    leak_obs = copy.deepcopy(hw_cases["unit-hostname-in-product-name"]["observation"])
    leak_obs["tenant_id"] = tenant_a
    queries_before = len(hw_matcher.queries)
    leak_res = hw_matcher.match(leak_obs)
    assert len(hw_matcher.queries) == queries_before
    assert leak_res["catalog_id"] is None
    assert leak_res["quality_reasons"] == ["unit_identifier_in_product_field"]

    # Software matching across two tenants: known ecosystems stay separate; alias conflict stays visible.
    sw_fixture = _SW_MATCH_MOD.load_fixture(
        ROOT / "services/ingest/matching/software/matching-software-fixtures.json"
    )
    sw_cases = {c["case_id"]: c for c in sw_fixture["cases"]}
    sw_matcher = _SW_MATCH_MOD.build_from_fixture(sw_fixture)

    for cid, tid, exp_prod in (
        ("flatpak_record", tenant_a, "p-flatpak"),
        ("debian_record", tenant_b, "p-deb"),
        ("windows_record", tenant_b, "p-msi"),
    ):
        sw_obs = copy.deepcopy(sw_cases[cid]["observation"])
        sw_obs["tenant_id"] = tid
        sw_res = sw_matcher.match(sw_obs)
        assert sw_res["product_id"] == exp_prod
        assert sw_res["conflict"] is False
        assert sw_res["tenant_id"] == tid

    conflict_obs = copy.deepcopy(sw_cases["same_display_name_alias_conflict"]["observation"])
    conflict_obs["tenant_id"] = tenant_a
    conflict_res = sw_matcher.match(conflict_obs)
    assert conflict_res["product_id"] is None
    assert conflict_res["conflict"] is True
    assert conflict_res["candidate_products"] == ["p-deb", "p-flatpak", "p-msi"]

    # Confirm no unit or tenant identifier ever entered any catalog query.
    sent_all = json.dumps(hw_matcher.queries + sw_matcher.queries).casefold()
    assert tenant_a not in sent_all
    assert tenant_b not in sent_all


def test_divergent_three_source_claims_stay_attributable_and_reversible() -> None:
    claims = [
        {
            "claim_id": "c-boinc",
            "value": "Example GPU G7",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_kind": "boinc",
            "source_type": "boinc",
            "confidence_tier": "evidence_backed",
            "precision": "exact",
            "observed_at": "2026-03-01T12:00:00+00:00",
            "ingested_at": "2026-03-01T12:00:05+00:00",
            "recorded_at": "2026-03-01T12:00:05Z",
            "serial_number": "SYNTHETIC-SERIAL-001",
            "tenant_id": "a1111111-1111-4111-8111-111111111111",
        },
        {
            "claim_id": "c-fah",
            "value": "Example GPU G7-RevB",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "source_kind": "fah",
            "source_type": "foldingathome",
            "confidence_tier": "evidence_backed",
            "precision": "exact",
            "observed_at": "2026-03-01T12:00:00+00:00",
            "ingested_at": "2026-03-01T12:00:06+00:00",
            "recorded_at": "2026-03-01T12:00:06Z",
        },
        {
            "claim_id": "c-fleet",
            "value": "Example GPU G7-Alt",
            "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "source_kind": "fleet",
            "source_type": "fleet_osquery",
            "confidence_tier": "public_spec",
            "precision": "exact",
            "observed_at": "2026-03-01T12:00:00+00:00",
            "ingested_at": "2026-03-01T12:00:07+00:00",
            "recorded_at": "2026-03-01T12:00:07Z",
        },
    ]

    resolved = _CONFLICT_MOD.resolve_matching_conflict(claims)
    assert resolved.preferred_claim_id == "c-fleet"
    assert resolved.decided_by == "confidence_tier"
    assert resolved.tie is False
    assert resolved.all_claim_ids == ("c-boinc", "c-fah", "c-fleet")

    # Revoking fleet preserves its claim in all_claim_ids while surfacing tie between boinc and fah.
    revoked = _CONFLICT_MOD.resolve_matching_conflict(
        claims, revoked_sources=frozenset({"fleet"})
    )
    assert revoked.preferred_claim_id == "c-boinc"
    assert revoked.tie is True
    assert revoked.decided_by == "tie_break"
    assert revoked.all_claim_ids == ("c-boinc", "c-fah", "c-fleet")
    assert revoked.revoked_claim_ids == ("c-fleet",)

    # Attribution summary withholds unit/identity fields and preserves all 3 sources.
    attribution = _ATTRIBUTION_MOD.build_attribution("gpu.model", claims, now=1000)
    assert attribution["field"] == "gpu.model"
    assert len(attribution["sources"]) == 3
    assert set(attribution["withheld_fields"]) == {"serial_number", "tenant_id"}
    assert "SYNTHETIC-SERIAL-001" not in json.dumps(attribution)


# --- 4. Two-tenant histories, timestamps, and monthly partitions ------------


def test_two_tenant_histories_timestamps_and_partitions() -> None:
    tenant_a = "a1111111-1111-4111-8111-111111111111"
    tenant_b = "b2222222-2222-4222-8222-222222222222"
    dev_a = "d1a00001-1111-4111-8111-111111111111"
    dev_b = "d2b00001-2222-4222-8222-222222222222"
    src_boinc = "b418a908-a91a-4e19-aea9-6313375a8a53"
    src_fah = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"
    src_fleet = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    rows = [
        # Tenant A: known hardware & software across 2026-02 and 2026-03, late arrival, and null observed_at
        {
            "tenant_id": tenant_a,
            "history_id": "ha-1",
            "device_id": dev_a,
            "attribute": "hw.board_model",
            "source_id": src_fleet,
            "source_record_id": "rec-a-hw",
            "revision": 1,
            "observed_at": "2026-02-28T23:30:00Z",
            "ingested_at": "2026-02-28T23:30:01Z",
            "value": "Example Board X200 rev 1.0",
        },
        {
            "tenant_id": tenant_a,
            "history_id": "ha-2",
            "device_id": dev_a,
            "attribute": "sw.package",
            "source_id": src_fleet,
            "source_record_id": "rec-a-sw",
            "revision": 1,
            "observed_at": "2026-03-01T10:00:00Z",
            "ingested_at": "2026-03-01T10:00:05Z",
            "value": {"product": "Example App", "ecosystem": "flatpak", "version": "1.0.0"},
        },
        {
            "tenant_id": tenant_a,
            "history_id": "ha-2b",
            "device_id": dev_a,
            "attribute": "sw.package",
            "source_id": src_fleet,
            "source_record_id": "rec-a-sw",
            "revision": 2,
            "observed_at": "2026-03-01T10:00:00Z",
            "ingested_at": "2026-03-10T08:00:00Z",
            "value": {"product": "Example App", "ecosystem": "flatpak", "version": "1.0.1"},
        },
        {
            "tenant_id": tenant_a,
            "history_id": "ha-null",
            "device_id": dev_a,
            "attribute": "gpu.vram_bytes",
            "source_id": src_boinc,
            "source_record_id": "rec-a-null-time",
            "revision": 1,
            "observed_at": None,
            "ingested_at": "2026-03-01T11:00:00Z",
            "value": None,
        },
        # Tenant B: same-instant disagreement across sources + late arrival (>7 days)
        {
            "tenant_id": tenant_b,
            "history_id": "hb-1",
            "device_id": dev_b,
            "attribute": "gpu.model",
            "source_id": src_boinc,
            "source_record_id": "rec-b-gpu-boinc",
            "revision": 1,
            "observed_at": "2026-03-01T12:00:00Z",
            "ingested_at": "2026-03-01T12:00:02Z",
            "value": "Example GPU G7",
        },
        {
            "tenant_id": tenant_b,
            "history_id": "hb-2",
            "device_id": dev_b,
            "attribute": "gpu.model",
            "source_id": src_fah,
            "source_record_id": "rec-b-gpu-fah",
            "revision": 1,
            "observed_at": "2026-03-01T12:00:00Z",
            "ingested_at": "2026-03-12T09:00:00Z",
            "value": "Example GPU G7-Alt",
        },
    ]

    server_now = datetime(2026, 3, 20, 0, 0, 0, tzinfo=timezone.utc)
    reader = _HISTORY_MOD.HistoryReader(
        rows, {dev_a: tenant_a, dev_b: tenant_b}, lambda: server_now
    )
    ctx_a = _API_CTX_MOD.RequestContext(
        request_id="req-e20-wp03-a",
        plane=_API_CTX_MOD.Plane.PRIVATE_USER_DEVICE,
        tenant_id=tenant_a,
    )
    ctx_b = _API_CTX_MOD.RequestContext(
        request_id="req-e20-wp03-b",
        plane=_API_CTX_MOD.Plane.PRIVATE_USER_DEVICE,
        tenant_id=tenant_b,
    )

    interactive = _HISTORY_MOD.boundaries.PrincipalKind.INTERACTIVE_USER

    # Tenant A default known_at = valid_at ignores late revision ha-2b and exposes it in later_evidence.
    as_of_a = reader.as_of(
        context=ctx_a,
        principal_kind=interactive,
        scopes={"tenant:read"},
        principal_tenant_id=tenant_a,
        device_id=dev_a,
        valid_at="2026-03-01T12:00:00Z",
    )
    assert as_of_a.http_status == 200
    assert as_of_a.document["known_at_defaulted"] is True
    assert as_of_a.document["unknown_observed_time"] == 1
    assert [e["history_id"] for e in as_of_a.document["later_evidence"]] == ["ha-2b"]
    sw_attr = next(
        a for a in as_of_a.document["attributes"] if a["attribute"] == "sw.package"
    )
    assert sw_attr["current"]["value"]["version"] == "1.0.0"
    assert sw_attr["changed_since_valid_at"] is False

    # Tenant A with known_at = 2026-03-15 shows changed_since_valid_at and changed_by.
    as_of_a_later = reader.as_of(
        context=ctx_a,
        principal_kind=interactive,
        scopes={"tenant:read"},
        principal_tenant_id=tenant_a,
        device_id=dev_a,
        valid_at="2026-03-01T12:00:00Z",
        known_at="2026-03-15T00:00:00Z",
    )
    sw_later = next(
        a for a in as_of_a_later.document["attributes"] if a["attribute"] == "sw.package"
    )
    assert sw_later["changed_since_valid_at"] is True
    assert sw_later["current"]["value"]["version"] == "1.0.1"
    assert [c["history_id"] for c in sw_later["changed_by"]] == ["ha-2b"]

    # Window read preserves revision chain (is_current & superseded_by).
    win_a = reader.observed_window(
        context=ctx_a,
        principal_kind=interactive,
        scopes={"tenant:read"},
        principal_tenant_id=tenant_a,
        device_id=dev_a,
        start="2026-02-28T00:00:00Z",
        end="2026-03-02T00:00:00Z",
    )
    assert win_a.http_status == 200
    assert win_a.document["count"] == 3
    by_hid = {item["history_id"]: item for item in win_a.document["items"]}
    assert by_hid["ha-2"]["is_current"] is False
    assert by_hid["ha-2"]["superseded_by"]["history_id"] == "ha-2b"
    assert by_hid["ha-2b"]["late_for_window"] is True

    # Tenant B sees same_instant_disagreement without losing either source.
    as_of_b = reader.as_of(
        context=ctx_b,
        principal_kind=interactive,
        scopes={"tenant:read"},
        principal_tenant_id=tenant_b,
        device_id=dev_b,
        valid_at="2026-03-01T12:00:00Z",
        known_at="2026-03-15T00:00:00Z",
    )
    assert as_of_b.http_status == 200
    gpu_attr = next(
        a for a in as_of_b.document["attributes"] if a["attribute"] == "gpu.model"
    )
    assert len(gpu_attr["same_instant_disagreement"]) == 1

    # Cross-tenant isolation: tenant B reading tenant A's device gets 404; mismatched principal gets 403.
    cross_read = reader.as_of(
        context=ctx_b,
        principal_kind=interactive,
        scopes={"tenant:read"},
        principal_tenant_id=tenant_b,
        device_id=dev_a,
        valid_at="2026-03-01T12:00:00Z",
    )
    assert cross_read.http_status == 404
    assert cross_read.document["code"] == "UAD_RESOURCE_NOT_FOUND"

    mismatch_read = reader.as_of(
        context=ctx_a,
        principal_kind=interactive,
        scopes={"tenant:read"},
        principal_tenant_id=tenant_b,
        device_id=dev_a,
        valid_at="2026-03-01T12:00:00Z",
    )
    assert mismatch_read.http_status == 403
    assert mismatch_read.document["code"] == "UAD_AUTH_TENANT_MISMATCH"

    # Partition & late-flag contract verification over the replayed rows.
    part_sql = _PARTITION_MOD.FORWARD.read_text(encoding="utf-8")
    part_rollback = _PARTITION_MOD.ROLLBACK.read_text(encoding="utf-8")
    part_scenario = _PARTITION_MOD.load()
    assert _PARTITION_MOD.check_static(part_sql, part_rollback, part_scenario) == []

    partitions_by_id = {
        r["history_id"]: _compute_partition_and_late(r["observed_at"], r["ingested_at"])
        for r in rows
    }
    assert partitions_by_id["ha-1"] == ("observation_history_m2026_02", False)
    assert partitions_by_id["ha-2"] == ("observation_history_m2026_03", False)
    assert partitions_by_id["ha-2b"] == ("observation_history_m2026_03", True)
    assert partitions_by_id["ha-null"] == ("observation_history_m2026_03", True)
    assert partitions_by_id["hb-1"] == ("observation_history_m2026_03", False)
    assert partitions_by_id["hb-2"] == ("observation_history_m2026_03", True)


# --- 5. Upstream dependencies (WP02, E14-18, E12-19) ------------------------


def test_upstream_dependency_gates_pass_offline() -> None:
    # 1) UAD-E20-WP02-T01
    p2_receipt = json.loads(PHASE_TWO_RECEIPT_PATH.read_text(encoding="utf-8"))
    p2_gate = _P2_TEST_MOD.evaluate_phase_two_receipt(copy.deepcopy(p2_receipt))
    assert p2_gate["decision"] == "verified_no_operational_approval", p2_gate["violations"]

    # 2) UAD-E14-WP18-T01
    assert not (ROOT / "db").exists()
    c_fixture = _CONSISTENCY_MOD.load()
    c_src = (
        ROOT / "database/testing/consistency/verify_db_testing_consistency.py"
    ).read_text(encoding="utf-8")
    c_contract = _CONSISTENCY_MOD.CONTRACT_PATH.read_text(encoding="utf-8")
    assert _CONSISTENCY_MOD.check_static(c_fixture, c_src, c_contract) == []

    # 3) UAD-E12-WP19-T01
    assert (
        _METRICS_MOD.run_fixture(
            ROOT
            / "services/ingest/observability/metrics/observability-metrics-fixtures.json"
        )
        == []
    )
    metrics = _METRICS_MOD.IngestMetrics(b"fake-test-trace-key-for-e20-wp03")
    for idx, ns in enumerate(("boinc", "fah", "fleet", "osquery"), start=1):
        receipt_id = f"synthetic-receipt-p3-{idx}"
        metrics.record(
            {
                "receipt_id": receipt_id,
                "stage": "receive",
                "outcome": "received",
                "source_namespace": ns,
                "received_at": "2026-03-01T10:00:00+00:00",
                "started_at": "2026-03-01T10:00:00+00:00",
                "finished_at": "2026-03-01T10:00:01+00:00",
            }
        )
        metrics.record(
            {
                "receipt_id": receipt_id,
                "stage": "project",
                "outcome": "projected",
                "source_namespace": ns,
                "received_at": "2026-03-01T10:00:00+00:00",
                "started_at": "2026-03-01T10:00:01+00:00",
                "finished_at": "2026-03-01T10:00:02+00:00",
            }
        )
    exporter = _METRICS_MOD.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert exporter.validate(snapshot) == []
    assert "synthetic-receipt-p3-1" not in json.dumps(snapshot)


# --- 6. Negative & boundary cases on Phase 3 receipt evaluation -----------


@pytest.mark.parametrize(
    "neg_id",
    [
        "P3U-08-NEG-INSUFFICIENT-EVIDENCE-NO-AUTO-LINK",
        "P3U-09-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED",
        "P3U-10-NEG-COMPUTE-OPT-IN-AND-DIGEST-MISMATCH-BLOCKED",
    ],
)
def test_failed_negative_control_blocks_receipt(neg_id: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    for check in broken["checks"]:
        if check["case_id"] == neg_id:
            check["actual_disposition"] = "observed_pass"
    res = evaluate_phase_three_receipt(broken)
    assert res["decision"] == "block"
    assert f"negative_control_failed:{neg_id}" in res["violations"]


def test_stale_evidence_or_digest_mismatch_blocks_receipt() -> None:
    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = evaluate_phase_three_receipt(stale)
    assert res_stale["decision"] == "block"
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    tampered = copy.deepcopy(RECEIPT)
    tampered["input_digests"]["docs/release/phase-two.md"] = "sha256:" + "ab" * 32
    res_tampered = evaluate_phase_three_receipt(tampered)
    assert res_tampered["decision"] == "block"
    assert "digest_mismatch:docs/release/phase-two.md" in res_tampered["violations"]


@pytest.mark.parametrize(
    "flag",
    [
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "mutating_endpoints_allowed",
    ],
)
def test_enabled_execution_control_blocks_receipt(flag: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"][flag] = True
    res = evaluate_phase_three_receipt(broken)
    assert res["decision"] == "block"
    assert f"execution_control_violation:{flag}" in res["violations"]


def test_boundary_violations_block_receipt() -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["checks"][0]["cross_tenant_writes"] = 1
    broken["checks"][0]["raw_lineage"]["collection"] = "hardware_catalog"
    broken["checks"][0]["partition"] = "2026-02"
    broken["checks"][6]["unknown_fields"] = ["collector.fourth_source_mdm_android"]
    broken["artifact"]["tenants_tested"] = ["a1111111-1111-4111-8111-111111111111"]
    res = evaluate_phase_three_receipt(broken)
    assert res["decision"] == "block"
    assert (
        "cross_tenant_write_nonzero:P3U-01-OVERLAPPING-THREE-SOURCES-LINKED"
        in res["violations"]
    )
    assert (
        "invalid_raw_lineage:P3U-01-OVERLAPPING-THREE-SOURCES-LINKED"
        in res["violations"]
    )
    assert (
        "invalid_partition:P3U-01-OVERLAPPING-THREE-SOURCES-LINKED"
        in res["violations"]
    )
    assert (
        "unknown_unsupported_conflated:P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"
        in res["violations"]
    )
    assert "two_tenants_required" in res["violations"]


def test_missing_non_covered_or_dependency_regression_blocks_receipt() -> None:
    no_nc = copy.deepcopy(RECEIPT)
    no_nc["non_covered_cases"] = []
    res_nc = evaluate_phase_three_receipt(no_nc)
    assert res_nc["decision"] == "block"
    assert "missing_non_covered_cases" in res_nc["violations"]

    bad_dep = copy.deepcopy(RECEIPT)
    bad_dep["dependency_gates"]["consistency_static_passed"] = False
    res_dep = evaluate_phase_three_receipt(bad_dep)
    assert res_dep["decision"] == "block"
    assert "dependency_gate_failed:consistency_static_passed" in res_dep["violations"]


# --- 7. Independent runbook vs receipt comparison (ST01) ------------------


def test_runbook_decision_and_outcomes_match_receipt_independently() -> None:
    doc = RUNBOOK_PATH.read_text(encoding="utf-8")

    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", doc
    )
    assert decision_match is not None, "runbook decision line missing"
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(r"\*\*Operational approval:\*\*\s*`(true|false)`", doc)
    assert approval_match is not None, "operational approval line missing"
    assert (
        approval_match.group(1) == "true"
    ) is RECEIPT["execution_controls"]["operational_approval_granted"]

    for disp in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disp}`" in doc

    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    for case_id, check in by_id.items():
        pattern = re.compile(
            rf"\|\s*`{re.escape(case_id)}`\s*\|\s*`([^`]+)`\s*\|\s*"
            rf"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|"
        )
        m = pattern.search(doc)
        assert m is not None, f"missing or malformed matrix row in runbook: {case_id}"
        surface, exp_disp, act_disp, status_cell, owner = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
        )
        assert surface == check["surface"]
        assert exp_disp == check["expected_disposition"]
        assert act_disp == check["actual_disposition"]
        assert check["status"] in status_cell and check["reason"] in status_cell
        assert owner == check["owner"]

    # Explicitly confirm unknown, unsupported, and rejected cases are present in both.
    assert by_id["P3U-03-AMBIGUOUS-UNRESOLVED-MATCHES-VISIBLE"]["unknown_fields"]
    assert (
        by_id["P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE"][
            "actual_disposition"
        ]
        == "not_supported"
    )
    assert (
        by_id["P3U-08-NEG-INSUFFICIENT-EVIDENCE-NO-AUTO-LINK"]["actual_disposition"]
        == "expected_fail_blocked"
    )

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert expected_sha in doc, f"digest for {rel_path} missing from runbook"

    for item in RECEIPT["non_covered_cases"]:
        cid = item["case_id"]
        nc_match = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            doc,
        )
        assert nc_match is not None, f"missing non_covered row: {cid}"
        assert nc_match.group(1) == item["disposition"]
        assert nc_match.group(2) == item["owner"]


def test_runbook_links_resolve_and_no_secrets_present() -> None:
    doc = RUNBOOK_PATH.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (RUNBOOK_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in doc
