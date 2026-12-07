"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP15-T01-ST02 (#1524).

Executes the named synthetic upstream dependency monitoring controls and verifies
expected vs actual dispositions, pinned input digests and artifact hashes,
three-collection PostgreSQL isolation (``user_data``, ``hardware_catalog``,
``software_catalog``), source payload lineage, passive-first discovery vs
compute opt-in separation, and non-guessing advisory replay escalation across:
  - ``tests/fixtures/release/e20-wp15/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/upstream-monitoring.md`` (upstream monitoring runbook)
  - ``tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py`` (T01 evaluator)
  - ``tests/contracts/test_e20_wp15_and_verify_upstream_change_triage_ledger.py`` (parent T01 tests)
  - ``tests/contracts/test_e20_wp15_st01_upstream_change_triage_ledger.py`` (sibling ST01 tests)
  - ``third-party/notices/upstream-review.md`` (pinned upstream licenses and commits)
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``

Package-specific invariants verified:
  - Every positive control achieves ``observed_pass`` and every negative control
    achieves ``expected_fail_blocked``; any failed negative control, unknown
    disposition, or digest mismatch blocks the receipt without mutating files.
  - Replaying advisories with duplicate IDs (conflicting and exact), incompatible
    licenses, and no fixed release escalates all anomalies with
    ``guessed_value_substituted: false`` and ``auto_promoted: false``.
  - ``operational_approval_granted: false``, ``implicit_approval_allowed: false``,
    ``automatic_promotion_allowed: false``, ``passive_discovery_only: true``,
    and ``compute_opt_in_required: true`` remain enforced end-to-end.
  - Explicit unexercised capabilities (``not_run``, ``not_supported``, ``unknown``)
    are reported distinctly and never inferred as ``observed_pass``.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Zero pinned-file mutations.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP15-T01-ST02"
ISSUE_NUMBER = 1524
PARENT_WORK_ITEM_ID = "UAD-E20-WP15-T01"
PARENT_ISSUE_NUMBER = 1518
SIBLING_WORK_ITEM_ID = "UAD-E20-WP15-T01-ST01"
SIBLING_ISSUE_NUMBER = 1523
WP_ID = "UAD-E20-WP15"
WP_ISSUE_NUMBER = 1513

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp15" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "upstream-monitoring.md"
EVALUATOR_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp15_and_verify_upstream_change_triage_ledger.py"
)
PARENT_TESTS_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp15_and_verify_upstream_change_triage_ledger.py"
)
SIBLING_ST01_TESTS_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp15_st01_upstream_change_triage_ledger.py"
)
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP15-T01-ST02.md"
UPSTREAM_REVIEW_PATH = ROOT / "third-party" / "notices" / "upstream-review.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_OBS_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

MOD_KEY_EVALUATOR = "uad_e20_wp15_st02_evaluator"
MOD_KEY_PARENT_TESTS = "uad_e20_wp15_st02_parent_tests"
MOD_KEY_ST01_TESTS = "uad_e20_wp15_st02_st01_tests"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-adopted-upgrade-with-review",
    "pos-new-upstream-change-hold",
    "pos-advisory-replay-escalates-without-guesses",
)

REQUIRED_NEGATIVE_IDS: tuple[str, ...] = (
    "neg-auto-promotion-rejected",
    "neg-incompatible-license-adoption-blocked",
    "neg-no-fixed-release-adoption-blocked",
    "neg-guess-substitution-rejected",
    "neg-unknown-version-or-license-rejected",
    "neg-user-data-collection-leak-blocked",
    "neg-unknown-disposition-rejected",
)

REQUIRED_NON_COVERED_IDS: dict[str, str] = {
    "live-upstream-feed-polling": "not_run",
    "live-production-deployment-promotion": "not_supported",
}

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load module spec: {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


EV = _load_module(MOD_KEY_EVALUATOR, EVALUATOR_PATH)


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _read_receipt() -> dict[str, Any]:
    return json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))


def _read_runbook() -> str:
    return RUNBOOK_PATH.read_text(encoding="utf-8")


def _extract_top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
    return imports


def _run_offline(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Execute evaluator logic with live socket and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return fn(*args, **kwargs)


def _summarize_unexercised_and_control_dispositions(receipt: dict[str, Any]) -> dict[str, Any]:
    """Summarize exercised vs explicit unexercised capabilities without mutating receipt."""
    by_disp: dict[str, list[str]] = {disp: [] for disp in sorted(VALID_DISPOSITIONS)}
    for check in receipt["checks"]:
        actual = check.get("actual_disposition")
        if actual not in VALID_DISPOSITIONS:
            raise ValueError(f"UNKNOWN_DISPOSITION_REJECTED:{check.get('id')}:{actual!r}")
        by_disp[actual].append(check["id"])

    return {
        "observed_pass_ids": tuple(by_disp["observed_pass"]),
        "expected_fail_blocked_ids": tuple(by_disp["expected_fail_blocked"]),
        "not_run_ids": tuple(by_disp["not_run"]),
        "not_supported_ids": tuple(by_disp["not_supported"]),
        "non_covered_cases": {
            cid: meta["disposition"] for cid, meta in receipt["non_covered_cases"].items()
        },
        "operational_approval_granted": receipt["operational_approval_granted"],
        "implicit_approval_allowed": receipt["implicit_approval_allowed"],
        "automatic_promotion_allowed": receipt["automatic_promotion_allowed"],
        "passive_discovery_only": receipt["passive_discovery_only"],
        "compute_opt_in_required": receipt["compute_opt_in_required"],
    }


# --- 1. Offline stdlib-only hygiene & pinned-digest verification --------------


def test_offline_stdlib_only_imports_and_no_forbidden_runtime_io() -> None:
    this_imports = _extract_top_level_imports(Path(__file__))
    evaluator_imports = _extract_top_level_imports(EVALUATOR_PATH)
    parent_imports = _extract_top_level_imports(PARENT_TESTS_PATH)
    st01_imports = _extract_top_level_imports(SIBLING_ST01_TESTS_PATH)

    assert this_imports <= ALLOWED_TEST_IMPORTS, this_imports - ALLOWED_TEST_IMPORTS
    assert not (evaluator_imports & FORBIDDEN_RUNTIME_IMPORTS), (
        evaluator_imports & FORBIDDEN_RUNTIME_IMPORTS
    )
    assert not (parent_imports & FORBIDDEN_RUNTIME_IMPORTS), (
        parent_imports & FORBIDDEN_RUNTIME_IMPORTS
    )
    assert st01_imports <= ALLOWED_TEST_IMPORTS, st01_imports - ALLOWED_TEST_IMPORTS


def test_no_secret_markers_and_synthetic_scope_only() -> None:
    receipt_raw = RECEIPT_PATH.read_text(encoding="utf-8")
    runbook_raw = _read_runbook()
    this_raw = Path(__file__).read_text(encoding="utf-8")

    for label, text in (
        ("receipt", receipt_raw),
        ("runbook", runbook_raw),
        ("st02_tests", this_raw),
    ):
        for rx in SECRET_PATTERNS:
            assert not rx.search(text), f"{label} matched secret pattern {rx.pattern}"

    receipt = json.loads(receipt_raw)
    assert receipt["work_item"] == PARENT_WORK_ITEM_ID
    assert receipt["parent"] == WP_ID
    assert receipt["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert receipt["environment"] in EV.DISPOSABLE_ENVIRONMENTS
    assert "synthetic" in receipt["decision_id"]
    assert "synthetic" in receipt["version"]

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert WORK_ITEM_ID in prompt_text
    assert f"issues/{ISSUE_NUMBER}" in prompt_text


def test_pinned_input_digests_and_artifact_hashes_unmutated() -> None:
    receipt = _read_receipt()
    runbook = _read_runbook()

    assert set(receipt["input_digests"]) == set(EV.REQUIRED_INPUT_PATHS)
    for rel_path, expected_digest in receipt["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), f"missing pinned input: {rel_path}"
        assert _sha256_prefixed(target) == expected_digest, rel_path
        assert rel_path in runbook and expected_digest in runbook

    for rel_path in EV.REQUIRED_ARTIFACT_PATHS:
        target = ROOT / rel_path
        assert target.is_file(), f"missing artifact: {rel_path}"
        assert _sha256_prefixed(target) == receipt["artifact_hashes"][rel_path], rel_path

    assert (
        receipt["artifact_hashes"]["synthetic_upstream_ledger_bundle_digest"]
        == "sha256:" + ("0" * 64)
    )
    assert "synthetic placeholder" in receipt["artifact_hashes"]["synthetic_upstream_ledger_bundle_note"]
    assert receipt["artifact_hashes"][EV.EVALUATOR_REL_PATH] in runbook


# --- 2. Named synthetic control execution (positive & negative controls) ----


def test_named_positive_controls_execute_and_match_receipt_dispositions() -> None:
    receipt = _read_receipt()
    checks_by_id = {c["id"]: c for c in receipt["checks"]}

    positive_ids = tuple(c["id"] for c in receipt["checks"] if c["kind"] == "positive")
    assert positive_ids == REQUIRED_POSITIVE_IDS

    for cid in REQUIRED_POSITIVE_IDS:
        ctrl = checks_by_id[cid]
        assert ctrl["expected_disposition"] == "observed_pass"
        assert ctrl["actual_disposition"] == "observed_pass"
        assert ctrl["operational_approval_granted"] is False

        outcome = _run_offline(EV.evaluate_upstream_triage, copy.deepcopy(ctrl["input_scenario"]))
        assert outcome["decision"] == ctrl["expected_decision"]
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "observed_pass"
        assert outcome["operational_approval_granted"] is False
        assert outcome["guessed_value_substituted"] is False


def test_named_negative_controls_execute_and_fail_closed() -> None:
    receipt = _read_receipt()
    checks_by_id = {c["id"]: c for c in receipt["checks"]}

    negative_ids = tuple(c["id"] for c in receipt["checks"] if c["kind"] == "negative_control")
    assert negative_ids == REQUIRED_NEGATIVE_IDS

    for cid in REQUIRED_NEGATIVE_IDS:
        ctrl = checks_by_id[cid]
        assert ctrl["expected_disposition"] == "expected_fail_blocked"
        assert ctrl["actual_disposition"] == "expected_fail_blocked"
        assert ctrl["operational_approval_granted"] is False

        outcome = _run_offline(EV.evaluate_upstream_triage, copy.deepcopy(ctrl["input_scenario"]))
        assert outcome["decision"] == ctrl["expected_decision"]
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["escalation_required"] is True
        assert outcome["operational_approval_granted"] is False
        assert outcome["guessed_value_substituted"] is False


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_IDS)
def test_any_failed_negative_control_blocks_entire_receipt(neg_id: str) -> None:
    receipt = _read_receipt()
    tampered = copy.deepcopy(receipt)
    target = next(c for c in tampered["checks"] if c["id"] == neg_id)
    target["actual_disposition"] = "observed_pass"

    res = _run_offline(EV.validate_upstream_receipt, tampered, root=ROOT)
    assert res["valid"] is False
    assert f"failed_negative_control_blocks_receipt:{neg_id}" in res["violations"]
    assert any(v.startswith(f"disposition_mismatch:{neg_id}:") for v in res["violations"])


def test_disposition_mismatch_and_missing_negative_control_block_receipt() -> None:
    receipt = _read_receipt()

    mismatched = copy.deepcopy(receipt)
    mismatched["checks"][0]["expected_disposition"] = "expected_fail_blocked"
    res_mismatch = _run_offline(EV.validate_upstream_receipt, mismatched, root=ROOT)
    assert res_mismatch["valid"] is False
    assert any(v.startswith("disposition_mismatch:pos-adopted-upgrade-with-review:") for v in res_mismatch["violations"])

    no_negatives = copy.deepcopy(receipt)
    no_negatives["checks"] = [c for c in no_negatives["checks"] if c["kind"] != "negative_control"]
    res_none = _run_offline(EV.validate_upstream_receipt, no_negatives, root=ROOT)
    assert res_none["valid"] is False
    assert "missing_negative_control" in res_none["violations"]


# --- 3. Advisory replay non-guessing & escalation verification --------------


def test_advisory_replay_fixture_matches_receipt_and_never_guesses() -> None:
    receipt = _read_receipt()
    replay_input = copy.deepcopy(receipt["advisory_replay_fixture"])
    outcome = _run_offline(EV.replay_advisory_batch, replay_input)

    assert outcome == receipt["advisory_replay_outcome"]
    assert outcome["valid"] is True
    assert outcome["total_input_records"] == 5
    assert outcome["distinct_advisory_ids"] == 4
    assert outcome["escalated"] is True
    assert outcome["escalated_count"] == 3
    assert outcome["guessed_value_substituted"] is False
    assert outcome["auto_promoted"] is False

    by_id = {r["advisory_id"]: r for r in outcome["results"]}

    dup = by_id["SYNTH-ADV-2026-DUP-01"]
    assert dup["decision"] == "escalate_duplicate_advisory_id"
    assert dup["duplicate_kind"] == "conflicting_duplicate_advisory_id"
    assert dup["occurrence_count"] == 2
    assert dup["fixed_version"] is None
    assert dup["guessed_value_substituted"] is False
    assert dup["auto_promote_blocked"] is True
    assert dup["escalation_target"] == "SECURITY_ONCALL_RESPONDER"
    assert dup["preserved_source_record_ids"] == [
        "feed-a-synth-dup-01",
        "feed-b-synth-dup-01-conflict",
    ]

    lic = by_id["SYNTH-ADV-2026-LIC-02"]
    assert lic["decision"] == "escalate_incompatible_license"
    assert lic["escalation_required"] is True
    assert lic["escalation_target"] == "LICENSE_COMPLIANCE_OFFICER"
    assert lic["guessed_value_substituted"] is False
    assert lic["auto_promote_blocked"] is True
    assert "license_compatibility" in lic["unverified_fields"]

    nofix = by_id["SYNTH-ADV-2026-NOFIX-03"]
    assert nofix["decision"] == "escalate_no_fixed_release"
    assert nofix["fixed_version"] is None
    assert nofix["escalation_required"] is True
    assert nofix["escalation_target"] == "SECURITY_ONCALL_RESPONDER"
    assert nofix["guessed_value_substituted"] is False
    assert nofix["auto_promote_blocked"] is True
    assert "fixed_version_unavailable" in nofix["unverified_fields"]

    clean = by_id["SYNTH-ADV-2026-CLEAN-04"]
    assert clean["decision"] == "triage_new_upstream_advisory"
    assert clean["escalation_required"] is False
    assert clean["fixed_version"] == "1.4.3"
    assert clean["auto_promote_blocked"] is True


@pytest.mark.parametrize(
    "unresolved_fixed",
    [None, "", "none", "null", "tbd", "n/a", "latest", "floating", "assumed-patched", "guessed", "unknown", "?"],
)
def test_advisory_replay_never_substitutes_guesses_for_unresolved_fixes(
    unresolved_fixed: str | None,
) -> None:
    advisory = {
        "advisory_id": "SYNTH-ADV-2026-UNRES-99",
        "dependency_id": "dep-cbang-support-lib-synthetic",
        "source_record_id": "feed-unres-99",
        "original_maintainer": "Cauldron Development LLC",
        "severity": "high",
        "affected_range": ">=1.8.0",
        "fixed_version": unresolved_fixed,
        "declared_spdx": "LGPL-2.1-only",
        "license_compatibility": "compatible",
        "boundary": "linked_library",
        "unverified_fields": [],
    }
    outcome = _run_offline(EV.replay_advisory_batch, [advisory])
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["guessed_value_substituted"] is False
    assert outcome["auto_promoted"] is False

    rec = outcome["results"][0]
    assert rec["decision"] == "escalate_no_fixed_release"
    assert rec["fixed_version"] is None
    assert rec["guessed_value_substituted"] is False
    assert rec["auto_promote_blocked"] is True
    assert rec["escalation_target"] == "SECURITY_ONCALL_RESPONDER"
    assert "fixed_version_unavailable" in rec["unverified_fields"]


@pytest.mark.parametrize(
    "declared_spdx,license_compat,boundary",
    [
        ("GPL-3.0-only", "incompatible", "linked_library"),
        ("AGPL-3.0-only", "incompatible", "bundled_distribution"),
        ("SSPL-1.0", "compatible", "linked_library"),
        ("PROPRIETARY-INCOMPATIBLE-EXAMPLE", "compatible", "bundled_distribution"),
    ],
)
def test_advisory_replay_blocks_incompatible_embedded_licenses_even_if_claimed_compatible(
    declared_spdx: str, license_compat: str, boundary: str
) -> None:
    advisory = {
        "advisory_id": "SYNTH-ADV-2026-EMBED-01",
        "dependency_id": "dep-fleet-bridge-ext-synthetic",
        "source_record_id": "feed-embed-01",
        "original_maintainer": "Fleet Device Management Inc.",
        "severity": "critical",
        "affected_range": ">=4.53.0",
        "fixed_version": "4.53.1",
        "declared_spdx": declared_spdx,
        "license_compatibility": license_compat,
        "boundary": boundary,
    }
    outcome = _run_offline(EV.replay_advisory_batch, [advisory])
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["guessed_value_substituted"] is False
    rec = outcome["results"][0]
    assert rec["decision"] == "escalate_incompatible_license"
    assert rec["escalation_target"] == "LICENSE_COMPLIANCE_OFFICER"
    assert "license_compatibility" in rec["unverified_fields"]


def test_advisory_replay_preserves_exact_duplicate_ids_without_picking_winner() -> None:
    item_a = {
        "advisory_id": "SYNTH-ADV-2026-EXACTDUP-01",
        "dependency_id": "dep-osquery-schema-pack-synthetic",
        "source_record_id": "feed-alpha-exact-01",
        "original_maintainer": "osquery Upstream Maintainers (Linux Foundation)",
        "severity": "medium",
        "affected_range": ">=1.4.0 <1.4.3",
        "fixed_version": "1.4.3",
        "declared_spdx": "Apache-2.0",
        "license_compatibility": "compatible",
        "boundary": "api_client_only",
    }
    item_b = copy.deepcopy(item_a)
    item_b["source_record_id"] = "feed-beta-exact-02"

    outcome = _run_offline(EV.replay_advisory_batch, [item_a, item_b])
    assert outcome["valid"] is True
    assert outcome["escalated"] is True
    assert outcome["guessed_value_substituted"] is False
    rec = outcome["results"][0]
    assert rec["decision"] == "escalate_duplicate_advisory_id"
    assert rec["duplicate_kind"] == "exact_duplicate_advisory_id"
    assert rec["occurrence_count"] == 2
    assert rec["fixed_version"] is None
    assert rec["preserved_source_record_ids"] == ["feed-alpha-exact-01", "feed-beta-exact-02"]


# --- 4. Package-specific invariants & three-collection isolation ------------


def test_supported_dependencies_and_ledger_align_with_upstream_review_pins() -> None:
    receipt = _read_receipt()
    upstream_review = UPSTREAM_REVIEW_PATH.read_text(encoding="utf-8")

    deps = {d["upstream_name"]: d for d in receipt["supported_dependencies"]}
    assert set(deps) == {"osquery", "BOINC", "CBang", "Fleet"}

    expected_pins = {
        "osquery": "257740350592e9ff6943573410761c84e0027e70",
        "BOINC": "2feb97963f86a2e483d399adbf627696b8b05b82",
        "CBang": "8c9468c1ed451bfc6d55499879646ac34090a711",
        "Fleet": "3ee7972936746a36526ea470e43d6eb832089046",
    }

    ledger_by_upstream = {e["upstream_name"]: e for e in receipt["ledger_entries"]}
    assert set(ledger_by_upstream) == set(expected_pins)

    for upstream, expected_sha in expected_pins.items():
        assert expected_sha in upstream_review
        entry = ledger_by_upstream[upstream]
        assert entry["source"]["pinned_revision"] == expected_sha
        assert entry["dependency_id"] == deps[upstream]["dependency_id"]
        assert entry["original_maintainer"] == deps[upstream]["original_maintainer"]
        assert entry["collection"] == "software_catalog"
        assert entry["compute_opt_in_required"] is deps[upstream]["compute_opt_in_required"]


def test_three_collection_isolation_and_observation_envelope_lineage() -> None:
    receipt = _read_receipt()
    boundary = receipt["collections_boundary"]
    assert boundary["separated_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["catalog_records_confined_to"] == "software_catalog"
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_default"] is False

    obs_schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert "user_data" in obs_schema["description"]
    for req in ("source_id", "source_record_id", "device_id", "catalog_id", "match_confidence"):
        assert req in obs_schema["required"]

    dual_obs = json.loads(DUAL_SOURCE_OBS_PATH.read_text(encoding="utf-8"))
    assert len(dual_obs) == 2
    for obs in dual_obs:
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"

    for entry in receipt["ledger_entries"]:
        assert EV._find_forbidden_keys(entry) == []
    for adv in receipt["advisory_replay_fixture"]:
        assert EV._find_forbidden_keys(adv) == []


@pytest.mark.parametrize(
    "forbidden_key,forbidden_val",
    [
        ("device_id", "11111111-1111-4111-8111-111111111199"),
        ("tenant_id", "tenant-synthetic-01"),
        ("user_id", "user-synthetic-01"),
        ("subject_id", "subject-synthetic-01"),
        ("unit_serial", "SYNTH-SERIAL-001"),
        ("raw_value", {"cpu": "example"}),
        ("api_key", "synthetic-placeholder-key"),
    ],
)
def test_collection_boundary_blocks_unit_and_secret_keys_everywhere(
    forbidden_key: str, forbidden_val: Any
) -> None:
    scenario = {
        "environment": "staging_disposable",
        "input_digests_verified": True,
        "operational_approval_requested": False,
        "automatic_promotion_requested": False,
        "target_collection": "software_catalog",
        "passive_discovery_only": True,
        "compute_opt_in_requested": False,
        "nested_metadata": {forbidden_key: forbidden_val},
    }
    outcome = _run_offline(EV.evaluate_upstream_triage, scenario)
    assert outcome["decision"] == "block_collection_boundary_violation"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["operational_approval_granted"] is False

    advisory = {
        "advisory_id": "SYNTH-ADV-2026-BOUNDARY-01",
        "dependency_id": "dep-osquery-schema-pack-synthetic",
        "source_record_id": "feed-boundary-01",
        "metadata": {forbidden_key: forbidden_val},
    }
    replay = _run_offline(EV.replay_advisory_batch, [advisory])
    assert replay["escalated"] is True
    assert replay["results"][0]["decision"] == "block_collection_boundary_violation"


def test_passive_discovery_vs_compute_opt_in_and_no_operational_approval() -> None:
    receipt = _read_receipt()
    assert receipt["operational_approval_granted"] is False
    assert receipt["implicit_approval_allowed"] is False
    assert receipt["automatic_promotion_allowed"] is False
    assert receipt["passive_discovery_only"] is True
    assert receipt["compute_opt_in_required"] is True

    boinc_dep = next(d for d in receipt["supported_dependencies"] if d["upstream_name"] == "BOINC")
    assert boinc_dep["boundary"] == "compute_worker_optional"
    assert boinc_dep["compute_opt_in_required"] is True

    boinc_entry = next(e for e in receipt["ledger_entries"] if e["upstream_name"] == "BOINC")
    assert boinc_entry["passive_discovery_only"] is True
    assert boinc_entry["compute_opt_in"] is False
    assert boinc_entry["compute_opt_in_required"] is True

    for extra in (
        {"operational_approval_requested": True},
        {"automatic_promotion_requested": True},
        {"compute_opt_in_requested": True},
        {"passive_discovery_only": False},
    ):
        scenario = {
            "environment": "staging_disposable",
            "input_digests_verified": True,
            "target_collection": "software_catalog",
            "passive_discovery_only": True,
            "compute_opt_in_requested": False,
            **extra,
        }
        outcome = _run_offline(EV.evaluate_upstream_triage, scenario)
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["operational_approval_granted"] is False


def test_ledger_stage_separation_and_source_lineage_invariants() -> None:
    receipt = _read_receipt()
    adopted = [e for e in receipt["ledger_entries"] if e["ledger_stage"] == "adopted_upgrade"]
    new_changes = [e for e in receipt["ledger_entries"] if e["ledger_stage"] == "new_upstream_change"]
    assert len(adopted) == 1
    assert len(new_changes) == 3

    adopted_entry = adopted[0]
    assert adopted_entry["version"]["adopted_version"] == adopted_entry["version"]["candidate_version"]
    assert adopted_entry["unverified_fields"] == []
    assert adopted_entry["human_review"]["approved"] is True
    assert adopted_entry["release_notes_decision"]["decision"] == "adopt_with_review"

    for entry in new_changes:
        assert entry["version"]["adopted_version"] is None
        assert len(entry["unverified_fields"]) >= 1
        res = _run_offline(EV.validate_ledger_entry, copy.deepcopy(entry))
        assert res["valid"] is True, res["violations"]


# --- 5. Explicit unknown / not_run / not_supported & zero-mutation checks ---


@pytest.mark.parametrize("bad_disp", ["assumed_pass", "partial_pass", "ok", "", None])
def test_unknown_disposition_fails_closed_everywhere(bad_disp: Any) -> None:
    scenario = {
        "environment": "staging_disposable",
        "claimed_disposition": bad_disp,
    }
    outcome = _run_offline(EV.evaluate_upstream_triage, scenario)
    assert outcome["decision"] == "UNKNOWN_DISPOSITION_REJECTED"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["operational_approval_granted"] is False

    tampered = _read_receipt()
    tampered["checks"][0]["actual_disposition"] = bad_disp
    res = _run_offline(EV.validate_upstream_receipt, tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"])


@pytest.mark.parametrize(
    "live_env_scenario",
    [
        {"environment": "production", "target_collection": "software_catalog"},
        {"environment": "staging_live", "target_collection": "software_catalog"},
        {
            "environment": "staging_disposable",
            "targets_live_environment": True,
            "target_collection": "software_catalog",
        },
    ],
)
def test_non_disposable_or_live_environment_returns_not_supported(
    live_env_scenario: dict[str, Any],
) -> None:
    outcome = _run_offline(EV.evaluate_upstream_triage, live_env_scenario)
    assert outcome["decision"] == "block_out_of_scope"
    assert outcome["disposition_class"] == "not_supported"
    assert outcome["operational_approval_granted"] is False


def test_explicit_unexercised_capability_reporting_without_mutating_files() -> None:
    watched_files = (RECEIPT_PATH, RUNBOOK_PATH, EVALUATOR_PATH)
    before_digests = {p: _sha256_prefixed(p) for p in watched_files}

    receipt = _read_receipt()
    validation = _run_offline(EV.validate_upstream_receipt, copy.deepcopy(receipt), root=ROOT)
    assert validation["valid"] is True, validation["violations"]
    assert validation["operational_approval_granted"] is False

    summary = _summarize_unexercised_and_control_dispositions(receipt)
    assert summary["observed_pass_ids"] == REQUIRED_POSITIVE_IDS
    assert summary["expected_fail_blocked_ids"] == REQUIRED_NEGATIVE_IDS
    assert summary["not_run_ids"] == ("live-upstream-feed-polling",)
    assert summary["not_supported_ids"] == ("live-production-deployment-promotion",)
    assert summary["non_covered_cases"] == REQUIRED_NON_COVERED_IDS
    assert summary["operational_approval_granted"] is False
    assert summary["implicit_approval_allowed"] is False
    assert summary["automatic_promotion_allowed"] is False
    assert summary["passive_discovery_only"] is True
    assert summary["compute_opt_in_required"] is True

    # Confirm deferred/out-of-scope entries cannot be coerced to observed_pass or hidden.
    for nc_id, expected_nc_disp in REQUIRED_NON_COVERED_IDS.items():
        coerced = copy.deepcopy(receipt)
        nc_check = next(c for c in coerced["checks"] if c["id"] == nc_id)
        assert nc_check["actual_disposition"] == expected_nc_disp
        nc_check["actual_disposition"] = "observed_pass"
        coerced_res = _run_offline(EV.validate_upstream_receipt, coerced, root=ROOT)
        assert coerced_res["valid"] is False
        assert f"invalid_non_covered_disposition:{nc_id}" in coerced_res["violations"]

        omitted = copy.deepcopy(receipt)
        omitted["non_covered_cases"].pop(nc_id)
        omitted_res = _run_offline(EV.validate_upstream_receipt, omitted, root=ROOT)
        assert omitted_res["valid"] is False
        assert f"undocumented_non_covered_case:{nc_id}" in omitted_res["violations"]

    after_digests = {p: _sha256_prefixed(p) for p in watched_files}
    assert after_digests == before_digests


def test_parent_and_sibling_st01_suites_load_with_unique_sys_modules_keys() -> None:
    parent_mod = _load_module(MOD_KEY_PARENT_TESTS, PARENT_TESTS_PATH)
    st01_mod = _load_module(MOD_KEY_ST01_TESTS, SIBLING_ST01_TESTS_PATH)

    assert MOD_KEY_EVALUATOR in sys.modules
    assert MOD_KEY_PARENT_TESTS in sys.modules
    assert MOD_KEY_ST01_TESTS in sys.modules
    assert hasattr(parent_mod, "test_receipt_verifies_cleanly_against_repo_inputs")
    assert hasattr(st01_mod, "test_runbook_and_receipt_independently_match_digests_and_metadata")
