"""Offline stdlib-only ST01 contract tests for the staged upgrade runbook (#1501).

Exercises UAD-E20-WP09-T01-ST01 (`docs/release/upgrade.md`) against:
- `tests/fixtures/release/e20-wp09/receipt.json`
- the parent T01 module (`tests/contracts/test_e20_wp09_and_verify_staged_upgrade_runbook.py`)
- `database/migrate/releases/migrate.py` and `database/migrate/releases/synthetic/`
- `services/api/versions/compat/versions_compat.py`
- `schemas/observations/v1.json`

100% offline, Python 3.12+ stdlib + pytest only, synthetic evidence only.
"""
from __future__ import annotations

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
RUNBOOK_PATH = ROOT / "docs" / "release" / "upgrade.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp09" / "receipt.json"
PARENT_T01_PATH = ROOT / "tests" / "contracts" / "test_e20_wp09_and_verify_staged_upgrade_runbook.py"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_parent_t01() -> Any:
    """Load the parent T01 module, registering sys.modules before exec_module."""
    module_name = "test_e20_wp09_and_verify_staged_upgrade_runbook"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, PARENT_T01_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 module from {PARENT_T01_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_t01()
RUNBOOK: str = RUNBOOK_PATH.read_text(encoding="utf-8")
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))

DISPOSITION_STATES = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)


def _evaluate_offline(receipt: Any, runbook_text: str) -> dict[str, Any]:
    """Run T01.evaluate_upgrade_receipt with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return T01.evaluate_upgrade_receipt(receipt, runbook_text)


def _extract_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading}"
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, raw_line in enumerate(lines):
        if raw_line.strip().startswith(header_prefix):
            start_idx = idx
            break
    assert start_idx is not None, f"Missing markdown table starting with {header_prefix!r}"

    rows: list[list[str]] = []
    for raw_line in lines[start_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"Markdown table starting with {header_prefix!r} has no data rows"
    return rows


def _strip_ticks(cell: str) -> str:
    return cell.strip().strip("`")


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def compare_runbook_with_receipt(
    runbook_text: str, receipt: dict[str, Any], *, root: Path = ROOT
) -> list[str]:
    """Independently compare docs/release/upgrade.md against tests/fixtures/release/e20-wp09/receipt.json."""
    mismatches: list[str] = []

    if receipt.get("operational_approval_granted") is not False:
        mismatches.append("operational_approval_granted_must_be_false")
    if receipt.get("implicit_deploy_allowed") is not False:
        mismatches.append("implicit_deploy_allowed_must_be_false")
    if "operational_approval_granted: false" not in runbook_text:
        mismatches.append("runbook_missing_operational_approval_false")
    if "implicit_deploy_allowed: false" not in runbook_text:
        mismatches.append("runbook_missing_implicit_deploy_false")

    overall_decision = str(receipt.get("overall_decision", ""))
    if (
        overall_decision != "disposable_synthetic_runbook_verified_no_operational_approval"
        or f"`{overall_decision}`" not in runbook_text
    ):
        mismatches.append("overall_decision_mismatch")

    owner = str(receipt.get("owner", ""))
    if not owner or f"**Owner:** `{owner}`" not in runbook_text:
        mismatches.append("owner_mismatch")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not commit_sha or f"`{commit_sha}`" not in runbook_text:
        mismatches.append("source_commit_sha_mismatch")

    # Section 1: four disposition states.
    sec1 = _extract_markdown_section(
        runbook_text, "## 1. Evidence disposition states and decision rule"
    )
    disp_rows = _parse_markdown_table(sec1, "| Disposition | Meaning | Runbook decision effect |")
    doc_dispositions = {_strip_ticks(row[0]) for row in disp_rows}
    if doc_dispositions != set(DISPOSITION_STATES):
        mismatches.append("disposition_table_mismatch")

    # Section 2.1: before / intermediate / after version transitions.
    sec2 = _extract_markdown_section(
        runbook_text, "## 2. Exact before/after versions, compatibility window, and digests"
    )
    vt_rows = _parse_markdown_table(
        sec2,
        "| Stage | Schema release (`database/migrate/releases/synthetic`) | Active DB readers | API / App version | Collector / Client version | Observation envelope |",
    )
    vt = receipt.get("version_transition") or {}
    expected_stage_rows = [
        vt.get("before") or {},
        vt.get("intermediate_expand") or {},
        vt.get("after") or {},
    ]
    if len(vt_rows) != 3:
        mismatches.append("version_transition_row_count_mismatch")
    else:
        for row, stage_data in zip(vt_rows, expected_stage_rows):
            schema_cell = _strip_ticks(row[1].split("(", 1)[0])
            readers_cell = json.loads(_strip_ticks(row[2]))
            app_cell = row[3].replace("`", "").strip()
            coll_cell = row[4].replace("`", "").strip()
            env_cell = _strip_ticks(row[5])
            if schema_cell != stage_data.get("schema_release"):
                mismatches.append(f"version_transition_schema_mismatch:{schema_cell}")
            if readers_cell != stage_data.get("db_readers"):
                mismatches.append(f"version_transition_readers_mismatch:{schema_cell}")
            expected_app = (
                " + ".join(stage_data["app_versions"])
                if "app_versions" in stage_data
                else stage_data.get("app_version")
            )
            expected_coll = (
                " + ".join(stage_data["collector_versions"])
                if "collector_versions" in stage_data
                else stage_data.get("collector_version")
            )
            if app_cell != expected_app:
                mismatches.append(f"version_transition_app_mismatch:{schema_cell}")
            if coll_cell != expected_coll:
                mismatches.append(f"version_transition_collector_mismatch:{schema_cell}")
            if env_cell != stage_data.get("envelope_schema_version"):
                mismatches.append(f"version_transition_envelope_mismatch:{schema_cell}")

    # Section 2.2: compatibility window versions.
    compat_win = receipt.get("declared_compatibility_window") or {}
    for ver in (
        list(compat_win.get("partial_rollout_supported_versions") or [])
        + list(compat_win.get("post_contract_supported_versions") or [])
        + list(compat_win.get("sunset_versions") or [])
    ):
        if f"`{ver}`" not in sec2:
            mismatches.append(f"compat_window_missing_version:{ver}")

    # Section 2.3: pinned input digests and release checksums.
    digest_rows = _parse_markdown_table(
        sec2, "| Pinned artifact | SHA-256 digest / release checksum |"
    )
    doc_digests = {_strip_ticks(k): _strip_ticks(v) for k, v in digest_rows}
    expected_digests: dict[str, str] = {}
    for rel_path, sha_val in (receipt.get("input_digests") or {}).items():
        expected_digests[rel_path] = sha_val
        target = root / rel_path
        if not target.is_file() or _sha256_file(target) != sha_val:
            mismatches.append(f"repo_file_digest_mismatch:{rel_path}")
    releases, _ = T01.migrate_mod.load(root / "database" / "migrate" / "releases" / "synthetic")
    for rel in releases:
        label = f"Release `{rel.name}` (full release checksum)"
        receipt_sha = (receipt.get("artifact_hashes") or {}).get(f"release_{rel.name}")
        expected_digests[label.replace("`", "")] = receipt_sha
        if receipt_sha != f"sha256:{rel.checksum}":
            mismatches.append(f"repo_release_checksum_mismatch:{rel.name}")
    doc_digests_normalized = {k.replace("`", ""): v for k, v in doc_digests.items()}
    if doc_digests_normalized != expected_digests:
        mismatches.append("pinned_digests_table_mismatch")

    # Section 3: schema readiness.
    sec3 = _extract_markdown_section(
        runbook_text, "## 3. Architectural & schema readiness invariants"
    )
    sr = receipt.get("schema_readiness") or {}
    for schema_name in sr.get("three_collections") or []:
        if f"`{schema_name}`" not in sec3:
            mismatches.append(f"schema_readiness_missing_collection:{schema_name}")
    for role_key in ("migrator_role", "app_reader_role"):
        role_val = sr.get(role_key)
        if not role_val or f"`{role_val}`" not in sec3:
            mismatches.append(f"schema_readiness_missing_role:{role_key}")

    # Section 4: preflight, bounded retry, rollback point, and smoke checks.
    sec4 = _extract_markdown_section(runbook_text, "## 4. Ordered staged upgrade procedure")
    lock_timeout = sr.get("lock_timeout")
    if not lock_timeout or f"lock_timeout = '{lock_timeout}'" not in sec4:
        mismatches.append("lock_timeout_mismatch")

    retry = receipt.get("bounded_retry") or {}
    for key in (
        "max_attempts",
        "initial_delay_seconds",
        "backoff_factor",
        "max_delay_seconds",
        "max_total_wait_seconds",
        "on_exhaustion",
    ):
        val = retry.get(key)
        if f"`{key}`: `{val}`" not in sec4:
            mismatches.append(f"bounded_retry_mismatch:{key}")

    rbp = receipt.get("rollback_point") or {}
    checkpoint_match = re.search(
        r"\*\*Safe rollback checkpoint:\*\*\s*`([^`]+)`\s*\(`([^`]+)`\)",
        sec4,
    )
    if (
        checkpoint_match is None
        or checkpoint_match.group(1) != rbp.get("safe_rollback_release_id")
        or checkpoint_match.group(2) != rbp.get("safe_rollback_release_name")
    ):
        mismatches.append(f"rollback_point_mismatch:{rbp.get('safe_rollback_release_id')}")
    approval_ref = rbp.get("contract_approval_ref_example")
    if not approval_ref or f"`{approval_ref}`" not in sec4:
        mismatches.append(f"rollback_approval_ref_mismatch:{approval_ref}")

    for smoke in receipt.get("smoke_checks") or []:
        sid = str(smoke.get("id", ""))
        if not sid or f"`{sid}`" not in sec4:
            mismatches.append(f"smoke_check_missing_in_runbook:{sid}")

    # Section 5: non-covered cases alignment.
    sec5 = _extract_markdown_section(
        runbook_text, "## 5. Observed outcomes & explicit non-covered cases"
    )
    non_covered = receipt.get("non_covered_cases") or []
    if len(non_covered) != 5:
        mismatches.append("non_covered_cases_count_mismatch")
    for marker in ("M6", "ADR 0003", "UAD_TEST_PG_CONTAINER", "0.9.0", "BOINC"):
        if marker not in sec5 or not any(marker in item for item in non_covered):
            mismatches.append(f"non_covered_marker_mismatch:{marker}")

    # Relative links inside ROOT.
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", runbook_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (RUNBOOK_PATH.parent / target.split("#", 1)[0]).resolve()
        if not resolved.exists() or not str(resolved).startswith(str(root)):
            mismatches.append(f"broken_relative_link:{target}")

    return mismatches


# --- 1. ST01 deliverables, evidence format & disposition distinction ----------


def test_st01_deliverables_and_runbook_evidence_format() -> None:
    assert RUNBOOK_PATH.is_file(), RUNBOOK_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert PARENT_T01_PATH.is_file(), PARENT_T01_PATH
    assert OBSERVATION_SCHEMA_PATH.is_file(), OBSERVATION_SCHEMA_PATH
    assert not (ROOT / "db").exists()

    assert "#1501" in RUNBOOK
    assert "UAD-E20-WP09-T01 (#1476)" in RUNBOOK
    assert "tests/fixtures/release/e20-wp09/receipt.json" in RUNBOOK
    assert RECEIPT["work_item"] == "UAD-E20-WP09-T01"
    assert "UAD-E20-WP09-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert (ROOT / "prompts" / "roles" / "RELEASE_MANAGER.md").is_file()
    assert RECEIPT["evidence_mode"] == "disposable_synthetic_only"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False

    # Section 1 explicitly distinguishes observed_pass from expected_fail_blocked,
    # not_run, and not_supported, and forbids inferring pass from silence.
    sec1 = _extract_markdown_section(
        RUNBOOK, "## 1. Evidence disposition states and decision rule"
    )
    rows = _parse_markdown_table(sec1, "| Disposition | Meaning | Runbook decision effect |")
    dispositions = {_strip_ticks(row[0]): (row[1], row[2]) for row in rows}
    assert set(dispositions) == set(DISPOSITION_STATES)
    assert "A pass is never inferred from silence or omission" in sec1
    assert "any `not_run` positive control blocks the receipt" in dispositions["not_run"][1]
    assert "undocumented `not_supported` blocks the receipt" in dispositions["not_supported"][1]


# --- 2. Independent runbook vs receipt comparison & drift controls ----------


def test_independent_runbook_and_receipt_comparison_matches_and_detects_drift() -> None:
    assert compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT) == []


@pytest.mark.parametrize(
    ("expected_mismatch", "mutator"),
    [
        (
            "operational_approval_granted_must_be_false",
            lambda r: r.__setitem__("operational_approval_granted", True),
        ),
        (
            "implicit_deploy_allowed_must_be_false",
            lambda r: r.__setitem__("implicit_deploy_allowed", True),
        ),
        (
            "overall_decision_mismatch",
            lambda r: r.__setitem__("overall_decision", "approved_for_live_rollout"),
        ),
        (
            "owner_mismatch",
            lambda r: r.__setitem__("owner", "UNVERIFIED_OWNER"),
        ),
        (
            "source_commit_sha_mismatch",
            lambda r: r["source"].__setitem__("commit_sha", "0" * 40),
        ),
        (
            "version_transition_schema_mismatch:0002_display_name_expand",
            lambda r: r["version_transition"]["intermediate_expand"].__setitem__(
                "schema_release", "0099_unknown"
            ),
        ),
        (
            "version_transition_readers_mismatch:0003_drop_label_contract",
            lambda r: r["version_transition"]["after"].__setitem__("db_readers", [1, 2]),
        ),
        (
            "pinned_digests_table_mismatch",
            lambda r: r["input_digests"].__setitem__(
                "schemas/observations/v1.json", "sha256:" + ("ab" * 32)
            ),
        ),
        (
            "repo_release_checksum_mismatch:0003_drop_label_contract",
            lambda r: r["artifact_hashes"].__setitem__(
                "release_0003_drop_label_contract", "sha256:" + ("cd" * 32)
            ),
        ),
        (
            "bounded_retry_mismatch:max_attempts",
            lambda r: r["bounded_retry"].__setitem__("max_attempts", 99),
        ),
        (
            "rollback_point_mismatch:0001",
            lambda r: r["rollback_point"].__setitem__("safe_rollback_release_id", "0001"),
        ),
        (
            "smoke_check_missing_in_runbook:smoke-unknown-example",
            lambda r: r["smoke_checks"].append(
                {
                    "id": "smoke-unknown-example",
                    "description": "synthetic drift check",
                    "expected_outcome": "pass",
                    "actual_outcome": "pass",
                }
            ),
        ),
        (
            "non_covered_cases_count_mismatch",
            lambda r: r.__setitem__("non_covered_cases", r["non_covered_cases"][:-1]),
        ),
    ],
)
def test_independent_comparison_rejects_runbook_receipt_drift(
    expected_mismatch: str, mutator: Any
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = compare_runbook_with_receipt(RUNBOOK, drifted, root=ROOT)
    assert expected_mismatch in mismatches, mismatches


# --- 3. Every fixture case in receipt["checks"] and receipt["smoke_checks"] -


@pytest.mark.parametrize(
    "case",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_every_receipt_check_case_satisfies_disposition_and_non_mutation(
    case: dict[str, Any],
) -> None:
    assert case["expected_disposition"] in DISPOSITION_STATES
    assert case["actual_disposition"] in DISPOSITION_STATES
    assert case["expected_disposition"] == case["actual_disposition"]
    assert case["expected_outcome"] == case["actual_outcome"]
    assert case["state_mutated"] is False

    kind = case["kind"]
    if kind == "positive":
        assert case["actual_disposition"] == "observed_pass"
    elif kind == "negative_control":
        assert case["actual_disposition"] == "expected_fail_blocked"
        assert case["failure_reason"]
    elif kind == "out_of_scope":
        assert case["actual_disposition"] == "not_supported"
    elif kind == "deferred_infra":
        assert case["actual_disposition"] == "not_run"
    else:
        pytest.fail(f"Unexpected check kind {kind!r} in {case['id']}")


@pytest.mark.parametrize(
    "smoke",
    RECEIPT["smoke_checks"],
    ids=lambda s: s["id"],
)
def test_every_smoke_check_passes_and_matches_offline_contracts(smoke: dict[str, Any]) -> None:
    assert smoke["expected_outcome"] == "pass"
    assert smoke["actual_outcome"] == "pass"

    sid = smoke["id"]
    if sid == "smoke-schema-readers":
        releases, readers = T01.migrate_mod.load(T01.SYNTHETIC_RELEASES_PATH)
        r1, r2, r3 = releases
        step_up_0002 = T01.migrate_mod.Step(r2, "up")
        sql_0002 = T01.migrate_mod.render_step(step_up_0002, readers, releases, approved=False)
        assert "SET LOCAL ROLE uad_app_reader;" in sql_0002
        assert "reader_1_ok" in sql_0002 and "reader_2_ok" in sql_0002
        step_up_0003 = T01.migrate_mod.Step(r3, "up")
        sql_0003 = T01.migrate_mod.render_step(step_up_0003, readers, releases, approved=True)
        assert "reader_2_ok" in sql_0003 and "reader_1_ok" not in sql_0003
        assert len({r1.id, r2.id, r3.id}) == 3
    elif sid == "smoke-api-compat":
        assert T01.compat_mod.negotiate("1.0.0")["status"] == "ok"
        assert T01.compat_mod.negotiate("1.1.0")["status"] == "ok"
        assert T01.compat_mod.negotiate("0.9.0")["status"] == "sunset"
        assert T01.compat_mod.negotiate("9.9.9")["status"] == "unknown"
    elif sid == "smoke-envelope-lineage":
        schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
        sample = {
            "source_id": "00000000-0000-4000-8000-000000000011",
            "source_record_id": "synthetic-st01-smoke-example-01",
            "device_id": "00000000-0000-4000-8000-000000000012",
            "observation_id": "00000000-0000-4000-8000-000000000013",
            "observed_at": "2026-12-07T00:00:00Z",
            "ingested_at": "2026-12-07T00:00:01Z",
            "collector_version": "1.1.0",
            "schema_version": "1.0.0",
            "raw_value": {"label": "synthetic-example-node", "compute_opt_in": False},
            "normalized_value": {"display_name": "synthetic-example-node", "compute_opt_in": False},
            "catalog_id": None,
            "match_confidence": None,
        }
        assert set(schema["required"]) <= sample.keys()
        assert sample["catalog_id"] is None and sample["match_confidence"] is None
    elif sid == "smoke-passive-only":
        assert RECEIPT["schema_readiness"]["passive_discovery_only"] is True
        assert RECEIPT["schema_readiness"]["compute_requires_separate_opt_in"] is True
    else:
        pytest.fail(f"Unexpected smoke check id {sid!r}")


def test_not_run_and_not_supported_cases_are_distinct_from_observed_pass() -> None:
    by_id = {c["id"]: c for c in RECEIPT["checks"]}
    assert by_id["live-prod-cluster-upgrade"]["kind"] == "out_of_scope"
    assert by_id["live-prod-cluster-upgrade"]["actual_disposition"] == "not_supported"
    assert by_id["live-postgres-execution"]["kind"] == "deferred_infra"
    assert by_id["live-postgres-execution"]["actual_disposition"] == "not_run"

    # Coercing either deferred_infra or out_of_scope into observed_pass is rejected.
    coerced_not_run = copy.deepcopy(RECEIPT)
    for chk in coerced_not_run["checks"]:
        if chk["id"] == "live-postgres-execution":
            chk["actual_disposition"] = "observed_pass"
    res_nr = _evaluate_offline(coerced_not_run, RUNBOOK)
    assert res_nr["decision"] == "rejected"
    assert "deferred_infra_unexpected_disposition:live-postgres-execution" in res_nr["violations"]

    coerced_not_supported = copy.deepcopy(RECEIPT)
    for chk in coerced_not_supported["checks"]:
        if chk["id"] == "live-prod-cluster-upgrade":
            chk["actual_disposition"] = "observed_pass"
    res_ns = _evaluate_offline(coerced_not_supported, RUNBOOK)
    assert res_ns["decision"] == "rejected"
    assert "out_of_scope_unexpected_disposition:live-prod-cluster-upgrade" in res_ns["violations"]


# --- 4. Parent T01 evaluator, negative controls, unknown & rejected cases ----


def test_parent_t01_evaluator_verifies_receipt_offline_without_operational_approval() -> None:
    result = _evaluate_offline(copy.deepcopy(RECEIPT), RUNBOOK)
    assert result == {
        "decision": "disposable_synthetic_runbook_verified_no_operational_approval",
        "violations": [],
        "operational_approval_granted": False,
    }


@pytest.mark.parametrize(
    ("expected_violation", "mutator"),
    [
        (
            "operational_approval_not_permitted",
            lambda r: r.__setitem__("operational_approval_granted", True),
        ),
        (
            "implicit_deploy_not_permitted",
            lambda r: r.__setitem__("implicit_deploy_allowed", True),
        ),
        (
            "invalid_evidence_mode",
            lambda r: r.__setitem__("evidence_mode", "production_live"),
        ),
        (
            "missing_or_invalid_owner",
            lambda r: r.__setitem__("owner", "UNKNOWN_OWNER"),
        ),
        (
            "invalid_source_commit_sha",
            lambda r: r["source"].__setitem__("commit_sha", "not-a-sha"),
        ),
        (
            "missing_input_digest:schemas/observations/v1.json",
            lambda r: r["input_digests"].pop("schemas/observations/v1.json"),
        ),
        (
            "digest_mismatch:services/api/versions/compat/versions_compat.py",
            lambda r: r["input_digests"].__setitem__(
                "services/api/versions/compat/versions_compat.py", "sha256:" + ("ef" * 32)
            ),
        ),
        (
            "release_checksum_mismatch:0002_display_name_expand",
            lambda r: r["artifact_hashes"].__setitem__(
                "release_0002_display_name_expand", "sha256:" + ("01" * 32)
            ),
        ),
        (
            "invalid_before_transition",
            lambda r: r["version_transition"]["before"].__setitem__("db_readers", [1, 2]),
        ),
        (
            "invalid_intermediate_transition",
            lambda r: r["version_transition"]["intermediate_expand"].__setitem__(
                "db_readers", [2]
            ),
        ),
        (
            "invalid_after_transition",
            lambda r: r["version_transition"]["after"].__setitem__("db_readers", [1, 2]),
        ),
        (
            "invalid_three_collections",
            lambda r: r["schema_readiness"].__setitem__(
                "three_collections", ["user_data", "hardware_catalog"]
            ),
        ),
        (
            "unit_records_outside_user_data",
            lambda r: r["schema_readiness"].__setitem__("unit_records_schema", "hardware_catalog"),
        ),
        (
            "schema_readiness_flag_false:passive_discovery_only",
            lambda r: r["schema_readiness"].__setitem__("passive_discovery_only", False),
        ),
        (
            "schema_readiness_flag_false:compute_requires_separate_opt_in",
            lambda r: r["schema_readiness"].__setitem__(
                "compute_requires_separate_opt_in", False
            ),
        ),
        (
            "invalid_role_separation",
            lambda r: r["schema_readiness"].__setitem__("app_reader_role", "uad_migrator"),
        ),
        (
            "preflight_incomplete:verify_dry_run_rollback",
            lambda r: r["preflight"].__setitem__("verify_dry_run_rollback", False),
        ),
        (
            "invalid_bounded_retry_policy",
            lambda r: r["bounded_retry"].__setitem__(
                "on_exhaustion", "retry_forever"
            ),
        ),
        (
            "invalid_rollback_checkpoint",
            lambda r: r["rollback_point"].__setitem__("safe_rollback_release_id", "0001"),
        ),
        (
            "invalid_contract_release_id",
            lambda r: r["rollback_point"].__setitem__("contract_release_id", "0002"),
        ),
        (
            "smoke_check_failed:smoke-passive-only",
            lambda r: r["smoke_checks"][3].__setitem__("actual_outcome", "fail"),
        ),
        (
            "missing_non_covered_cases",
            lambda r: r.__setitem__("non_covered_cases", []),
        ),
        (
            "unexpected_state_mutation:pos-n-minus-1-to-n-ordered-upgrade",
            lambda r: r["checks"][0].__setitem__("state_mutated", True),
        ),
        (
            "outcome_mismatch:pos-partial-rollout-window",
            lambda r: r["checks"][1].__setitem__("actual_outcome", "unexpected_outcome"),
        ),
        (
            "unknown_disposition:pos-n-minus-1-to-n-ordered-upgrade",
            lambda r: r["checks"][0].__setitem__("actual_disposition", "unknown"),
        ),
        (
            "positive_not_observed_pass:pos-rollback-to-safe-point",
            lambda r: r["checks"][2].__setitem__("actual_disposition", "not_run"),
        ),
        (
            "negative_control_failed:neg-contract-during-partial-rollout",
            lambda r: r["checks"][5].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "negative_control_failed:neg-digest-mismatch",
            lambda r: r["checks"][6].__setitem__("failure_reason", ""),
        ),
        (
            "missing_negative_control:neg-retry-budget-exhausted",
            lambda r: r.__setitem__(
                "checks",
                [c for c in r["checks"] if c["id"] != "neg-retry-budget-exhausted"],
            ),
        ),
        (
            "not_supported_undocumented:undocumented-capability-example",
            lambda r: r["checks"].append(
                {
                    "id": "undocumented-capability-example",
                    "kind": "positive",
                    "expected_disposition": "not_supported",
                    "actual_disposition": "not_supported",
                    "expected_outcome": "skipped",
                    "actual_outcome": "skipped",
                    "state_mutated": False,
                }
            ),
        ),
    ],
)
def test_parent_t01_evaluator_rejects_negative_unknown_and_tampered_receipts(
    expected_violation: str, mutator: Any
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    result = _evaluate_offline(tampered, RUNBOOK)
    assert result["decision"] == "rejected"
    assert result["operational_approval_granted"] is False
    assert expected_violation in result["violations"], result["violations"]


def test_parent_t01_evaluator_rejects_non_dict_and_missing_runbook_policy_tokens() -> None:
    non_dict = _evaluate_offline(["not-a-receipt"], RUNBOOK)
    assert non_dict == {
        "decision": "rejected",
        "violations": ["invalid_receipt"],
        "operational_approval_granted": False,
    }

    scrubbed_runbook = RUNBOOK.replace("observed_pass", "redacted_token")
    res_runbook = _evaluate_offline(copy.deepcopy(RECEIPT), scrubbed_runbook)
    assert res_runbook["decision"] == "rejected"
    assert "runbook_missing:observed_pass" in res_runbook["violations"]


# --- 5. Stale client window, bounded retry & migration gate enforcement -----


@pytest.mark.parametrize(
    ("client_version", "rollout_stage", "expected_supported", "expected_reason"),
    [
        ("1.0.0", "partial_rollout", True, "WITHIN_EXPAND_WINDOW"),
        ("1.1.0", "partial_rollout", True, "WITHIN_EXPAND_WINDOW"),
        ("0.9.0", "partial_rollout", False, "STALE_CLIENT_OUTSIDE_WINDOW"),
        ("0.8.0", "partial_rollout", False, "UNKNOWN_VERSION_REJECTED"),
        ("9.9.9", "partial_rollout", False, "UNKNOWN_VERSION_REJECTED"),
        ("1.1.0", "post_contract", True, "CURRENT_N_SUPPORTED"),
        ("1.0.0", "post_contract", False, "STALE_CLIENT_OUTSIDE_WINDOW"),
        ("0.9.0", "post_contract", False, "STALE_CLIENT_OUTSIDE_WINDOW"),
        ("9.9.9", "post_contract", False, "UNKNOWN_VERSION_REJECTED"),
        ("1.1.0", "unknown_stage", False, "UNSUPPORTED_ROLLOUT_STAGE"),
    ],
)
def test_client_support_window_and_unknown_rejection_matrix(
    client_version: str,
    rollout_stage: str,
    expected_supported: bool,
    expected_reason: str,
) -> None:
    res = T01.evaluate_client_support(client_version, rollout_stage)
    assert res["supported"] is expected_supported
    assert res["reason"] == expected_reason


def test_bounded_retry_exhaustion_and_migration_drift_gates() -> None:
    policy = RECEIPT["bounded_retry"]
    immediate = T01.execute_bounded_retry(["ok"], policy)
    assert immediate == {"status": "ok", "reason": None, "attempts": 1, "total_wait_seconds": 0}

    exhausted = T01.execute_bounded_retry(
        ["transient_error", "transient_error", "transient_error"], policy
    )
    assert exhausted == {
        "status": "aborted_and_rolled_back",
        "reason": "RETRY_BUDGET_EXHAUSTED",
        "attempts": 3,
        "total_wait_seconds": 6,
    }

    # Ledger checksum drift triggers DriftError (forward repair required).
    releases, _ = T01.migrate_mod.load(T01.SYNTHETIC_RELEASES_PATH)
    r1 = releases[0]
    with pytest.raises(T01.migrate_mod.DriftError, match="forward-repair"):
        T01.migrate_mod.plan_upgrade(
            releases,
            [(r1.id, "0" * 64)],
            active_readers={1},
        )


def test_st01_artifacts_are_synthetic_only_without_credentials() -> None:
    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["dry_run_id"]
    assert "disposable" in RECEIPT["environment"]
