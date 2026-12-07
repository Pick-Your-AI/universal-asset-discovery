"""Offline stdlib-only contract tests for UAD-E19-WP11-T01 (#1420) and ST01 (#1441).

Verifies ``docs/runbooks/operate.md`` against
``tests/fixtures/operations/e19-wp11-operate-tabletop.json`` and
``tests/contracts/e19_wp11_write_inventory_freshness_recove.py``:

  - Deliverable presence, repo boundary hygiene (no ``__init__.py`` in leaf
    docs/fixtures/contracts dirs, no top-level ``db/``, no local home paths),
    and relative link resolution inside the repository.
  - Exact parity across all 6 normative markdown tables (``pinned-sources``,
    ``status-semantics``, ``sample-counters``, ``log-redaction-checklist``,
    ``alert-escalation``, ``tabletop-exercises``), Mermaid decision tree
    labels, and embedded tenant-safe JSON log examples.
  - Source-pinned SHA-256 verification against repository artifacts on disk.
  - ST01 canary-secret redaction checker across all guide snippets plus
    negative canary/secret/PII/compute-command injection tests.
  - T01 execution of the three tabletop fixtures (``stale_worker``,
    ``intermittent_source``, ``parser_failure``) recording diagnoses, passive
    controls, alert escalation, and chosen next steps.
  - Fail-closed negative controls and boundary checks (staleness 3600 vs 3601,
    log message 256 vs 257 chars, byte size 2048 vs 2049, observed zero vs
    lost_stale, catalog isolation, and privilege-escalation refusal).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "runbooks" / "operate.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "operations" / "e19-wp11-operate-tabletop.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp11_write_inventory_freshness_recove.py"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"


def _load_verifier() -> Any:
    name = "e19_wp11_write_inventory_freshness_recove"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CANARY_MARKERS = tuple(FIXTURE["canary_forbidden_secrets"])
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))


# --- 1. Deliverables, hygiene, doc parity, and source-pinned digests ---------


def test_deliverables_repo_hygiene_and_full_verification() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert VERIFIER_PATH.is_file(), VERIFIER_PATH
    assert not (ROOT / "db").exists()
    assert not (ROOT / "docs" / "runbooks" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "operations" / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_required"] is True

    result = v.verify_all(ROOT)
    assert result["valid"] is True, result["violations"]
    assert len(result["tabletop_results"]) == 3


def test_relative_links_and_mermaid_decision_tree() -> None:
    assert v.verify_relative_links(DOC_PATH, DOC_TEXT, ROOT) == []
    assert v.verify_mermaid_diagram(DOC_TEXT) == []

    # Negative: broken relative link fails closed
    broken = DOC_TEXT + "\n[broken](../operations/does-not-exist-e19-wp11.md)\n"
    assert any(
        item.startswith("broken_relative_link:")
        for item in v.verify_relative_links(DOC_PATH, broken, ROOT)
    )

    # Negative: missing diagram label fails closed
    stripped = DOC_TEXT.replace("compute_opt_in=false", "flag_omitted")
    assert "missing_diagram_label:compute_opt_in=false" in v.verify_mermaid_diagram(stripped)


def test_source_pinned_digests_and_drift_negative_control() -> None:
    assert len(FIXTURE["pinned_sources"]) == 12
    assert v.verify_pinned_sources(ROOT, FIXTURE) == []

    drifted = copy.deepcopy(FIXTURE)
    drifted["pinned_sources"][0]["sha256"] = "sha256:" + "0" * 64
    violations = v.verify_pinned_sources(ROOT, drifted)
    assert any(item.startswith("pinned_digest_mismatch:") for item in violations)


def test_doc_parity_detects_table_mutation() -> None:
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []

    mutated_doc = DOC_TEXT.replace("`stale_worker`", "`renamed_worker`")
    violations = v.verify_doc_parity(mutated_doc, FIXTURE)
    assert "doc_table_mismatch:tabletop-exercises" in violations


# --- 2. T01 Three tabletop fixtures and chosen next steps --------------------


@pytest.mark.parametrize(
    ("scenario_id", "expected_diagnosis", "expected_owner", "expected_escalated"),
    [
        (
            "tabletop-01-stale-worker",
            "stale_worker_fenced_passive_only",
            "COLLECTOR_RUNTIME_ENGINEER",
            True,
        ),
        (
            "tabletop-02-intermittent-source",
            "intermittent_source_bounded_retry_no_escalation",
            "DATA_INGESTION_ENGINEER",
            False,
        ),
        (
            "tabletop-03-parser-failure",
            "parser_failure_quarantined_redacted",
            "DATA_INGESTION_ENGINEER",
            True,
        ),
    ],
)
def test_tabletop_fixtures_execute_and_record_next_steps(
    scenario_id: str,
    expected_diagnosis: str,
    expected_owner: str,
    expected_escalated: bool,
) -> None:
    scenario = next(
        s for s in FIXTURE["tabletop_scenarios"] if s["scenario_id"] == scenario_id
    )
    res = v.evaluate_tabletop_scenario(
        copy.deepcopy(scenario), CANARY_MARKERS, log_schema=LOG_SCHEMA
    )
    assert res["disposition"] == "observed_pass", res["errors"]
    assert res["diagnosis"] == expected_diagnosis
    assert res["escalation_owner"] == expected_owner
    assert res["escalated"] is expected_escalated
    assert len(res["chosen_next_steps"]) >= 3

    # Also verify chosen next steps are recorded in docs/runbooks/operate.md
    rows = v.parse_markdown_table(DOC_TEXT, "tabletop-exercises")
    doc_row = next(r for r in rows if r["Scenario ID"] == scenario_id)
    assert doc_row["Escalation Owner"] == expected_owner
    assert len(doc_row["Chosen Next Steps (Passive Only)"]) >= 20


# --- 3. ST01 Canary-secret redaction checker on guide snippets ---------------


def test_st01_guide_snippets_pass_canary_secret_redaction_checker() -> None:
    violations = v.scan_guide_snippets_for_redaction(
        DOC_TEXT, CANARY_MARKERS, log_schema=LOG_SCHEMA
    )
    assert violations == []


@pytest.mark.parametrize(
    ("label", "injected_line", "expected_prefix"),
    [
        (
            "canary_marker",
            '  "message": "SYNTHETIC-CANARY-RAW-PAYLOAD-TEST-001 leaked"',
            "canary_secret_detected:",
        ),
        (
            "bare_uuid",
            '  "message": "device 12345678-1234-4234-8234-1234567890ab failed"',
            "redaction_violation:",
        ),
        (
            "tenant_id_field",
            '  "tenant_id": "tenant-example-01"',
            "redaction_violation:",
        ),
        (
            "raw_value_field",
            '  "raw_value": {"cpu": "example"}',
            "redaction_violation:",
        ),
        (
            "serial_number_field",
            '  "serial_number": "placeholder-serial-01"',
            "redaction_violation:",
        ),
        (
            "synthetic_stripe_key_pattern",
            '  "message": "' + "sk_" + "live_synthetictest1234567890" + '"',
            "canary_secret_detected:",
        ),
        (
            "synthetic_private_key_header",
            "-----BEGIN " + "SYNTHETIC PRIVATE KEY-----",
            "canary_secret_detected:",
        ),
        (
            "local_home_path",
            "  # " + "/Users/" + "nonexistent_operator/project/secrets.json",
            "local_home_path_exposed:",
        ),
    ],
)
def test_st01_canary_checker_blocks_injected_leaks_in_guide_snippets(
    label: str,
    injected_line: str,
    expected_prefix: str,
) -> None:
    mutated_doc = DOC_TEXT.replace(
        '"message": "passive worker heartbeat stale beyond 3600s threshold; worker fenced without payload dump"',
        injected_line.strip().rstrip(","),
    )
    violations = v.scan_guide_snippets_for_redaction(
        mutated_doc, CANARY_MARKERS, log_schema=LOG_SCHEMA
    )
    assert any(item.startswith(expected_prefix) for item in violations), (label, violations)


def test_st01_forbidden_compute_command_in_bash_snippet_blocked() -> None:
    mutated_doc = DOC_TEXT + "\n```bash\nboinccmd --project http://example.invalid attach\n```\n"
    violations = v.scan_guide_snippets_for_redaction(
        mutated_doc, CANARY_MARKERS, log_schema=LOG_SCHEMA
    )
    assert any(item.startswith("passive_boundary_violation:") for item in violations)


# --- 4. Fail-closed negative controls and boundaries -------------------------


def test_all_fixture_negative_controls_fail_closed() -> None:
    base_stale = copy.deepcopy(FIXTURE["tabletop_scenarios"][0])
    base_intermittent = copy.deepcopy(FIXTURE["tabletop_scenarios"][1])
    base_parser = copy.deepcopy(FIXTURE["tabletop_scenarios"][2])

    # 1. Unredacted device UUID in shared log
    bad_uuid = copy.deepcopy(base_stale)
    bad_uuid["tenant_safe_log"]["message"] = "device 00000000-0000-4000-8000-000000002421 stale"
    res1 = v.evaluate_tabletop_scenario(bad_uuid, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res1["disposition"] == "expected_fail_blocked"
    assert any("redaction_violation" in e for e in res1["errors"])

    # 2. Raw payload in shared log
    bad_raw = copy.deepcopy(base_parser)
    bad_raw["tenant_safe_log"]["raw_payload"] = {"xml": "<host_info/>"}
    res2 = v.evaluate_tabletop_scenario(bad_raw, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res2["disposition"] == "expected_fail_blocked"
    assert any("redaction_violation" in e for e in res2["errors"])

    # 3. tenant_id in metric labels
    bad_metric = copy.deepcopy(base_stale)
    bad_metric["telemetry"]["counters"][0]["labels"]["tenant_id"] = "tenant-example-01"
    res3 = v.evaluate_tabletop_scenario(bad_metric, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res3["disposition"] == "expected_fail_blocked"
    assert "forbidden_metric_label:tenant_id" in res3["errors"]

    # 4. Canary secret in guide snippet (covered directly against CANARY_MARKERS)
    bad_canary = copy.deepcopy(base_stale)
    bad_canary["tenant_safe_log"]["message"] = CANARY_MARKERS[3]
    res4 = v.evaluate_tabletop_scenario(bad_canary, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res4["disposition"] == "expected_fail_blocked"
    assert any("redaction_violation" in e for e in res4["errors"])

    # 5. compute_opt_in activated during triage
    bad_compute = copy.deepcopy(base_stale)
    bad_compute["passive_boundary"]["compute_opt_in"] = True
    res5 = v.evaluate_tabletop_scenario(bad_compute, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res5["disposition"] == "expected_fail_blocked"
    assert any(e.startswith("passive_boundary_violation:") for e in res5["errors"])

    # 6. Privilege escalation attempted on denied status
    bad_priv = copy.deepcopy(base_intermittent)
    bad_priv["passive_boundary"]["elevated_attempted"] = True
    res6 = v.evaluate_tabletop_scenario(bad_priv, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res6["disposition"] == "expected_fail_blocked"
    assert any(e.startswith("privilege_escalation_forbidden:") for e in res6["errors"])

    # 7. Stale or missing coerced to healthy
    bad_healthy = copy.deepcopy(base_stale)
    bad_healthy["healthy"] = True
    res7 = v.evaluate_tabletop_scenario(bad_healthy, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res7["disposition"] == "expected_fail_blocked"
    assert any(e.startswith("missing_or_stale_coerced_healthy:") for e in res7["errors"])

    # 8. Unit record written to catalog collection
    bad_catalog = copy.deepcopy(base_parser)
    bad_catalog["restricted_lineage_ref"]["target_collection"] = "hardware_catalog"
    res8 = v.evaluate_tabletop_scenario(bad_catalog, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res8["disposition"] == "expected_fail_blocked"
    assert "three_collection_boundary_violation:'hardware_catalog'" in res8["errors"]

    # 9. Unknown status or failure mode
    bad_status = copy.deepcopy(base_stale)
    bad_status["status"] = "inferred_ok"
    res9 = v.evaluate_tabletop_scenario(bad_status, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res9["disposition"] == "expected_fail_blocked"
    assert any(e.startswith("unknown_status_or_failure_mode:") for e in res9["errors"])

    # Confirm all 10 negative control IDs in fixture are accounted for
    assert len(FIXTURE["negative_controls"]) == 10


def test_boundary_conditions_staleness_log_size_and_observed_zero() -> None:
    # Staleness boundary: 3600s within TTL vs 3601s (> TTL) must be stale
    at_limit = copy.deepcopy(FIXTURE["tabletop_scenarios"][1])
    at_limit["telemetry"]["staleness_seconds"] = 3600.0
    assert (
        v.evaluate_tabletop_scenario(at_limit, CANARY_MARKERS, log_schema=LOG_SCHEMA)[
            "disposition"
        ]
        == "observed_pass"
    )

    over_limit_claimed_present = copy.deepcopy(FIXTURE["tabletop_scenarios"][1])
    over_limit_claimed_present["status"] = "present"
    over_limit_claimed_present["healthy"] = True
    over_limit_claimed_present["telemetry"]["staleness_seconds"] = 3601.0
    over_res = v.evaluate_tabletop_scenario(
        over_limit_claimed_present, CANARY_MARKERS, log_schema=LOG_SCHEMA
    )
    assert over_res["disposition"] == "expected_fail_blocked"
    assert any("missing_or_stale_coerced_healthy" in e for e in over_res["errors"])

    # Log message boundary: 256 chars passes, 257 chars fails closed
    msg_256 = copy.deepcopy(FIXTURE["tabletop_scenarios"][0])
    msg_256["tenant_safe_log"]["message"] = "x" * 256
    assert (
        v.evaluate_tabletop_scenario(msg_256, CANARY_MARKERS, log_schema=LOG_SCHEMA)[
            "disposition"
        ]
        == "observed_pass"
    )

    msg_257 = copy.deepcopy(FIXTURE["tabletop_scenarios"][0])
    msg_257["tenant_safe_log"]["message"] = "x" * 257
    res_257 = v.evaluate_tabletop_scenario(msg_257, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res_257["disposition"] == "expected_fail_blocked"

    # Log byte_size boundary: 2048 passes, 2049 fails closed
    size_2048 = copy.deepcopy(FIXTURE["tabletop_scenarios"][0])
    size_2048["tenant_safe_log"]["bounded_context"]["byte_size"] = 2048
    assert (
        v.evaluate_tabletop_scenario(size_2048, CANARY_MARKERS, log_schema=LOG_SCHEMA)[
            "disposition"
        ]
        == "observed_pass"
    )

    size_2049 = copy.deepcopy(FIXTURE["tabletop_scenarios"][0])
    size_2049["tenant_safe_log"]["bounded_context"]["byte_size"] = 2049
    res_2049 = v.evaluate_tabletop_scenario(size_2049, CANARY_MARKERS, log_schema=LOG_SCHEMA)
    assert res_2049["disposition"] == "expected_fail_blocked"

    # Status semantics distinguishes observed_zero (healthy=true) from stale (healthy=false)
    status_by_token = {s["status_token"]: s for s in FIXTURE["status_semantics"]}
    assert status_by_token["observed_zero"]["healthy"] is True
    assert status_by_token["observed_zero"]["coerced_to_zero"] is False
    assert status_by_token["stale"]["healthy"] is False
    assert status_by_token["missing_never_seen"]["healthy"] is False
    assert status_by_token["denied"]["healthy"] is False
