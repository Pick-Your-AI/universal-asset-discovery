"""Offline stdlib-only contract tests for UAD-E18-WP23-T01 (#1409) & ST01 (#1430).

Exercises `tests/contracts/e18_wp23_define_phase_gates_exercise_synt.py` against:
  - `docs/quality/acceptance-checklist.md`
  - `tests/fixtures/quality/e18-wp23-promotion-packets.json`
  - `project/source-matrix.yaml` and `project/platform-matrix.yaml`
  - `schemas/observations/v1.json` and `tests/fixtures/observations/dual-source.json`

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

CHECKLIST_DOC_PATH = ROOT / "docs" / "quality" / "acceptance-checklist.md"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp23_define_phase_gates_exercise_synt.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp23-promotion-packets.json"
SOURCE_MATRIX_PATH = ROOT / "project" / "source-matrix.yaml"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier() -> Any:
    mod_name = "e18_wp23_define_phase_gates_exercise_synt"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
CHECKLIST_TEXT = CHECKLIST_DOC_PATH.read_text(encoding="utf-8")
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE: dict[str, Any] = json.loads(FIXTURE_TEXT)
SOURCE_MATRIX: dict[str, Any] = json.loads(SOURCE_MATRIX_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network or subprocess execution")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(subprocess, "run", _deny)
    monkeypatch.setattr(subprocess, "Popen", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


# ---------------------------------------------------------------------------
# 1. Deliverable verification, doc parity, links, and repository hygiene
# ---------------------------------------------------------------------------


def test_deliverable_verifies_cleanly_end_to_end() -> None:
    assert CHECKLIST_DOC_PATH.is_file()
    assert FIXTURE["work_item"] == "UAD-E18-WP23-T01"
    assert FIXTURE["issue"] == 1409
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP23-T01-ST01"
    assert FIXTURE["subtask_issue"] == 1430
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    result = v.verify_deliverable(ROOT)
    assert result["valid"] is True, result
    assert result["errors"] == []
    assert result["phase_count"] == 4
    assert result["scenario_count"] == 12


def test_checklist_links_resolve_and_hygiene_holds() -> None:
    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", CHECKLIST_TEXT)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    assert len(links) >= 10
    for target in links:
        resolved = (CHECKLIST_DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken markdown link: {target}"
        assert str(resolved).startswith(str(ROOT.resolve())), f"escapes root: {target}"

    for text in (CHECKLIST_TEXT, FIXTURE_TEXT, VERIFIER_PATH.read_text(encoding="utf-8")):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None

    assert not (ROOT / "db").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "docs" / "quality" / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()


def test_doc_parity_and_pinned_digest_mutations_fail_closed() -> None:
    drifted_pin = copy.deepcopy(FIXTURE["pinned_inputs"])
    drifted_pin["docs/quality/strategy.md"] = "sha256:" + "0" * 64
    assert v.verify_pinned_inputs(ROOT, drifted_pin) == [
        "pinned_digest_mismatch:docs/quality/strategy.md"
    ]

    missing_pin = copy.deepcopy(FIXTURE["pinned_inputs"])
    missing_pin["docs/quality/missing-synthetic.md"] = "sha256:" + "0" * 64
    assert "missing_pinned_file:docs/quality/missing-synthetic.md" in v.verify_pinned_inputs(
        ROOT, missing_pin
    )

    swapped_order_doc = CHECKLIST_TEXT.replace("| `PHASE-1` | `1`", "| `PHASE-9` | `1`")
    assert "phase_order_doc_mismatch" in v.verify_doc_parity(
        swapped_order_doc, FIXTURE, SOURCE_MATRIX
    )

    unmapped_src_doc = CHECKLIST_TEXT.replace("`snmp`", "`synthetic-other`")
    assert "unmapped_source_in_checklist:snmp" in v.verify_doc_parity(
        unmapped_src_doc, FIXTURE, SOURCE_MATRIX
    )

    drifted_scenario_doc = CHECKLIST_TEXT.replace("`PKT-01-VALID-PASSIVE-COLLECTION`", "`PKT-99-DRIFTED`")
    assert "scenario_table_doc_fixture_mismatch" in v.verify_doc_parity(
        drifted_scenario_doc, FIXTURE, SOURCE_MATRIX
    )


# ---------------------------------------------------------------------------
# 2. Fixture scenarios (positive, held, negative, ST01 dry-run)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario",
    FIXTURE["scenarios"],
    ids=[s["scenario_id"] for s in FIXTURE["scenarios"]],
)
def test_promotion_packet_scenarios(scenario: dict[str, Any]) -> None:
    mutated = v.apply_scenario_mutation(FIXTURE["valid_passive_packet"], scenario["mutation"])
    result = v.dry_run_promotion_packet(
        mutated,
        ROOT,
        OBS_SCHEMA,
        max_age_days=FIXTURE["max_evidence_age_days"],
    )
    assert result["operational_approval_granted"] is False
    assert result["decision"] == scenario["expected_decision"], result
    assert result["promoted"] is scenario["expected_promoted"], result
    assert result["violations"] == scenario["expected_violations"], result


# ---------------------------------------------------------------------------
# 3. Phase order, exact candidate binding, freshness, and signoff boundaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("age", [0, 30])
def test_evidence_age_boundaries_pass(age: int) -> None:
    pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    pkt["phases"][0]["coverage"]["evidence_age_days"] = age
    res = v.dry_run_promotion_packet(pkt, ROOT, OBS_SCHEMA, max_age_days=30)
    assert res["decision"] == "accepted_synthetic_dry_run"
    assert res["promoted"] is True


@pytest.mark.parametrize("bad_age", [31, -1, True])
def test_stale_or_invalid_evidence_age_rejected(bad_age: Any) -> None:
    pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    pkt["phases"][1]["coverage"]["evidence_age_days"] = bad_age
    res = v.dry_run_promotion_packet(pkt, ROOT, OBS_SCHEMA, max_age_days=30)
    assert res["decision"] == "rejected"
    assert res["promoted"] is False
    assert "stale_or_invalid_evidence:PHASE-2" in res["violations"]


def test_ai_only_signoff_self_approval_and_unknown_role_rejected() -> None:
    ai_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    ai_pkt["phases"][0]["signoff"]["reviewer_kind"] = "ai_advisory"
    res_ai = v.dry_run_promotion_packet(ai_pkt, ROOT, OBS_SCHEMA)
    assert res_ai["decision"] == "rejected"
    assert "ai_only_signoff_rejected:PHASE-1" in res_ai["violations"]

    self_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    self_pkt["phases"][2]["signoff"]["reviewer_id"] = self_pkt["candidate"]["author_id"]
    res_self = v.dry_run_promotion_packet(self_pkt, ROOT, OBS_SCHEMA)
    assert res_self["decision"] == "rejected"
    assert "self_approval_rejected:PHASE-3" in res_self["violations"]

    unknown_role_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    unknown_role_pkt["phases"][3]["signoff"]["owner_role"] = "NONEXISTENT_ROLE"
    res_role = v.dry_run_promotion_packet(unknown_role_pkt, ROOT, OBS_SCHEMA)
    assert res_role["decision"] == "rejected"
    assert "unknown_owner_role:PHASE-4:NONEXISTENT_ROLE" in res_role["violations"]


def test_unsupported_marked_as_pass_and_inferred_parity_rejected() -> None:
    pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    pkt["phases"][3]["unsupported_inputs"][0]["counts_as_pass"] = True
    pkt["phases"][3]["unsupported_inputs"][0]["recorded_status"] = "pass"
    res = v.dry_run_promotion_packet(pkt, ROOT, OBS_SCHEMA)
    assert res["decision"] == "rejected"
    assert (
        "unsupported_marked_as_pass:PHASE-4:macos.sandboxed_arbitrary_tcc_read"
        in res["violations"]
    )

    parity_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    parity_pkt["phases"][3]["coverage"]["inferred_parity_claimed"] = True
    res_parity = v.dry_run_promotion_packet(parity_pkt, ROOT, OBS_SCHEMA)
    assert res_parity["decision"] == "rejected"
    assert "inferred_parity_claimed:PHASE-4" in res_parity["violations"]


def test_not_run_without_reason_or_next_action_holds_with_explicit_violations() -> None:
    pkt = v.apply_scenario_mutation(FIXTURE["valid_passive_packet"], "phase4_not_run")
    pkt["phases"][3]["reason"] = ""
    pkt["phases"][3]["next_action"] = "   "
    res = v.dry_run_promotion_packet(pkt, ROOT, OBS_SCHEMA)
    assert res["decision"] == "held"
    assert res["promoted"] is False
    assert "phase_not_run:PHASE-4" in res["violations"]
    assert "not_run_missing_reason:PHASE-4" in res["violations"]
    assert "not_run_missing_next_action:PHASE-4" in res["violations"]


def test_revision_mismatch_on_version_or_artifact_digest_rejected() -> None:
    pkt_ver = copy.deepcopy(FIXTURE["valid_passive_packet"])
    pkt_ver["phases"][0]["candidate"]["version"] = "0.2.0-drifted"
    res_ver = v.dry_run_promotion_packet(pkt_ver, ROOT, OBS_SCHEMA)
    assert res_ver["decision"] == "rejected"
    assert "revision_binding_mismatch:PHASE-1" in res_ver["violations"]

    pkt_dig = copy.deepcopy(FIXTURE["valid_passive_packet"])
    pkt_dig["phases"][1]["candidate"]["artifact_digest"] = "sha256:" + "f" * 64
    res_dig = v.dry_run_promotion_packet(pkt_dig, ROOT, OBS_SCHEMA)
    assert res_dig["decision"] == "rejected"
    assert "revision_binding_mismatch:PHASE-2" in res_dig["violations"]


# ---------------------------------------------------------------------------
# 4. Three-collection observation envelope and operational approval safety
# ---------------------------------------------------------------------------


def test_invalid_observation_envelope_and_operational_approval_rejected() -> None:
    bad_obs_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    obs = bad_obs_pkt["three_collections_boundary"]["user_data_observations"][0]
    obs["match_confidence"] = 0.99  # forbidden when catalog_id is None
    res_obs = v.dry_run_promotion_packet(bad_obs_pkt, ROOT, OBS_SCHEMA)
    assert res_obs["decision"] == "rejected"
    assert "invalid_observation_envelope:user_data[0].match_confidence" in res_obs["violations"]

    bad_uuid_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    bad_uuid_pkt["three_collections_boundary"]["user_data_observations"][1]["device_id"] = (
        "not-a-uuid"
    )
    res_uuid = v.dry_run_promotion_packet(bad_uuid_pkt, ROOT, OBS_SCHEMA)
    assert res_uuid["decision"] == "rejected"
    assert "invalid_observation_envelope:user_data[1].device_id" in res_uuid["violations"]

    op_pkt = copy.deepcopy(FIXTURE["valid_passive_packet"])
    op_pkt["operational_approval_granted"] = True
    res_op = v.dry_run_promotion_packet(op_pkt, ROOT, OBS_SCHEMA)
    assert res_op["decision"] == "rejected"
    assert "operational_approval_forbidden:packet" in res_op["violations"]
    assert res_op["operational_approval_granted"] is False


def test_platform_matrix_and_source_matrix_alignment() -> None:
    assert len(SOURCE_MATRIX["sources"]) == 8
    assert len(PLATFORM_MATRIX["platforms"]) == 22
    assert set(PLATFORM_MATRIX["statuses"]) >= set(v.UNSUPPORTED_INPUT_STATUSES)
