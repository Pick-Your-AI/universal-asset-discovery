"""Offline ST01 contract tests for nonvisual missingness & provenance (UAD-E18-WP21-T01-ST01, #1428).

Exercises the parent T01 keyboard-navigation & accessibility verifier
(`tests/contracts/e18_wp21_verify_keyboard_navigation_annou.py`) and parent fixture
(`tests/fixtures/uad/e18/e18-wp21-keyboard-navigation-a11y.json`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp21-st01/check_nonvisual_missingness_prov.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Visible vs accessibility-tree (`ax_name`) label comparison across `denied`,
    `stale`, `unknown`, `fresh`, `unsupported`, `unverified`, and `conflicting`
    states.
  - Non-color-only enforcement (`non_color_only=True` + icon/pattern + text)
    and readable ISO-8601 UTC timestamp vs explicit `unknown` label enforcement
    on every rendered inventory row badge, source badge, and fixture badge.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies failing closed on any live network, exec, or sleep call.
  - Fail-closed negative controls for color-only badges, missing/mismatched
    AXTree labels, missing/unparseable timestamps, omitted `unknown`/provenance
    labels, private identifier leakage, broken WCAG DOM nodes, three-collection
    catalog isolation, unapproved execution grades, and ST01 hygiene mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import asdict
from datetime import datetime, timezone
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp21_verify_keyboard_navigation_annou.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "e18" / "e18-wp21-keyboard-navigation-a11y.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp21-st01"
    / "check_nonvisual_missingness_prov.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP21-T01-ST01.md"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_KEY_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp21_st01_parent_verifier"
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
FROZEN_CLOCK_EPOCH: int = int(ST01_FIXTURE["frozen_clock_epoch"])
PRNG_SEED: int = int(ST01_FIXTURE["prng_seed"])
ALT_PRNG_SEED: int = int(ST01_FIXTURE["alternate_prng_seed"])


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _is_strict_utc_iso(value: Any) -> bool:
    """Return True if value is a valid explicit UTC ISO-8601 timestamp string."""
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo == timezone.utc


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate ST01 synthetic, PII-free, passive-discovery, and frozen-clock invariants."""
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
    if not _is_strict_utc_iso(fixture.get("frozen_clock_utc")):
        errors.append("frozen_clock_utc_must_be_utc")
    return errors


def _make_st01_harness(
    *,
    tenant_key: str = "tenant_a",
    membership_key: str = "tenant_a_active",
    scopes: tuple[str, ...] = ("tenant:read", "consent:read", "consent:write"),
) -> Any:
    """Construct a LocalDashboardAccessibilityHarness bound to the ST01 frozen-clock scenario."""
    scenario = ST01_FIXTURE["positive_controls"]["inventory_scenario"]
    return V.LocalDashboardAccessibilityHarness(
        fixture=scenario,
        tenant_id=scenario["tenants"][tenant_key],
        membership=scenario["memberships"][membership_key],
        scopes=scopes,
        execution_grade=ST01_FIXTURE["execution_grade"],
    )


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy failing closed on live network, exec, or sleep calls."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    orig_socket_cls = socket.socket

    def _guarded_socket(*args: Any, **kwargs: Any) -> Any:
        # Only permit AF_UNIX 4-arg fd wrapping used internally by socket.socketpair().
        if (
            len(args) == 4
            and not kwargs
            and args[0] == socket.AF_UNIX
            and isinstance(args[3], int)
        ):
            return orig_socket_cls(*args)
        attempted.append("socket.socket")
        raise AssertionError(f"Offline ST01 test attempted forbidden socket.socket call: {args!r}")

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(orig_socket_cls, "connect", _trap("socket.socket.connect"))
    monkeypatch.setattr(orig_socket_cls, "connect_ex", _trap("socket.socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _trap("socket.getaddrinfo"))
    monkeypatch.setattr(socket, "socket", _guarded_socket)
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

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP21-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP21-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP21"
    assert ST01_FIXTURE["issue"] == 1428
    assert ST01_FIXTURE["parent_issue"] == 1407
    assert ST01_FIXTURE["epic_issue"] == 1385
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert FROZEN_CLOCK_UTC == "2026-01-15T12:00:00Z"
    assert FROZEN_CLOCK_EPOCH == 1768478400
    assert isinstance(PRNG_SEED, int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert ST01_FIXTURE["execution_grade"] in V.ALLOWED_EXECUTION_GRADES
    assert set(ST01_FIXTURE["allowed_execution_grades"]) == set(V.ALLOWED_EXECUTION_GRADES)
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    for path in (ST01_FIXTURE_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert LOCAL_HOME_PATH_RE.search(text) is None, f"local home path in {path.name}"
        for rx in SECRET_KEY_PATTERNS:
            assert rx.search(text) is None, f"secret-like pattern in {path.name}"


# ---------------------------------------------------------------------------
# 2. Positive controls: visible vs AXTree labels, non-color-only, timestamps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"]["badge_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]["badge_cases"]],
)
def test_st01_positive_badge_visible_ax_parity_and_non_color_only(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    res = V.evaluate_nonvisual_badge(case)
    assert res["valid"] is True, res
    assert res["issues"] == []
    assert res["visible_label"] == res["ax_name"]
    assert res["non_color_only"] is True
    assert str(case["icon_or_pattern"]).strip() != ""
    assert str(case["color_token"]).strip() != ""

    kind = case["status_kind"]
    val = case["status_value"]
    if kind == "freshness" and val in {"fresh", "stale"}:
        assert _is_strict_utc_iso(case["observed_at"])
        assert V.ISO_UTC_RE.search(res["visible_label"]) is not None
        assert V.ISO_UTC_RE.search(res["ax_name"]) is not None
    elif kind == "freshness" and val == "unknown":
        assert case["observed_at"] is None
        assert "unknown" in res["visible_label"].lower()
        assert "unknown" in res["ax_name"].lower()
    elif kind == "source_access":
        assert val in res["visible_label"].lower()
        assert val in res["ax_name"].lower()
        if case["observed_at"] is None:
            assert "unknown" in res["visible_label"].lower()
            assert "unknown" in res["ax_name"].lower()
        else:
            assert V.ISO_UTC_RE.search(res["ax_name"]) is not None
    elif kind == "provenance":
        assert val in res["visible_label"].lower()
        assert val in res["ax_name"].lower()

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_rendered_inventory_badges_ax_tree_and_ticked_audit_trace(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    harness = _make_st01_harness()
    assert harness.now_iso == FROZEN_CLOCK_UTC
    assert harness.now_epoch == FROZEN_CLOCK_EPOCH

    start_tick = int(ST01_FIXTURE["logical_tick_start"])
    tick_step = int(ST01_FIXTURE["tick_step"])
    tick_trace: list[dict[str, Any]] = []

    badges = harness.collect_nonvisual_badges()
    # 5 synthetic devices + 5 synthetic sources = 10 rendered badges
    assert len(badges) == 10

    for idx, badge in enumerate(sorted(badges, key=lambda b: str(b["case_id"]))):
        res = V.evaluate_nonvisual_badge(badge)
        assert res["valid"] is True, (badge, res)
        assert badge["non_color_only"] is True
        assert str(badge["icon_or_pattern"]).strip() != ""
        assert badge["visible_label"] == badge["ax_name"]

        if badge["status_value"] in {"fresh", "stale"}:
            assert V.ISO_UTC_RE.search(badge["ax_name"]) is not None
            assert V.ISO_UTC_RE.search(badge["visible_label"]) is not None
        else:
            assert "unknown" in badge["ax_name"].lower()
            assert "unknown" in badge["visible_label"].lower()

        tick_trace.append(
            {
                "logical_tick": start_tick + idx * tick_step,
                "case_id": badge["case_id"],
                "status_kind": badge["status_kind"],
                "status_value": badge["status_value"],
                "observed_at": badge["observed_at"],
                "valid": res["valid"],
            }
        )

    assert [row["logical_tick"] for row in tick_trace] == list(range(len(badges)))

    # Cross-check expected row & source badge classifications against ST01 scenario expectations.
    badge_by_id = {b["case_id"]: b for b in badges}
    scenario = ST01_FIXTURE["positive_controls"]["inventory_scenario"]
    for case_id, exp in scenario["expected_row_badges"].items():
        actual = badge_by_id[case_id]
        assert actual["status_value"] == exp["status_value"]
        assert actual["observed_at"] == exp["observed_at"]
        assert actual["verification_state"] == exp["verification_state"]

    for case_id, exp in scenario["expected_source_badges"].items():
        actual = badge_by_id[case_id]
        assert actual["status_kind"] == exp["status_kind"]
        assert actual["status_value"] == exp["status_value"]
        assert actual["observed_at"] == exp["observed_at"]

    # Compare visible_label and AXTree ax_name across all rendered DOM/AXTree row nodes.
    ax_rows = [n for n in harness.ax_tree() if n["node_id"].startswith("inv-row-")]
    assert len(ax_rows) == 5
    for ax_row in ax_rows:
        assert ax_row["visible_label"] == ax_row["ax_name"]
        assert ax_row["non_color_only"] is True
        V.assert_non_private_a11y_text(ax_row["ax_name"], where=ax_row["node_id"])

    # Roving-row keyboard announcements expose explicit missingness & provenance without private IDs.
    sel = scenario["selection_keys"]
    harness.focus_element(f"inv-row-{sel['device_alpha']}")
    beta_snap = harness.press_key("ArrowDown")["row_snapshot"]
    assert "Conflicting sources" in beta_snap["announcement"]["message"]
    assert "Passive only" in beta_snap["announcement"]["message"]

    delta_snap = harness.press_key("ArrowDown")["row_snapshot"]
    assert "Unobserved" in delta_snap["announcement"]["message"]
    assert "Partial provenance" in delta_snap["announcement"]["message"]

    epsilon_snap = harness.press_key("ArrowDown")["row_snapshot"]
    assert "Offline (stale)" in epsilon_snap["announcement"]["message"]

    gamma_snap = harness.press_key("End")["row_snapshot"]
    assert "Unverified" in gamma_snap["announcement"]["message"]

    # Modal WCAG scan & default WCAG scan both pass with zero workload dispatches.
    harness.focus_element(f"inv-inspect-{sel['device_delta']}")
    open_res = harness.open_modal_from_focused_trigger()
    modal_scan = harness.run_wcag_scan()
    assert modal_scan["automated_status"] == "passed", modal_scan
    close_res = harness.press_key("Escape")
    assert close_res["focus"] == open_res["return_focus_id"]

    full_scan = harness.run_wcag_scan()
    assert full_scan["automated_status"] == "passed", full_scan
    assert full_scan["can_substitute_for_manual_screen_reader"] is False
    assert harness.consent_controller.dispatch_sink.count == 0

    # Double-run canonical sorted JSON + SHA-256 identity.
    rerun_harness = _make_st01_harness()
    rerun_trace = [
        {
            "logical_tick": start_tick + idx * tick_step,
            "case_id": b["case_id"],
            "status_kind": b["status_kind"],
            "status_value": b["status_value"],
            "observed_at": b["observed_at"],
            "valid": V.evaluate_nonvisual_badge(b)["valid"],
        }
        for idx, b in enumerate(
            sorted(rerun_harness.collect_nonvisual_badges(), key=lambda b: str(b["case_id"]))
        )
    ]
    assert _canonical_json(tick_trace) == _canonical_json(rerun_trace)
    assert _sha256_digest(tick_trace) == _sha256_digest(rerun_trace)
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_boundary_announcements_non_color_only_and_parent_verifier_parity(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    for case in ST01_FIXTURE["positive_controls"]["boundary_announcements"]:
        harness = _make_st01_harness()
        harness.announcements.clear()
        harness.refresh_views(
            loading=case["loading"],
            elapsed_ms=case["elapsed_ms"],
            http_status=case["http_status"],
            error_code=case["error_code"],
            force_empty=case.get("force_empty", False),
        )
        boundary = harness.boundary_state
        assert boundary["status"] == case["expected_status"]
        assert boundary["aria_busy"] is case["expected_aria_busy"]
        ann = boundary["announcement"]
        assert ann["aria_live"] == case["expected_politeness"]
        assert ann["role"] == case["expected_role"]
        V.assert_non_private_a11y_text(ann["message"], where=case["case_id"])
        assert harness.consent_doc["a11y"]["non_color_only"] is True
        if harness.announcements:
            assert harness.announcements[-1]["non_color_only"] is True
            assert harness.announcements[-1]["aria_live"] == case["expected_politeness"]

    # Parent verifier verify_nonvisual_missingness_and_provenance remains green.
    parent_verifier = V.KeyboardAccessibilityContractVerifier(
        fixture=PARENT_FIXTURE,
        execution_grade="offline-synthetic",
    )
    parent_nv = parent_verifier.verify_nonvisual_missingness_and_provenance()
    assert parent_nv["positive_passed"] is True
    assert parent_nv["negative_caught"] is True
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Fixed-seed PRNG order independence & canonical SHA-256 determinism
# ---------------------------------------------------------------------------


def test_st01_fixed_seed_prng_order_independence_and_sha256_determinism(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    pos_cases = copy.deepcopy(ST01_FIXTURE["positive_controls"]["badge_cases"])
    neg_cases = copy.deepcopy(ST01_FIXTURE["negative_controls"]["badge_rejections"])

    def _eval_sorted(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results = [V.evaluate_nonvisual_badge(c) for c in cases]
        return sorted(results, key=lambda r: str(r["case_id"]))

    baseline_pos = _eval_sorted(pos_cases)
    baseline_neg = _eval_sorted(neg_cases)

    for seed in (PRNG_SEED, ALT_PRNG_SEED):
        shuffled_pos = copy.deepcopy(pos_cases)
        shuffled_neg = copy.deepcopy(neg_cases)
        random.Random(seed).shuffle(shuffled_pos)
        random.Random(seed).shuffle(shuffled_neg)

        assert _canonical_json(_eval_sorted(shuffled_pos)) == _canonical_json(baseline_pos)
        assert _sha256_digest(_eval_sorted(shuffled_pos)) == _sha256_digest(baseline_pos)
        assert _canonical_json(_eval_sorted(shuffled_neg)) == _canonical_json(baseline_neg)
        assert _sha256_digest(_eval_sorted(shuffled_neg)) == _sha256_digest(baseline_neg)

    # Rendered harness badges are also invariant under PRNG shuffling.
    rendered = _make_st01_harness().collect_nonvisual_badges()
    rendered_baseline = _eval_sorted(rendered)
    rendered_shuffled = copy.deepcopy(rendered)
    random.Random(PRNG_SEED).shuffle(rendered_shuffled)
    assert _canonical_json(_eval_sorted(rendered_shuffled)) == _canonical_json(rendered_baseline)
    assert _sha256_digest(_eval_sorted(rendered_shuffled)) == _sha256_digest(rendered_baseline)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 4. Negative controls: fail-closed missingness, color-only, mismatch, bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["negative_controls"]["badge_rejections"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]["badge_rejections"]],
)
def test_st01_negative_badge_controls_fail_closed(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    res = V.evaluate_nonvisual_badge(case)
    assert res["valid"] is False, (case["case_id"], res)
    for expected_issue in case["expected_issues"]:
        assert expected_issue in res["issues"], (case["case_id"], res["issues"])
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_wcag_local_scan_catches_color_only_and_badge_defects(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    harness = _make_st01_harness()
    broken_nodes = copy.deepcopy(harness.dom_nodes)
    broken_nodes.extend(
        [
            V.DomNode(
                node_id="st01-neg-color-only-node",
                tag="span",
                role="button",
                accessible_name="Stale status indicator",
                visible_label="Stale status indicator",
                non_color_only=False,
            ),
            V.DomNode(
                node_id="st01-neg-generic-ax-name",
                tag="button",
                role="button",
                accessible_name="button",
                visible_label="Inspect",
            ),
        ]
    )
    bad_badges = harness.collect_nonvisual_badges() + [
        case for case in ST01_FIXTURE["negative_controls"]["badge_rejections"][:5]
    ]
    report = V.run_wcag_local_scan(
        dom_nodes=broken_nodes,
        announcements=harness.announcements,
        badges=bad_badges,
        a11y_contract=harness.consent_doc["a11y"],
        modal_open=False,
    )
    assert report["automated_status"] == "failed"
    codes = {viol["code"] for viol in report["violations"]}
    assert {
        "color_only_control",
        "generic_accessible_name",
        "color_only_status",
        "missing_ax_name",
        "visible_ax_label_mismatch",
    } <= codes
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_three_collections_execution_grades_and_hygiene_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    # Valid shared catalog entries pass boundary validation.
    catalog_datasets = ST01_FIXTURE["positive_controls"]["catalog_datasets"]
    for collection in ("hardware_catalog", "software_catalog"):
        for rec in catalog_datasets[collection]:
            V.validate_collection_boundary(collection, rec)

    # Unit-specific identifiers in shared catalogs or unknown collections fail closed.
    for viol in ST01_FIXTURE["negative_controls"]["collection_boundary_violations"]:
        with pytest.raises(V.UnsupportedAccessibilityInputError) as exc_info:
            V.validate_collection_boundary(viol["collection"], viol["record"])
        assert exc_info.value.code == viol["expected_code"]

    # Unapproved execution grades fail closed.
    for bad_grade in ST01_FIXTURE["negative_controls"]["execution_grade_rejections"]:
        with pytest.raises(V.UnsupportedAccessibilityInputError) as exc_info:
            V.KeyboardAccessibilityContractVerifier(
                fixture=PARENT_FIXTURE,
                execution_grade=bad_grade,
            )
        assert exc_info.value.code == "unsupported_execution_grade_or_live_target"
        assert exc_info.value.unverified_fields == ("execution_grade_attestation",)

    # Unsupported record helper preserves explicit unverified_fields on freshness badge failure.
    verifier = V.KeyboardAccessibilityContractVerifier(
        fixture=PARENT_FIXTURE,
        execution_grade="offline-synthetic",
    )
    freshness_entry = next(
        e for e in PARENT_FIXTURE["unsupported_inputs"] if e["kind"] == "freshness_badge"
    )
    rec = verifier.record_unsupported_entry(freshness_entry)
    assert rec.accepted is False
    assert rec.disposition == "unsupported"
    assert rec.reason_code == "missing_timestamp_for_non_unknown_freshness"
    assert asdict(rec)["unverified_fields"] == ("observed_at",)

    # ST01 hygiene boundary mutations fail closed.
    for mutation in ST01_FIXTURE["negative_controls"]["hygiene_boundary_mutations"]:
        mutated = copy.deepcopy(ST01_FIXTURE)
        target: dict[str, Any] = mutated
        for key in mutation["path"][:-1]:
            target = target[key]
        target[mutation["path"][-1]] = mutation["value"]
        errors = _verify_st01_hygiene(mutated)
        assert mutation["expected_error"] in errors

    assert _spy_forbid_network_exec_and_sleep == []
