"""Contract tests for E00 preflight synthetic acceptance evidence (UAD-E00-WP01-T02, #151).

Covers UAD-E00-WP01-T02 (#151) and UAD-E00-WP01-T02-ST01 (#193):
- Validates tests/fixtures/planning/e00/preflight.json structure: separate
  input, expected, and observed blocks with zero credentials, zero device/user
  telemetry, and zero live operations.
- Replays every positive, negative, and boundary fixture case through the
  parent contract module (docs/planning/e00/test_e00_preflight.py) and
  verifies exact parity between replayed output, expected outcomes, and
  recorded observed outcomes.
- Enforces the hard rules from docs/planning/e00/preflight.md:
  * Permission denied (403) and existing private repo (200 private, including
    viewer-404 / owner-200) fixtures never trigger creation.
  * 404 (name available) and 403 (permission denied) are never conflated.
  * Unresolved cells stay explicit and block sign-off (signed_off is False).
  * Every recorded operation is read-only; zero write or create operations occur.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "preflight.json"
PREFLIGHT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "preflight.md"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_preflight.py"

FORBIDDEN_SECRET_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "device_id",
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "hostname",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_DECISIONS = frozenset({"create_allowed", "blocked", "pending_resolution"})


def _load_parent_contract() -> Any:
    """Load the parent T01 preflight module cleanly via importlib."""
    spec = importlib.util.spec_from_file_location("e00_wp01_t01_preflight", PARENT_CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_CONTRACT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_synthetic_api(case: dict[str, Any]) -> Any:
    """Construct an in-memory SyntheticGitHub from a fixture case input."""
    responses: dict[tuple[str, str, str], tuple[int, dict[str, Any]]] = {}
    for entry in case["input"]["responses"]:
        key = (entry["session"], entry["resource"], entry["key"])
        responses[key] = (int(entry["status"]), dict(entry["body"]))
    return PARENT_CONTRACT.SyntheticGitHub(responses=responses)


def _walk_keys(obj: Any) -> list[str]:
    """Collect all dictionary keys recursively for hygiene checks."""
    keys: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(str(k).lower())
            keys.extend(_walk_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def test_fixture_metadata_and_separate_sections() -> None:
    """Fixture declares synthetic-only bounds and records input/expected/observed separately."""
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e00.preflight.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["collection_scope"] == "control_plane_only"
    assert fixture["data_plane_untouched"] is True
    assert set(fixture["read_only_operations"]) == PARENT_CONTRACT.READ_OPS
    assert "create_repo" in fixture["forbidden_operations"]

    cases = fixture["cases"]
    assert len(cases) >= 10
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in preflight.json"

    for case in cases:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert set(("case_id", "kind", "description", "input", "expected", "observed")) <= case.keys()
        assert case["input"]["preconditions"]["live_network"] is False
        assert case["input"]["preconditions"]["sessions"] == ["viewer", "owner"]
        assert case["expected"]["decision"] in ALLOWED_DECISIONS
        assert case["observed"]["decision"] in ALLOWED_DECISIONS
        assert case["expected"]["trigger_creation"] is False
        assert case["observed"]["creation_triggered"] is False
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass"


def test_fixture_covers_positive_negative_and_boundary_cases() -> None:
    """All required positive, negative (403 + existing private), and boundary scenarios exist."""
    cases = _load_fixture()["cases"]
    kinds = {case["kind"] for case in cases}
    assert kinds == ALLOWED_KINDS

    # Positive create_allowed case
    positive = [c for c in cases if c["kind"] == "positive"]
    assert any(
        c["expected"]["decision"] == "create_allowed" and c["expected"]["signed_off"] is True
        for c in positive
    )

    # Negative 403 permission-denied cases (distinct from 404)
    denied = [
        c for c in cases
        if c["kind"] == "negative" and "permission_denied" in c["expected"]["cells"].values()
    ]
    assert len(denied) >= 2
    for c in denied:
        assert c["expected"]["decision"] == "blocked"
        assert c["expected"]["trigger_creation"] is False
        assert c["expected"]["unsupported_or_denied_permissions"]

    # Negative existing private repo cases (both viewer-200 and viewer-404/owner-200)
    existing_private = [
        c for c in cases
        if c["kind"] == "negative"
        and c["expected"]["cells"].get("name_availability") == "repo_exists"
        and c["expected"]["cells"].get("visibility_observed") == "private"
    ]
    assert len(existing_private) >= 2
    assert any(
        any(r["session"] == "viewer" and r["resource"] == "repo" and r["status"] == 404 for r in c["input"]["responses"])
        and any(r["session"] == "owner" and r["resource"] == "repo" and r["status"] == 200 for r in c["input"]["responses"])
        for c in existing_private
    )

    # Boundary unresolved cases (protection 404, 2FA off, incomplete roles, transport failure, org 404, empty target)
    boundary = [c for c in cases if c["kind"] == "boundary"]
    assert len(boundary) >= 5
    for c in boundary:
        assert c["expected"]["decision"] == "pending_resolution"
        assert c["expected"]["signed_off"] is False
        assert len(c["expected"]["unresolved"]) >= 1


def test_replay_all_fixture_cases_matches_expected_and_observed() -> None:
    """Replaying every fixture case through run_preflight matches expected and observed outcomes."""
    cases = _load_fixture()["cases"]
    required_cells = set(PARENT_CONTRACT.REQUIRED_CELLS)

    for case in cases:
        case_id = case["case_id"]
        inp = case["input"]
        expected = case["expected"]
        observed = case["observed"]

        api = _build_synthetic_api(case)
        run = PARENT_CONTRACT.run_preflight(
            inp["org"],
            inp["repo_name"],
            inp["visibility_target"],
            api,
        )

        # Parity with expected
        assert run.checklist.decision == expected["decision"], case_id
        assert run.checklist.signed_off is expected["signed_off"], case_id
        assert run.checklist.cells == expected["cells"], case_id
        assert run.checklist.unresolved() == expected["unresolved"], case_id
        assert set(run.checklist.cells.keys()) == required_cells, case_id

        # Parity with recorded observed
        assert run.checklist.decision == observed["decision"], case_id
        assert run.checklist.signed_off is observed["signed_off"], case_id
        assert run.checklist.cells == observed["cells"], case_id
        assert run.checklist.unresolved() == observed["unresolved"], case_id
        assert run.op_log == observed["op_log"], case_id


def test_permission_denied_and_existing_private_never_trigger_creation() -> None:
    """Hard invariant: 403 and existing private repo cases stay blocked and never log writes."""
    cases = _load_fixture()["cases"]
    for case in cases:
        case_id = case["case_id"]
        api = _build_synthetic_api(case)
        run = PARENT_CONTRACT.run_preflight(
            case["input"]["org"],
            case["input"]["repo_name"],
            case["input"]["visibility_target"],
            api,
        )

        # Every operation across every case must be strictly read-only.
        for entry in run.op_log:
            op = entry.split(":", 1)[0]
            assert op in PARENT_CONTRACT.READ_OPS, (case_id, entry)
            assert not any(verb in entry for verb in ("create", "update", "delete", "patch", "post", "put")), (
                case_id,
                entry,
            )

        assert case["expected"]["trigger_creation"] is False, case_id
        assert case["observed"]["creation_triggered"] is False, case_id

        if "permission_denied" in run.checklist.cells.values():
            assert run.checklist.decision == "blocked", case_id
            assert run.checklist.signed_off is False, case_id

        if (
            run.checklist.cells.get("name_availability") == "repo_exists"
            and run.checklist.cells.get("visibility_observed") == "private"
        ):
            assert run.checklist.decision == "blocked", case_id
            assert run.checklist.signed_off is False, case_id


def test_404_and_403_never_conflated_and_unresolved_blocks_sign_off() -> None:
    """404 name availability stays distinct from 403 denial, and unresolved cells block sign-off."""
    cases = {c["case_id"]: c for c in _load_fixture()["cases"]}

    healthy = PARENT_CONTRACT.run_preflight(
        cases["pf-01-healthy-private-create-allowed"]["input"]["org"],
        cases["pf-01-healthy-private-create-allowed"]["input"]["repo_name"],
        cases["pf-01-healthy-private-create-allowed"]["input"]["visibility_target"],
        _build_synthetic_api(cases["pf-01-healthy-private-create-allowed"]),
    )
    denied = PARENT_CONTRACT.run_preflight(
        cases["pf-02-permission-denied-org-and-repo-403"]["input"]["org"],
        cases["pf-02-permission-denied-org-and-repo-403"]["input"]["repo_name"],
        cases["pf-02-permission-denied-org-and-repo-403"]["input"]["visibility_target"],
        _build_synthetic_api(cases["pf-02-permission-denied-org-and-repo-403"]),
    )
    assert healthy.checklist.cells["name_availability"] == "available"
    assert denied.checklist.cells["name_availability"] == "permission_denied"
    assert healthy.checklist.cells["name_availability"] != denied.checklist.cells["name_availability"]

    for case_id, case in cases.items():
        run = PARENT_CONTRACT.run_preflight(
            case["input"]["org"],
            case["input"]["repo_name"],
            case["input"]["visibility_target"],
            _build_synthetic_api(case),
        )
        if run.checklist.unresolved():
            assert run.checklist.signed_off is False, case_id
            assert run.checklist.decision != "create_allowed", case_id


def test_fixture_contains_no_credentials_or_telemetry_and_matches_doc() -> None:
    """Fixture commits zero secrets or device telemetry and aligns with preflight.md."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern

    fixture = json.loads(raw)
    keys = set(_walk_keys(fixture))
    leaked = keys & FORBIDDEN_SECRET_AND_TELEMETRY_KEYS
    assert not leaked, f"forbidden secret/telemetry keys in fixture: {sorted(leaked)}"

    doc = PREFLIGHT_DOC_PATH.read_text(encoding="utf-8")
    for cell_name in PARENT_CONTRACT.REQUIRED_CELLS:
        assert cell_name in doc, cell_name
    for decision in ALLOWED_DECISIONS:
        assert decision in doc, decision
    assert "Permission denied and existing-private-repo fixtures never trigger creation" in doc
