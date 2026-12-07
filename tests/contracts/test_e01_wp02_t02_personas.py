"""Contract tests for E01 personas synthetic acceptance evidence (UAD-E01-WP02-T02, #179).

Covers UAD-E01-WP02-T02 (#179) and UAD-E01-WP02-T02-ST01 (#207):
- Validates tests/fixtures/planning/e01/personas.json structure: separate
  input, expected, and observed blocks with zero credentials, zero device/user
  telemetry, and zero live operations.
- Verifies parity with docs/planning/e01/personas.md and replays every
  visibility-gate fixture case through docs/planning/e01/test_e01_personas.py
  (can_view_tenant_observations), asserting exact parity across replayed,
  expected, and observed outcomes.
- Verifies non-member and catalog-curator fixtures cannot view tenant
  observations across any observation scope, device-owner is bounded to own
  observations, fleet-admin is bounded to own tenant, auditor never mutates,
  and user_data stays separated from hardware_catalog and software_catalog.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "personas.json"
PERSONAS_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "personas.md"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_personas.py"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_DISPOSITIONS = frozenset({"accepted", "refused"})
EXPECTED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")

FORBIDDEN_SECRET_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "device_id",
        "device_uuid",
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
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)


def _load_parent_contract() -> Any:
    """Load the parent E01 WP02 T01 persona module with sys.modules registration first."""
    module_name = "uad_e01_wp02_t01_personas"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_CONTRACT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_keys(obj: Any) -> list[str]:
    """Collect all dictionary keys recursively for secret and telemetry checks."""
    keys: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(str(k).lower())
            keys.extend(_walk_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def test_fixture_metadata_and_separate_outcome_blocks() -> None:
    """Fixture declares synthetic bounds and records input/expected/observed separately."""
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e01.personas.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E01-WP02-T02"
    assert fixture["parent_issue"] == "UAD-E01-WP02"
    assert fixture["subtask_issue"] == "UAD-E01-WP02-T02-ST01"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False
    assert tuple(fixture["collections"]) == EXPECTED_COLLECTIONS

    preconditions = fixture["preconditions"]
    assert preconditions["offline_replay_only"] is True
    assert preconditions["live_operations"] is False
    assert preconditions["credentials_committed"] is False
    assert preconditions["device_or_user_telemetry"] is False
    assert preconditions["compute_opt_in_required_separately"] is True
    assert preconditions["tenant_isolation_enforced"] is True
    assert len(preconditions["unsupported_platforms_or_permissions"]) >= 5

    cases = fixture["cases"]
    assert len(cases) >= 12
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in personas.json"

    for case in cases:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert {"case_id", "kind", "scenario_ref", "description", "input", "expected", "observed"} <= case.keys()
        inp_pre = case["input"]["preconditions"]
        assert inp_pre["offline_replay_only"] is True, case["case_id"]
        assert inp_pre["live_operations"] is False, case["case_id"]
        assert inp_pre["compute_opt_in"] is False, case["case_id"]
        assert case["expected"]["disposition"] in ALLOWED_DISPOSITIONS, case["case_id"]
        assert case["observed"]["disposition"] in ALLOWED_DISPOSITIONS, case["case_id"]
        assert case["observed"]["live_operations_executed"] is False, case["case_id"]
        assert case["observed"]["live_pass"] is False, case["case_id"]
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass", case["case_id"]


def test_fixture_personas_align_with_parent_contract_and_doc() -> None:
    """Persona definitions match docs/planning/e01/personas.md and test_e01_personas.py."""
    fixture = _load_fixture()
    review = PARENT_CONTRACT.load_review()
    doc_rows = {row.persona: row for row in review.rows}
    fixture_personas = {entry["persona"]: entry for entry in fixture["personas"]}

    expected_names = set(PARENT_CONTRACT.PERSONA_NAMES) | {"non-member"}
    assert set(fixture_personas) == expected_names
    assert set(doc_rows) == expected_names

    for name, entry in fixture_personas.items():
        row = doc_rows[name]
        assert entry["visibility"] == row.visibility, name
        assert entry["permission_scope"] == row.permission_scope, name
        assert entry["constraints"] == row.constraints, name
        assert entry["observation_scope"] == PARENT_CONTRACT.OBSERVATION_SCOPES[name], name

    # Distinct visibility and permission scopes across all personas.
    visibilities = [entry["visibility"] for entry in fixture["personas"]]
    scopes = [entry["permission_scope"] for entry in fixture["personas"]]
    assert len(visibilities) == len(set(visibilities))
    assert len(scopes) == len(set(scopes))

    # Three-collection separation: curator touches only catalog collections; non-member touches none.
    assert fixture_personas["catalog-curator"]["allowed_collections"] == ["hardware_catalog", "software_catalog"]
    assert fixture_personas["non-member"]["allowed_collections"] == []
    assert fixture_personas["device-owner"]["allowed_collections"] == ["user_data"]
    assert fixture_personas["fleet-admin"]["allowed_collections"] == ["user_data"]
    assert fixture_personas["auditor"]["allowed_collections"] == ["user_data"]


def test_fixture_covers_positive_negative_and_boundary_cases() -> None:
    """Fixture covers all positive, negative, and boundary persona scenarios."""
    cases = _load_fixture()["cases"]
    kinds = {case["kind"] for case in cases}
    assert kinds == ALLOWED_KINDS

    scenario_refs = {case["scenario_ref"] for case in cases}
    for persona in PARENT_CONTRACT.PERSONA_NAMES:
        assert f"{persona}:success" in scenario_refs, f"missing success case for {persona}"
        assert f"{persona}:failure" in scenario_refs, f"missing failure case for {persona}"
    assert "non-member:failure" in scenario_refs

    boundary_cases = [case for case in cases if case["kind"] == "boundary"]
    assert len(boundary_cases) >= 4
    for case in boundary_cases:
        assert case["expected"]["disposition"] == "refused", case["case_id"]
        assert case["expected"]["unsupported_or_denied_permissions"], case["case_id"]


def test_replay_visibility_gate_matches_expected_and_observed() -> None:
    """Replaying visibility-gate cases matches expected, observed, and parent T01 contract."""
    cases = _load_fixture()["cases"]
    replayed_count = 0

    for case in cases:
        case_id = case["case_id"]
        inp = case["input"]
        expected = case["expected"]
        observed = case["observed"]

        # Exact parity between expected and observed outcome fields.
        assert observed["disposition"] == expected["disposition"], case_id
        assert observed["reason"] == expected["reason"], case_id
        assert observed["tenant_observations_visible"] is expected["tenant_observations_visible"], case_id
        assert observed["own_observations_visible"] is expected["own_observations_visible"], case_id
        assert observed["mutation_executed"] is (
            expected["disposition"] == "accepted" and expected["mutation_permitted"]
        ), case_id

        if inp["visibility_gate_applicable"]:
            replayed_count += 1
            result = PARENT_CONTRACT.can_view_tenant_observations(
                inp["persona"],
                inp["observation_scope"],
            )
            assert result["disposition"] == expected["disposition"], case_id
            assert result["reason"] == expected["reason"], case_id
            assert result["disposition"] == observed["disposition"], case_id
            assert result["reason"] == observed["reason"], case_id

    assert replayed_count >= 10


def test_non_member_and_curator_cannot_view_tenant_observations() -> None:
    """Hard invariant: non-member and catalog-curator fixtures never view tenant observations."""
    fixture = _load_fixture()
    cases = fixture["cases"]

    for entry in fixture["personas"]:
        if entry["persona"] in ("non-member", "catalog-curator"):
            assert entry["can_view_tenant_observations"] is False, entry["persona"]
            assert entry["observation_scope"] == "none", entry["persona"]
            assert "user_data" not in entry["allowed_collections"], entry["persona"]

    blocked_cases = [
        case
        for case in cases
        if case["input"]["persona"] in ("non-member", "catalog-curator")
        and case["input"]["target_collection"] == "user_data"
    ]
    assert len(blocked_cases) >= 4
    for case in blocked_cases:
        case_id = case["case_id"]
        assert case["expected"]["disposition"] == "refused", case_id
        assert case["expected"]["reason"] == "tenant_observation_denied", case_id
        assert case["expected"]["tenant_observations_visible"] is False, case_id
        assert case["expected"]["own_observations_visible"] is False, case_id
        assert case["observed"]["disposition"] == "refused", case_id
        assert case["observed"]["reason"] == "tenant_observation_denied", case_id
        assert case["observed"]["tenant_observations_visible"] is False, case_id

        for scope in ("own", "other", "tenant"):
            res = PARENT_CONTRACT.can_view_tenant_observations(case["input"]["persona"], scope)
            assert res == {"disposition": "refused", "reason": "tenant_observation_denied"}, (case_id, scope)


def test_owner_admin_and_auditor_boundaries_enforced() -> None:
    """Device owner is own-only, fleet admin is own-tenant-only, and auditor never mutates."""
    cases_by_id = {case["case_id"]: case for case in _load_fixture()["cases"]}

    # Device owner: own accepted, other/tenant refused with cross_user_denied.
    owner_ok = cases_by_id["per-01-device-owner-own-observation-and-consent-revoke"]
    assert owner_ok["expected"]["own_observations_visible"] is True
    assert owner_ok["expected"]["tenant_observations_visible"] is False
    for bad_id in (
        "per-07-device-owner-denied-other-user-observation",
        "per-12-device-owner-denied-tenant-fleet-scope-boundary",
    ):
        bad = cases_by_id[bad_id]
        assert bad["expected"]["disposition"] == "refused"
        assert bad["expected"]["reason"] == "cross_user_denied"
        assert bad["expected"]["own_observations_visible"] is False
        assert bad["expected"]["tenant_observations_visible"] is False

    # Fleet admin: own tenant accepted, cross-tenant refused with cross_tenant_denied.
    admin_ok = cases_by_id["per-02-fleet-admin-own-tenant-enrolled-observations"]
    assert admin_ok["expected"]["tenant_observations_visible"] is True
    admin_bad = cases_by_id["per-08-fleet-admin-denied-cross-tenant-read"]
    assert admin_bad["input"]["synthetic_tenant_ref"] != admin_bad["input"]["target_tenant_ref"]
    assert admin_bad["expected"]["disposition"] == "refused"
    assert admin_bad["expected"]["reason"] == "cross_tenant_denied"
    assert admin_bad["expected"]["tenant_observations_visible"] is False

    # Auditor: reads audit trail, never mutates.
    auditor_ok = cases_by_id["per-04-auditor-reads-tenant-audit-trail"]
    assert auditor_ok["expected"]["mutation_permitted"] is False
    assert auditor_ok["observed"]["mutation_executed"] is False
    auditor_bad = cases_by_id["per-09-auditor-denied-observation-mutation"]
    assert auditor_bad["expected"]["disposition"] == "refused"
    assert auditor_bad["expected"]["reason"] == "read_only_audit_no_mutation"
    assert auditor_bad["expected"]["mutation_permitted"] is False
    assert auditor_bad["observed"]["mutation_executed"] is False


def test_fixture_contains_no_credentials_telemetry_or_network_primitives() -> None:
    """Fixture and contract test stay 100% offline with zero secrets or telemetry."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern

    fixture = json.loads(raw)
    leaked_keys = set(_walk_keys(fixture)) & FORBIDDEN_SECRET_AND_TELEMETRY_KEYS
    assert not leaked_keys, f"forbidden secret/telemetry keys in fixture: {sorted(leaked_keys)}"

    doc = PERSONAS_DOC_PATH.read_text(encoding="utf-8")
    assert "tenant_observation_denied" in doc
    assert "Non-members hold no visibility" in doc

    self_text = Path(__file__).read_text(encoding="utf-8")
    for line in self_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert not any(net in stripped for net in ("socket", "urllib", "requests", "http.client")), stripped
