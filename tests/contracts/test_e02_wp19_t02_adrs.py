"""Offline contract tests for UAD-E02-WP19-T02 (#291) and UAD-E02-WP19-T02-ST01 (#327).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/adrs.json` against the architecture decision
records contract (`docs/data-model/architecture-decision-records/adr_registry.py`
and `docs/planning/e02/adrs.md`):
- Preserves all T01 top-level keys and all 19 T01 baseline cases (`ADR-001`..`ADR-019`)
- Enforces strict ADR lifecycle (`draft -> proposed -> accepted|rejected`,
  `accepted -> superseded`), mandatory decision fields, owner/approver gating,
  post-acceptance/rejection/supersession immutability, and self-supersession refusal
- Cross-checks ADR links against actual repository schema contracts (`schemas/...`)
  and `docs/adrs/*.md` without mutating repository ADRs
- Records every unresolved dependency together with an explicit owner (never
  silently dropped) and fails `cross_check` with `unresolved_dependency`
- Records inputs/preconditions, expected outcomes, failure states, and observed
  outcomes separately (`live_pass=False`, `not_a_live_pass=True`), plus three-
  collection isolation (`user_data`, `hardware_catalog`, `software_catalog`),
  source payload lineage, explicit unverified fields, and separate compute opt-in
- Catches weakened invariants through negative control tests

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "adrs.json"
PARENT_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "architecture-decision-records" / "adr_registry.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "data-model" / "architecture-decision-records" / "test_adr_registry.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "adrs.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADRS_DIR = ROOT / "docs" / "adrs"

T01_CASE_PREFIXES = tuple(f"ADR-{idx:03d}-" for idx in range(1, 20))

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the parent T01 ADR registry module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp19_t01_adr_registry"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


adr_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_strings_and_keys(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_keys, sub_strings = _walk_strings_and_keys(v)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_strings_and_keys(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    registry = adr_mod.AdrRegistry()
    results = [registry.apply(op) for op in case["ops"]]
    return registry, results


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "architecture-decision-records",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.architecture-decision-records.v1"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E02-WP19-T02"
    assert fixture["issue"] == 291
    assert fixture["parent"] == {"id": "UAD-E02-WP19", "issue": 94}
    assert fixture["subtask"] == {"id": "UAD-E02-WP19-T02-ST01", "issue": 327}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    keys, strings = _walk_strings_and_keys(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


# ------------------------------------------------------------------ T01 preservation & replay


def test_t01_cases_preserved_and_parent_runner_passes() -> None:
    fixture = _load_fixture()
    case_names = [case["name"] for case in fixture["cases"]]
    assert len(case_names) == len(set(case_names)), "duplicate case names"

    for prefix in T01_CASE_PREFIXES:
        assert any(name.startswith(prefix) for name in case_names), f"missing T01 case {prefix}"

    failures = adr_mod.run_fixture(FIXTURE_PATH)
    assert failures == [], "\n".join(failures)


def test_case_observations_parity_and_separate_st01_evidence() -> None:
    fixture = _load_fixture()
    cases_by_name = {case["name"]: case for case in fixture["cases"]}
    observations = fixture["case_observations"]
    assert len(observations) == len(fixture["cases"])
    assert {obs["case_id"] for obs in observations} == set(cases_by_name)
    assert {obs["classification"] for obs in observations} == {
        "positive",
        "negative",
        "boundary",
    }

    required_keys = {
        "case_id",
        "classification",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for obs in observations:
        cid = obs["case_id"]
        assert required_keys <= set(obs.keys()), cid
        pre = obs["input_preconditions"]
        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert obs["failure_state"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["offline_verification"] is True, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid

        registry, results = _replay_case(cases_by_name[cid])
        replayed_dispositions = [r["disposition"] for r in results]
        assert replayed_dispositions == obs["expected_outcome"]["dispositions"], cid
        assert replayed_dispositions == obs["observed_outcome"]["dispositions"], cid

        actual_statuses = {
            adr_id: rec["status"] for adr_id, rec in registry.records.items()
        }
        assert actual_statuses == obs["observed_outcome"]["final_statuses"], cid

        if "unresolved_dependencies" in obs["failure_state"]:
            actual_deps: list[dict[str, str]] = []
            for rec in registry.records.values():
                actual_deps.extend(rec.get("unresolved_dependencies", []))
            assert sorted(
                (d["target"], d["owner"]) for d in actual_deps
            ) == sorted(
                (d["target"], d["owner"])
                for d in obs["failure_state"]["unresolved_dependencies"]
            ), cid
        if "cross_check_violations" in obs["failure_state"]:
            last_result = results[-1]
            violation_msgs = [v["message"] for v in last_result.get("violations", [])]
            for expected_target in obs["failure_state"]["cross_check_violations"]:
                assert any(expected_target in msg for msg in violation_msgs), cid
            if not obs["failure_state"]["cross_check_violations"]:
                assert last_result["disposition"] == "accepted", cid


# ------------------------------------------------------------------ E02 invariants & cross-checks


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_github_issue_or_pr_mutation",
        "live_postgresql_schema_ddl",
        "denied_repo_write_permission",
        "unsupported_host_collector_platform",
        "compute_participation_without_separate_opt_in",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_repo_schema_contracts_and_existing_adrs_cross_check_without_mutation() -> None:
    fixture = _load_fixture()
    verified_contracts = fixture["preconditions"]["verified_repo_schema_contracts"]
    assert len(verified_contracts) >= 4
    for rel_path in verified_contracts:
        full_path = ROOT / rel_path
        assert full_path.is_file(), f"schema contract missing: {rel_path}"
        parsed = json.loads(full_path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)

    # Load docs/adrs/*.md read-only and verify existing statuses remain intact
    before_adrs = {
        p.name: p.read_text(encoding="utf-8") for p in sorted(ADRS_DIR.glob("*.md"))
    }
    registry = adr_mod.AdrRegistry()
    load_res = registry.load_from_repo(ADRS_DIR)
    assert load_res["disposition"] == "accepted"
    assert registry.records["0001"]["status"] == "accepted"
    assert registry.records["0002"]["status"] == "accepted"
    assert registry.records["0003"]["status"] == "proposed"
    after_adrs = {
        p.name: p.read_text(encoding="utf-8") for p in sorted(ADRS_DIR.glob("*.md"))
    }
    assert before_adrs == after_adrs

    # Cross-check passing when all linked schema contracts exist on disk
    registry.create_adr(
        {
            "adr": {
                "adr_id": "syn-repo-ok",
                "title": "Synthetic E02 repo contract link check",
                "decision": "Bind user_data, tenant UUID and envelope lineage to repo schemas",
                "alternatives": ["unlinked decision"],
                "consequences": ["verifiable schema contract traceability"],
                "migration_cost": "none",
                "reversibility": "reversible prior to acceptance",
                "decision_owners": ["data_architect"],
            }
        }
    )
    for rel_path in verified_contracts:
        res = registry.link_adr(
            {"adr_id": "syn-repo-ok", "target": rel_path, "owner": "data_architect"}
        )
        assert res["disposition"] == "accepted"
    passing = registry.cross_check({"contract_ids": verified_contracts})
    assert passing["disposition"] == "accepted"

    # Now add an unresolved schema link and confirm cross_check records it with owner
    registry.link_adr(
        {
            "adr_id": "syn-repo-ok",
            "target": "schemas/user-data/unmerged-retention/v1.json",
            "owner": "privacy_owner",
        }
    )
    refused = registry.cross_check({"contract_ids": verified_contracts})
    assert refused["disposition"] == "refused"
    assert refused["reason"] == "unresolved_dependency"
    assert len(refused["violations"]) == 1
    assert "schemas/user-data/unmerged-retention/v1.json" in refused["violations"][0]["message"]
    assert "data_architect" in refused["violations"][0]["message"]
    recorded_owners = {
        d["target"]: d["owner"]
        for d in registry.records["syn-repo-ok"]["unresolved_dependencies"]
    }
    assert recorded_owners["schemas/user-data/unmerged-retention/v1.json"] == "privacy_owner"


def test_schema_cross_check_inventory_records_every_unresolved_dependency_with_owner() -> None:
    fixture = _load_fixture()
    cross = fixture["schema_cross_check"]
    assert cross["resolved_contracts"] == fixture["preconditions"]["verified_repo_schema_contracts"]

    unresolved = cross["unresolved_dependencies"]
    assert len(unresolved) >= 5
    for entry in unresolved:
        assert entry["adr_id"].startswith("syn-")
        assert entry["target"].startswith("schemas/")
        assert isinstance(entry["owner"], str) and entry["owner"].strip()
        assert entry["status"] == "open_unresolved"
        assert not (ROOT / entry["target"]).exists(), entry["target"]

    # Confirm ADR-021 replays every unresolved target with its named owner
    case_021 = next(
        c
        for c in fixture["cases"]
        if c["name"] == "ADR-021-CROSS-CHECK-REPO-CONTRACTS-RECORDS-UNRESOLVED-OWNERS"
    )
    registry, results = _replay_case(case_021)
    assert results[-1]["disposition"] == "refused"
    assert results[-1]["reason"] == "unresolved_dependency"
    recorded = {
        d["target"]: d["owner"]
        for d in registry.records["syn-0022"]["unresolved_dependencies"]
    }
    assert recorded["schemas/user-data/raw-envelope-storage/v1.json"] == "data_architect"
    assert recorded["schemas/user-data/retention-schedules/v1.json"] == "privacy_owner"


# ------------------------------------------------------------------ negative controls


def test_negative_controls_catch_weakened_adr_invariants() -> None:
    fixture = _load_fixture()
    cases_by_name = {c["name"]: c for c in fixture["cases"]}

    def _run_case(name: str) -> list[dict[str, Any]]:
        _, results = _replay_case(cases_by_name[name])
        return results

    # 1. Allowing cross_check to silently ignore missing schemas/* links must fail ADR-016 and ADR-021
    orig_cross_check = adr_mod.AdrRegistry.cross_check
    adr_mod.AdrRegistry.cross_check = lambda self, op: {"disposition": "accepted", "reason": "ok"}
    try:
        assert _run_case("ADR-016-CROSS-CHECK-RECORDS-EVERY-UNRESOLVED-DEPENDENCY")[-1]["disposition"] != "refused"
        assert _run_case("ADR-021-CROSS-CHECK-REPO-CONTRACTS-RECORDS-UNRESOLVED-OWNERS")[-1]["disposition"] != "refused"
    finally:
        adr_mod.AdrRegistry.cross_check = orig_cross_check

    # 2. Allowing edits to accepted ADRs must fail ADR-008 and ADR-020
    orig_edit = adr_mod.AdrRegistry.edit_adr

    def allow_accepted_edit(self: Any, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["adr_id"])
        if record is not None and record["status"] == "accepted":
            record["decision"] = operation["decision"]
            return {"disposition": "accepted", "reason": "ok", "record": dict(record)}
        return orig_edit(self, operation)

    adr_mod.AdrRegistry.edit_adr = allow_accepted_edit
    try:
        assert _run_case("ADR-008-ACCEPTED-IS-IMMUTABLE")[-1]["disposition"] != "refused"
        assert _run_case("ADR-020-E02-DECISIONS-STAY-OPEN-UNTIL-OWNERS-AGREE")[-1]["disposition"] != "refused"
    finally:
        adr_mod.AdrRegistry.edit_adr = orig_edit

    # 3. Allowing acceptance without named approvers must fail ADR-007 and ADR-020
    orig_transition = adr_mod.AdrRegistry._transition

    def allow_empty_approvers(
        self: Any, adr_id: str, target: str, request: dict[str, Any]
    ) -> dict[str, Any]:
        if target == "accepted" and not request.get("approvers"):
            record = self._get(adr_id)
            if record is not None and target in adr_mod.TRANSITIONS[record["status"]]:
                record["status"] = target
                return {"disposition": "accepted", "reason": "ok", "record": dict(record)}
        return orig_transition(self, adr_id, target, request)

    adr_mod.AdrRegistry._transition = allow_empty_approvers
    try:
        assert _run_case("ADR-007-ACCEPT-WITHOUT-APPROVERS-REFUSED")[-1]["disposition"] != "refused"
        assert _run_case("ADR-020-E02-DECISIONS-STAY-OPEN-UNTIL-OWNERS-AGREE")[3]["disposition"] != "refused"
    finally:
        adr_mod.AdrRegistry._transition = orig_transition
