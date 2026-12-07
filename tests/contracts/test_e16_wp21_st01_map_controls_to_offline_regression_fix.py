"""Offline stdlib-only contract tests for UAD-E16-WP21-T01-ST01 (#1255).

Exercises every control-to-fixture-to-release-gate mapping, coverage report
disposition (observed_pass vs skipped vs unsupported), permission/privacy/
retention manifest contract validation, and negative control in:
  - tests/fixtures/security/security-tests-st01.json
  - docs/security/security-tests-st01.md
against the preserved parent T01 module:
  - docs/security/test_security_acceptance.py
  - tests/fixtures/security/security-tests.json
  - docs/security/security-tests.md

Python 3.12+ stdlib + pytest only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for _p in (str(ROOT), str(ROOT / "packages")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

PARENT_TEST_PATH = ROOT / "docs" / "security" / "test_security_acceptance.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"
PARENT_DOC_PATH = ROOT / "docs" / "security" / "security-tests.md"

ST01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "security-tests-st01.json"
ST01_DOC_PATH = ROOT / "docs" / "security" / "security-tests-st01.md"

E20_WP06_RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp06" / "receipt.json"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_module("uad_e16_wp21_t01_security_acceptance", PARENT_TEST_PATH)

PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))


class St01ContractError(ValueError):
    """Fail-closed validation error for ST01 control mapping and coverage reports."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_marker_table(doc_text: str, marker: str) -> list[list[str]]:
    pattern = re.compile(
        rf"<!-- BEGIN {re.escape(marker)} -->\s*(.*?)\s*<!-- END {re.escape(marker)} -->",
        re.DOTALL,
    )
    match = pattern.search(doc_text)
    if match is None:
        raise AssertionError(f"Missing marker block {marker!r} in {ST01_DOC_PATH}")
    rows: list[list[str]] = []
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2, f"Marker table {marker!r} has no data rows"
    return rows[1:]


def _collect_key_names(payload: Any, found: set[str]) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            found.add(str(key).lower())
            _collect_key_names(value, found)
    elif isinstance(payload, list):
        for item in payload:
            _collect_key_names(item, found)


def _load_release_case_ids(receipt_rel_path: str) -> set[str]:
    receipt_path = ROOT / receipt_rel_path
    if not receipt_path.is_file():
        raise St01ContractError("missing_release_receipt", receipt_rel_path)
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    return {c["case_id"] for c in receipt.get("checks", []) if "case_id" in c}


def validate_st01_manifest(manifest: dict[str, Any], parent_fixture: dict[str, Any]) -> None:
    """Validate control mappings, release gates, contract refs, boundaries, and redaction."""
    if manifest.get("synthetic_only") is not True:
        raise St01ContractError("non_synthetic_manifest", "synthetic_only must be True")
    if manifest.get("contains_real_pii_or_serials") is not False:
        raise St01ContractError("pii_or_serials_flag", "contains_real_pii_or_serials must be False")
    if manifest.get("no_adversarial_payloads") is not True:
        raise St01ContractError("adversarial_payloads_flag", "no_adversarial_payloads must be True")
    if manifest.get("operational_approval_granted") is not False:
        raise St01ContractError(
            "three_collections_or_approval_boundary_violation",
            "synthetic security tests must never grant operational approval",
        )
    if manifest.get("compute_opt_in") is not False:
        raise St01ContractError(
            "three_collections_or_approval_boundary_violation",
            "passive security regression manifest must keep compute_opt_in=False",
        )

    boundary = manifest.get("three_collections_boundary") or {}
    if (
        boundary.get("unit_records_schema") != "user_data"
        or boundary.get("hardware_catalog_schema") != "hardware_catalog"
        or boundary.get("software_catalog_schema") != "software_catalog"
        or boundary.get("unit_identifiers_in_catalogs") is not False
        or boundary.get("unit_identifiers_kept_in_user_data") is not True
        or boundary.get("source_payload_lineage_preserved") is not True
        or boundary.get("unverified_fields_explicit") is not True
        or boundary.get("separate_opt_in_required_before_compute") is not True
    ):
        raise St01ContractError(
            "three_collections_or_approval_boundary_violation",
            "three-collections or passive opt-in boundary violated",
        )

    forbidden_keys = {
        str(k).lower()
        for k in parent_fixture["controls"]["secret_redaction"]["forbidden_key_names"]
    }
    found_keys: set[str] = set()
    _collect_key_names(manifest, found_keys)
    leaked_keys = sorted(forbidden_keys & found_keys)
    if leaked_keys:
        raise St01ContractError("forbidden_secret_key_detected", f"forbidden keys: {leaked_keys}")

    mappings = manifest.get("control_mappings")
    if not isinstance(mappings, list) or not mappings:
        raise St01ContractError("missing_control_mappings", "control_mappings must be non-empty")

    parent_controls = parent_fixture["controls"]
    mapped_ids = [m.get("control_id") for m in mappings]
    if set(mapped_ids) != set(parent_controls) or len(mapped_ids) != len(parent_controls):
        raise St01ContractError(
            "control_mapping_mismatch",
            f"expected {sorted(parent_controls)}, got {sorted(map(str, mapped_ids))}",
        )

    release_case_cache: dict[str, set[str]] = {}
    for entry in mappings:
        ctrl_id = entry["control_id"]
        parent_ctrl = parent_controls[ctrl_id]
        result = entry.get("defensively_scoped_result") or {}
        if result.get("disposition") != "observed_pass":
            raise St01ContractError("invalid_control_disposition", ctrl_id)
        if result.get("live_probe_executed") is not False:
            raise St01ContractError("live_probe_not_allowed", ctrl_id)
        if result.get("adversarial_payload_executed") is not False:
            raise St01ContractError("adversarial_payload_not_allowed", ctrl_id)

        parent_cases = parent_ctrl["cases"]
        if result.get("case_ids") != [c["case_id"] for c in parent_cases]:
            raise St01ContractError("case_ids_mismatch", ctrl_id)
        kinds = {c["kind"] for c in parent_cases}
        if not set(result.get("required_case_kinds", [])) <= kinds:
            raise St01ContractError("missing_required_case_kinds", ctrl_id)

        gate = entry.get("release_gate") or {}
        receipt_ref = gate.get("release_fixture_ref", "")
        case_id = gate.get("release_case_id", "")
        if not receipt_ref or not case_id:
            raise St01ContractError("missing_or_unknown_release_case_id", ctrl_id)
        if receipt_ref not in release_case_cache:
            release_case_cache[receipt_ref] = _load_release_case_ids(receipt_ref)
        if case_id not in release_case_cache[receipt_ref]:
            raise St01ContractError("missing_or_unknown_release_case_id", f"{ctrl_id}:{case_id}")
        for sup in gate.get("supporting_release_cases", []):
            sup_ref = sup.get("release_fixture_ref", "")
            sup_case = sup.get("release_case_id", "")
            if sup_ref not in release_case_cache:
                release_case_cache[sup_ref] = _load_release_case_ids(sup_ref)
            if sup_case not in release_case_cache[sup_ref]:
                raise St01ContractError(
                    "missing_or_unknown_release_case_id",
                    f"{ctrl_id}:{sup_case}",
                )

        contracts = entry.get("contract_validations") or {}
        for domain in ("permission_contracts", "privacy_contracts", "retention_contracts"):
            refs = contracts.get(domain)
            if not isinstance(refs, list) or not refs:
                raise St01ContractError("missing_contract_validation_refs", f"{ctrl_id}:{domain}")
            for ref in refs:
                if not (ROOT / ref).exists():
                    raise St01ContractError("missing_contract_artifact", f"{ctrl_id}:{ref}")


def evaluate_coverage_report(coverage_report: dict[str, Any]) -> dict[str, Any]:
    """Evaluate coverage entries, refusing any skipped/unsupported coercion into passes."""
    allowed = set(coverage_report.get("allowed_dispositions", []))
    pass_dispositions = set(coverage_report.get("pass_dispositions", []))
    entries = coverage_report.get("entries", [])
    if not entries:
        raise St01ContractError("empty_coverage_report", "coverage_report.entries cannot be empty")

    passed_ids: list[str] = []
    skipped_ids: list[str] = []
    unsupported_ids: list[str] = []
    seen_ids: set[str] = set()

    for entry in entries:
        entry_id = entry["entry_id"]
        if entry_id in seen_ids:
            raise St01ContractError("duplicate_coverage_entry", entry_id)
        seen_ids.add(entry_id)

        disp = entry.get("disposition")
        if disp not in allowed:
            raise St01ContractError("invalid_disposition", f"{entry_id}:{disp}")
        if entry.get("live_probe_executed") is not False:
            raise St01ContractError("live_probe_not_allowed", entry_id)

        category = entry.get("category")
        if category in ("deferred_runtime_control", "deferred_approval_control", "environment_restricted_control"):
            if disp in pass_dispositions:
                raise St01ContractError("skipped_or_unsupported_coerced_to_pass", entry_id)
            if disp != "skipped":
                raise St01ContractError("deferred_control_wrong_disposition", f"{entry_id}:{disp}")
            if not entry.get("unverified_field"):
                raise St01ContractError("missing_unverified_field", entry_id)
        elif category in ("prohibited_mode", "out_of_scope_target"):
            if disp in pass_dispositions:
                raise St01ContractError("skipped_or_unsupported_coerced_to_pass", entry_id)
            if disp == "skipped":
                raise St01ContractError("unsupported_collapsed_into_skipped", entry_id)
            if disp != "unsupported":
                raise St01ContractError("unsupported_control_wrong_disposition", f"{entry_id}:{disp}")
            if not entry.get("unsupported_field"):
                raise St01ContractError("missing_unsupported_field", entry_id)
        elif category == "defensive_control":
            if disp not in pass_dispositions:
                raise St01ContractError("defensive_control_not_passed", f"{entry_id}:{disp}")
        else:
            raise St01ContractError("unknown_coverage_category", f"{entry_id}:{category}")

        if disp in pass_dispositions:
            passed_ids.append(entry_id)
        elif disp == "skipped":
            skipped_ids.append(entry_id)
        elif disp == "unsupported":
            unsupported_ids.append(entry_id)

    return {
        "total_entries": len(entries),
        "passed_count": len(passed_ids),
        "skipped_count": len(skipped_ids),
        "unsupported_count": len(unsupported_ids),
        "passed_ids": passed_ids,
        "skipped_ids": skipped_ids,
        "unsupported_ids": unsupported_ids,
        "operational_approval_granted": False,
    }


# ---------------------------------------------------------------------------
# 1. Layout, pinned parent T01 digests, and doc-sync parity
# ---------------------------------------------------------------------------


def test_layout_hygiene_and_parent_t01_digests_preserved() -> None:
    assert ST01_FIXTURE_PATH.is_file()
    assert ST01_DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert PARENT_DOC_PATH.is_file()

    # Zero __init__.py in forbidden directories
    for forbidden_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (forbidden_dir / "__init__.py").exists(), str(forbidden_dir)

    # Globally unique test basename
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]

    # Parent T01 doc and fixture preserve exact SHA-256 digests pinned in E20-WP06
    receipt = json.loads(E20_WP06_RECEIPT_PATH.read_text(encoding="utf-8"))
    pinned = receipt["input_digests"]
    assert _sha256_file(PARENT_DOC_PATH) == pinned["docs/security/security-tests.md"]
    assert _sha256_file(PARENT_FIXTURE_PATH) == pinned["tests/fixtures/security/security-tests.json"]

    # No forbidden secret patterns in ST01 artifacts
    for path in (ST01_FIXTURE_PATH, ST01_DOC_PATH):
        text = path.read_text(encoding="utf-8")
        assert "-----BEGIN " not in text
        assert "ghp_" not in text
        assert "AKIA" not in text
        assert "eyJ" not in text


def test_st01_doc_sync_and_local_links_resolve() -> None:
    doc_text = ST01_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E16-WP21-T01-ST01" in doc_text
    assert "#1255" in doc_text

    # Marker table 1: control-release-matrix
    ctrl_rows = _parse_marker_table(doc_text, "control-release-matrix")
    expected_ctrl_rows = [
        [
            m["control_id"],
            m["defensively_scoped_result"]["disposition"],
            m["release_gate"]["gate_id"],
            m["release_gate"]["release_case_id"],
            m["release_gate"]["release_fixture_ref"],
        ]
        for m in ST01_FIXTURE["control_mappings"]
    ]
    assert ctrl_rows == expected_ctrl_rows

    # Marker table 2: coverage-disposition-matrix
    cov_rows = _parse_marker_table(doc_text, "coverage-disposition-matrix")
    expected_cov_rows = [
        [
            e["entry_id"],
            e["category"],
            e["disposition"],
            str(e["blocks_operational_promotion"]).lower(),
            e["release_case_id"],
        ]
        for e in ST01_FIXTURE["coverage_report"]["entries"]
    ]
    assert cov_rows == expected_cov_rows

    # Every relative markdown link resolves inside repo root
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (ST01_DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken local link: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"


# ---------------------------------------------------------------------------
# 2. Execute parent T01 module controls directly
# ---------------------------------------------------------------------------


def test_parent_t01_all_controls_execute_and_pass() -> None:
    parent_t01.test_fixture_metadata_is_synthetic_and_non_adversarial()
    parent_t01.test_every_control_has_named_positive_negative_and_uncertainty_cases()
    parent_t01.test_every_control_artifact_exists()
    parent_t01.test_control_authz_permissions()
    parent_t01.test_control_tenant_isolation()
    parent_t01.test_control_consent()
    parent_t01.test_control_deletion_retention()
    parent_t01.test_control_transport()
    parent_t01.test_control_secret_redaction_positive_fixtures()
    parent_t01.test_control_secret_redaction_negative_envelopes_never_leak()
    parent_t01.test_control_secret_redaction_uncertainty_no_key_material_in_tree()


# ---------------------------------------------------------------------------
# 3. ST01 manifest, release gates, and coverage disposition separation
# ---------------------------------------------------------------------------


def test_st01_manifest_mappings_and_release_gates_valid() -> None:
    validate_st01_manifest(ST01_FIXTURE, PARENT_FIXTURE)


def test_coverage_report_distinguishes_skipped_and_unsupported_from_passes() -> None:
    summary = evaluate_coverage_report(ST01_FIXTURE["coverage_report"])
    assert summary == ST01_FIXTURE["coverage_report"]["expected_summary"]

    passed_set = set(summary["passed_ids"])
    skipped_set = set(summary["skipped_ids"])
    unsupported_set = set(summary["unsupported_ids"])

    # Strictly disjoint sets; skipped and unsupported never enter passes
    assert passed_set.isdisjoint(skipped_set)
    assert passed_set.isdisjoint(unsupported_set)
    assert skipped_set.isdisjoint(unsupported_set)
    assert summary["passed_count"] == 6
    assert summary["skipped_count"] == 4
    assert summary["unsupported_count"] == 4
    assert summary["total_entries"] == 14
    assert summary["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 4. Cross-validate fixture manifests against permission, privacy, retention
# ---------------------------------------------------------------------------


def test_manifest_validates_against_permission_privacy_and_retention_contracts() -> None:
    checks = ST01_FIXTURE["manifest_contract_checks"]

    # --- Permission contract (authorization.json + policy_engine.py) ---
    perm_cfg = checks["permission_contract"]
    authz_fx = json.loads((ROOT / perm_cfg["authorization_fixture"]).read_text(encoding="utf-8"))
    assert authz_fx["synthetic_only"] is True
    assert set(perm_cfg["expected_scope_rules_keys"]) <= set(authz_fx["scope_rules"])

    from services.api.auth.policy import policy_engine as policy_mod  # noqa: PLC0415

    assert (ROOT / perm_cfg["policy_engine_module"]).is_file()
    assert hasattr(policy_mod, "AuthorizationPolicyEngine")
    denial_404 = policy_mod.PolicyDenied(
        perm_cfg["expected_denied_reason_for_cross_tenant_404"],
        "synthetic-reason",
    )
    assert denial_404.code == "UAD_RESOURCE_NOT_FOUND"
    assert denial_404.to_problem("ffffffff-ffff-4fff-8fff-ffffffffffff")["details"] == {}
    denial_dep = policy_mod.PolicyDenied(
        perm_cfg["expected_denied_code_for_store_failure"],
        "synthetic-dep-down",
    )
    assert denial_dep.code == "UAD_DEPENDENCY_UNAVAILABLE"

    # --- Privacy contract (consent.json + minimization.json + consent_management.py) ---
    priv_cfg = checks["privacy_contract"]
    consent_fx = json.loads((ROOT / priv_cfg["consent_fixture"]).read_text(encoding="utf-8"))
    min_fx = json.loads((ROOT / priv_cfg["minimization_fixture"]).read_text(encoding="utf-8"))
    assert consent_fx["synthetic_only"] is True
    assert min_fx["synthetic_only"] is True

    consent_mod = _load_module(
        "uad_e16_wp21_st01_consent_management",
        ROOT / priv_cfg["consent_module"],
    )
    consent_grants = PARENT_FIXTURE["controls"]["consent"]["grants"]
    purposes = {g["purpose"] for g in consent_grants}
    assert set(priv_cfg["required_purposes"]) <= purposes

    registry = consent_mod.ConsentRegistry([consent_mod.grant_from_dict(g) for g in consent_grants])
    passive_only_eval = registry.evaluate(
        consent_mod.EvaluationRequest(
            tenant_id=PARENT_FIXTURE["tenants"]["tenant_a"],
            purpose="compute_participation",
            category="compute",
            policy_version="2026-05",
            at=PARENT_FIXTURE["now"],
            device_id=PARENT_FIXTURE["devices"]["device_a"],
        )
    )
    assert passive_only_eval.decision == "denied"
    assert passive_only_eval.reason == priv_cfg["expected_inventory_compute_denial_reason"]

    # Unit-identifying fields remain confined to user_data, never catalogs
    allowlist_by_field = {row["field"]: row for row in min_fx["field_allowlist"]}
    for field_name in priv_cfg["required_user_data_fields"]:
        row = allowlist_by_field[field_name]
        assert row["destination"] == "user_data"
        assert row["destination"] not in priv_cfg["forbidden_catalog_destinations"]

    # --- Retention contract (retention.json + deletion.json + retention_policy.py) ---
    ret_cfg = checks["retention_contract"]
    retention_fx = json.loads((ROOT / ret_cfg["retention_fixture"]).read_text(encoding="utf-8"))
    deletion_fx = json.loads((ROOT / ret_cfg["deletion_fixture"]).read_text(encoding="utf-8"))
    assert retention_fx["synthetic_only"] is True
    assert deletion_fx["synthetic_only"] is True
    assert retention_fx["silently_extend_retention"] is ret_cfg["silently_extend_retention"]

    ret_mod = _load_module(
        "uad_e16_wp21_st01_retention_policy",
        ROOT / ret_cfg["retention_module"],
    )
    assert {c.value for c in ret_mod.RetentionClass} == set(ret_cfg["required_canonical_classes"])
    assert {c.value for c in ret_mod.CONSENT_SCOPED} == set(ret_cfg["consent_scoped_classes"])
    assert {c.value for c in ret_mod.TOMBSTONED} == set(ret_cfg["tombstoned_classes"])

    # Verify tombstone-only withdrawal in parent consent registry (no hard-delete API)
    assert not hasattr(registry, "delete")
    assert not hasattr(registry, "remove")
    for row in retention_fx["data_classes"]:
        if row["collection"] == "user_data" and row["canonical_class"] in ("raw_data", "projected_history"):
            assert row["tombstone_on_expiry"] is True


# ---------------------------------------------------------------------------
# 5. Negative controls (fail-closed gates)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    kind = control["kind"]

    if kind == "coverage_coercion":
        mutated = copy.deepcopy(ST01_FIXTURE["coverage_report"])
        for entry in mutated["entries"]:
            if entry["entry_id"] == control["target_entry_id"]:
                entry["disposition"] = control["mutated_disposition"]
                break
        with pytest.raises(St01ContractError) as exc_info:
            evaluate_coverage_report(mutated)
        assert exc_info.value.code == control["expected_error"]

    elif kind == "manifest_mutation":
        mutated = copy.deepcopy(ST01_FIXTURE)
        target = next(
            m for m in mutated["control_mappings"] if m["control_id"] == control["target_control_id"]
        )
        if control["mutation"] == "clear_release_case_id":
            target["release_gate"]["release_case_id"] = ""
        elif control["mutation"] == "clear_retention_contracts":
            target["contract_validations"]["retention_contracts"] = []
        else:
            pytest.fail(f"Unknown manifest_mutation: {control['mutation']}")
        with pytest.raises(St01ContractError) as exc_info:
            validate_st01_manifest(mutated, PARENT_FIXTURE)
        assert exc_info.value.code == control["expected_error"]

    elif kind == "consent_runtime_check":
        consent_mod = _load_module(
            "uad_e16_wp21_st01_consent_management",
            ROOT / ST01_FIXTURE["manifest_contract_checks"]["privacy_contract"]["consent_module"],
        )
        registry = consent_mod.ConsentRegistry(
            [consent_mod.grant_from_dict(g) for g in PARENT_FIXTURE["controls"]["consent"]["grants"]]
        )
        res = registry.evaluate(
            consent_mod.EvaluationRequest(
                tenant_id=PARENT_FIXTURE["tenants"]["tenant_a"],
                purpose="compute_participation",
                category="compute",
                policy_version="2026-05",
                at="2026-06-01T12:00:00Z",
                device_id=PARENT_FIXTURE["devices"]["device_a"],
            )
        )
        assert res.decision == control["expected_decision"]
        assert res.reason == control["expected_reason"]

    elif kind == "redaction_gate":
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated["injected_sample"] = {control["injected_key_name"]: control["injected_value"]}
        with pytest.raises(St01ContractError) as exc_info:
            validate_st01_manifest(mutated, PARENT_FIXTURE)
        assert exc_info.value.code == control["expected_error"]

    elif kind == "boundary_mutation":
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated["three_collections_boundary"]["unit_identifiers_in_catalogs"] = True
        mutated["operational_approval_granted"] = True
        with pytest.raises(St01ContractError) as exc_info:
            validate_st01_manifest(mutated, PARENT_FIXTURE)
        assert exc_info.value.code == control["expected_error"]

    else:
        pytest.fail(f"Unhandled negative control kind: {kind!r}")


# ---------------------------------------------------------------------------
# 6. Offline enforcement (zero live sockets)
# ---------------------------------------------------------------------------


def test_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("live network access is forbidden in ST01 security regression suite")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket.socket, "connect", _refuse)

    validate_st01_manifest(ST01_FIXTURE, PARENT_FIXTURE)
    summary = evaluate_coverage_report(ST01_FIXTURE["coverage_report"])
    assert summary["passed_count"] == 6
    assert summary["skipped_count"] == 4
    assert summary["unsupported_count"] == 4
