"""Offline stdlib-only contract verification for UAD-E16-WP02-T01-ST02 (#1186).

Verifies defensive defaults, explicit policy requirements for enabling optional
collector capabilities or raising resource limits, distinct capability
unavailability vs. permission-denial vs. observed-empty semantics, dry-run
negative configurations, parent T01 and package-level invariants, and explicit
``unknown`` / ``not_run`` / ``not_supported`` unexercised-capability reporting
without mutating any existing fixture, receipt, or documentation file.

Python 3.12+ stdlib only (+ pytest), 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from services.api.isolation.tenant import tenant_job  # noqa: E402
from uad_capability_registration import capability_registration as cap_reg  # noqa: E402
from uad_collector_interface import interface as collector_iface  # noqa: E402
from uad_collector_scheduling import collector_scheduling as sched  # noqa: E402
from uad_resource_controls import resource_controls as res_ctrl  # noqa: E402

DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "architecture.json"
THREAT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "threat-model.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"

PARENT_T01_PATH = ROOT / "docs" / "security" / "test_security_architecture.py"
FAH_GATE_PATH = (
    ROOT / "collectors" / "foldingathome" / "discovery-only-operation" / "discovery_gate.py"
)
FAH_CONSENT_PATH = (
    ROOT / "collectors" / "foldingathome" / "explicit-workload-opt-in" / "workload_consent.py"
)
BOINC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

EXPECTED_OPTIONAL_CAPABILITIES = frozenset(
    {
        "compute_participation",
        "new_benchmark_execution",
        "raw_serial_collection",
        "remote_query_push",
        "dormant_integrations",
    }
)
EXPECTED_LIMIT_DEFAULTS = {
    "max_cpu_percent": 5,
    "max_payload_bytes": 262144,
    "min_poll_interval_seconds": 300,
}
HARD_LIMIT_BOUNDS = {
    "max_cpu_percent": (1, 100),
    "max_payload_bytes": (1, 10 * 1024 * 1024),
    "min_poll_interval_seconds": (60, 86400),
}
FORBIDDEN_SECRET_KEY_NAMES = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "serial_number",
        "private_key",
        "secret",
        "token",
    }
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with pre-registered sys.modules."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent_t01 = _load_module("uad_e16_wp02_st02_parent_security_architecture", PARENT_T01_PATH)
fah_gate = _load_module("uad_e16_wp02_st02_fah_discovery_gate", FAH_GATE_PATH)
fah_consent = _load_module("uad_e16_wp02_st02_fah_workload_consent", FAH_CONSENT_PATH)
boinc_client = _load_module("uad_e16_wp02_st02_boinc_rpc_client", BOINC_CLIENT_PATH)


def _load_arch_model() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_threat_model() -> dict[str, Any]:
    return json.loads(THREAT_FIXTURE_PATH.read_text(encoding="utf-8"))


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_json_keys(payload: Any, found: set[str]) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            found.add(str(key).lower())
            _collect_json_keys(value, found)
    elif isinstance(payload, list):
        for item in payload:
            _collect_json_keys(item, found)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _strip_md_code(cell: str) -> str:
    text = cell.strip()
    if text.startswith("`") and text.endswith("`") and len(text) >= 2:
        return text[1:-1]
    return text


def _parse_defensive_defaults_table(doc_text: str) -> dict[str, dict[str, str]]:
    """Parse Section 4 defensive-defaults table from docs/security/architecture.md."""
    section_match = re.search(
        r"## 4\. Defensive defaults and capability states.*?(?=\n## |\Z)",
        doc_text,
        flags=re.DOTALL,
    )
    assert section_match is not None, "Missing Section 4 in docs/security/architecture.md"
    section = section_match.group(0)
    rows: dict[str, dict[str, str]] = {}
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != 3:
            continue
        if cells[0] in {"Setting", "---"} or set(cells[0]) <= {"-"}:
            continue
        setting = _strip_md_code(cells[0])
        rows[setting] = {
            "default_value": cells[1],
            "explicit_change_required": cells[2],
        }
    return rows


def evaluate_collector_config(
    defaults: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    """Fail-closed dry-run evaluator for collector defensive defaults and overrides."""
    if not isinstance(config, dict):
        return {"valid": False, "reason": "missing_required_settings"}

    required = ("tenant_id", "device_id", "schema_version", "limits")
    if any(field not in config or config[field] is None for field in required):
        return {"valid": False, "reason": "missing_required_settings"}

    tenant_id = config["tenant_id"]
    device_id = config["device_id"]
    if (
        not isinstance(tenant_id, str)
        or not UUID_RE.fullmatch(tenant_id)
        or not isinstance(device_id, str)
        or not UUID_RE.fullmatch(device_id)
    ):
        return {"valid": False, "reason": "invalid_identity_format"}

    schema_version = config["schema_version"]
    if not isinstance(schema_version, str) or not schema_version.strip():
        return {"valid": False, "reason": "invalid_schema_version"}

    default_limits = defaults.get("limits", {})
    limits = config["limits"]
    if not isinstance(limits, dict):
        return {"valid": False, "reason": "invalid_resource_limits"}

    for limit_key in ("max_cpu_percent", "max_payload_bytes", "min_poll_interval_seconds"):
        if limit_key not in limits or not _is_strict_int(limits[limit_key]):
            return {"valid": False, "reason": "invalid_resource_limits"}

    cpu = limits["max_cpu_percent"]
    payload_bytes = limits["max_payload_bytes"]
    poll_interval = limits["min_poll_interval_seconds"]
    if cpu <= 0 or cpu > 100 or payload_bytes <= 0 or poll_interval <= 0:
        return {"valid": False, "reason": "invalid_resource_limits"}

    limit_approvals = config.get("limit_override_approvals", [])
    if not isinstance(limit_approvals, list) or not all(
        isinstance(item, str) for item in limit_approvals
    ):
        return {"valid": False, "reason": "invalid_resource_limits"}
    limit_approval_set = set(limit_approvals)

    raised_limits: list[str] = []
    if cpu > default_limits["max_cpu_percent"]:
        raised_limits.append("max_cpu_percent")
    if payload_bytes > default_limits["max_payload_bytes"]:
        raised_limits.append("max_payload_bytes")
    if poll_interval < default_limits["min_poll_interval_seconds"]:
        raised_limits.append("min_poll_interval_seconds")

    for raised in raised_limits:
        if raised not in limit_approval_set:
            return {"valid": False, "reason": "unapproved_limit_increase"}
        low, high = HARD_LIMIT_BOUNDS[raised]
        if not (low <= limits[raised] <= high):
            return {"valid": False, "reason": "invalid_resource_limits"}

    default_caps = defaults.get("capabilities", {})
    raw_caps = config.get("capabilities")
    if raw_caps is None:
        effective_caps = dict(default_caps)
    elif not isinstance(raw_caps, dict):
        return {"valid": False, "reason": "invalid_capability_value"}
    else:
        for cap_name, cap_val in raw_caps.items():
            if cap_name not in default_caps:
                return {"valid": False, "reason": "unknown_capability_key"}
            if not isinstance(cap_val, bool):
                return {"valid": False, "reason": "invalid_capability_value"}
        effective_caps = {**default_caps, **raw_caps}

    policy_approvals = config.get("explicit_policy_approvals", [])
    if not isinstance(policy_approvals, list) or not all(
        isinstance(item, str) for item in policy_approvals
    ):
        return {"valid": False, "reason": "unapproved_capability_enablement"}
    approval_set = set(policy_approvals)

    for cap_name, enabled in effective_caps.items():
        if enabled is True:
            if cap_name not in approval_set:
                return {"valid": False, "reason": "unapproved_capability_enablement"}
            if cap_name == "compute_participation" and not (
                config.get("signed_user_opt_in") is True
                and config.get("separate_compute_credential") is True
                and config.get("compute_resource_ceiling_verified") is True
            ):
                return {"valid": False, "reason": "unapproved_capability_enablement"}

    dispositions = {
        cap_name: ("enabled" if enabled else "not_run")
        for cap_name, enabled in sorted(effective_caps.items())
    }
    unexercised = sorted(
        cap_name for cap_name, status in dispositions.items() if status == "not_run"
    )
    passive_only = all(not enabled for enabled in effective_caps.values())

    return {
        "valid": True,
        "reason": "accepted",
        "operational_approval_granted": False,
        "passive_discovery_only": passive_only,
        "effective_capabilities": effective_caps,
        "effective_limits": {
            "max_cpu_percent": cpu,
            "max_payload_bytes": payload_bytes,
            "min_poll_interval_seconds": poll_interval,
        },
        "capability_dispositions": dispositions,
        "unexercised_capabilities": unexercised,
    }


def evaluate_capability_probe(
    defaults: dict[str, Any],
    probe: dict[str, Any],
) -> dict[str, Any]:
    """Classify capability probe outcomes without collapsing unavailable into denial or empty."""
    distinction = defaults["capability_status_distinction"]
    if len({distinction["unavailable"], distinction["denied"], distinction["empty"]}) != 3:
        raise AssertionError("capability_status_distinction tokens must be distinct")

    capability_name = probe["capability"]
    platform_supported = probe.get("platform_supported")
    permitted = probe.get("permitted")
    items_observed = probe.get("items_observed")
    claimed_disposition = probe.get("claimed_disposition")

    if claimed_disposition in {"unknown", "not_run", "not_supported"} and probe.get(
        "coerce_to_observed_pass"
    ):
        return {
            "capability": capability_name,
            "allowed": False,
            "observed_pass": False,
            "disposition": "rejected_fail_closed",
            "reason": "cannot_infer_observed_pass_from_unexercised_state",
            "operational_approval_granted": False,
        }

    if platform_supported is not True:
        return {
            "capability": capability_name,
            "status": distinction["unavailable"],
            "disposition": "not_supported",
            "quality_state": "partial" if probe.get("partial_fields") else "unknown",
            "unverified_fields": list(probe.get("unverified_fields", [capability_name])),
            "allowed": False,
            "observed_pass": False,
            "privilege_escalation_attempted": False,
            "operational_approval_granted": False,
        }

    if permitted is not True:
        return {
            "capability": capability_name,
            "status": distinction["denied"],
            "disposition": "expected_fail_blocked",
            "quality_state": "unknown",
            "unverified_fields": list(probe.get("unverified_fields", [capability_name])),
            "allowed": False,
            "observed_pass": False,
            "privilege_escalation_attempted": False,
            "operational_approval_granted": False,
        }

    if items_observed == 0:
        return {
            "capability": capability_name,
            "status": distinction["empty"],
            "disposition": "observed_pass",
            "quality_state": "observed",
            "unverified_fields": [],
            "allowed": True,
            "observed_pass": True,
            "privilege_escalation_attempted": False,
            "operational_approval_granted": False,
        }

    return {
        "capability": capability_name,
        "status": "observed_present",
        "disposition": "observed_pass",
        "quality_state": "observed",
        "unverified_fields": [],
        "allowed": True,
        "observed_pass": True,
        "privilege_escalation_attempted": False,
        "operational_approval_granted": False,
    }


def build_offline_capability_report(
    defaults: dict[str, Any],
    config: dict[str, Any],
    probes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate an in-memory offline capability verification report without disk writes."""
    config_decision = evaluate_collector_config(defaults, config)
    probe_outcomes = [evaluate_capability_probe(defaults, probe) for probe in probes]
    not_supported_probes = sorted(
        out["capability"] for out in probe_outcomes if out["disposition"] == "not_supported"
    )
    return {
        "config_decision": config_decision,
        "operational_approval_granted": False,
        "passive_discovery_only": config_decision.get("passive_discovery_only", True),
        "unexercised_capabilities": config_decision.get("unexercised_capabilities", []),
        "not_supported_capabilities": not_supported_probes,
        "probe_outcomes": probe_outcomes,
        "mutated_files": [],
    }


def _baseline_valid_config() -> dict[str, Any]:
    return {
        "tenant_id": "a1111111-1111-4111-8111-111111111111",
        "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
        "schema_version": "1.0.0",
        "explicit_policy_approvals": [],
        "capabilities": {
            "compute_participation": False,
            "new_benchmark_execution": False,
            "raw_serial_collection": False,
            "remote_query_push": False,
            "dormant_integrations": False,
        },
        "limits": {
            "max_cpu_percent": 5,
            "max_payload_bytes": 262144,
            "min_poll_interval_seconds": 300,
        },
    }


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert DOC_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert PARENT_T01_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()

    model = _load_arch_model()
    assert "UAD-E16-WP02-T01-ST02" in model["issue_refs"]
    assert "UAD-E16-WP02-T01" in model["issue_refs"]
    assert model["synthetic_only"] is True
    assert model["contains_real_pii_or_serials"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in parent_t01.SECRET_PATTERNS:
        assert not pattern.search(raw), f"fixture contains {label}"

    keys: set[str] = set()
    _collect_json_keys(model, keys)
    assert not (FORBIDDEN_SECRET_KEY_NAMES & keys)

    # Execute parent T01 verification functions directly.
    parent_t01.test_passive_defensive_defaults_align_with_threat_model()
    parent_t01.test_negative_configuration_cases_fail_closed()
    parent_t01.test_only_allowed_collector_path_is_declared_chain()
    parent_t01.test_catalogs_reject_device_uuids_and_unit_serials()
    parent_t01.test_zero_raw_value_copying()
    parent_t01.test_fixture_is_synthetic_without_pii_serials_or_secrets()


def test_markdown_section4_matches_defensive_defaults_fixture() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    model = _load_arch_model()
    defaults = model["defensive_defaults"]

    assert "UAD-E16-WP02-T01-ST02" in doc_text
    assert "#1186" in doc_text

    table = _parse_defensive_defaults_table(doc_text)
    expected_settings = {
        *(f"capabilities.{name}" for name in defaults["capabilities"]),
        *(f"limits.{name}" for name in defaults["limits"]),
    }
    assert set(table) == expected_settings

    for cap_name, cap_default in defaults["capabilities"].items():
        row = table[f"capabilities.{cap_name}"]
        assert cap_default is False
        assert "`false`" in row["default_value"], cap_name
        assert row["explicit_change_required"], cap_name

    for limit_name, limit_default in defaults["limits"].items():
        row = table[f"limits.{limit_name}"]
        assert f"`{limit_default}`" in row["default_value"], limit_name
        assert row["explicit_change_required"], limit_name

    distinction = defaults["capability_status_distinction"]
    assert distinction["distinct"] is True
    for token in (distinction["unavailable"], distinction["denied"], distinction["empty"]):
        assert f"`{token}`" in doc_text

    for phrase in ("Absent required fields", "Invalid settings", "Unapproved capability enablement"):
        assert phrase in doc_text


def test_defensive_defaults_all_optional_capabilities_off_and_limits_bounded() -> None:
    model = _load_arch_model()
    defaults = model["defensive_defaults"]

    capabilities = defaults["capabilities"]
    assert set(capabilities) == EXPECTED_OPTIONAL_CAPABILITIES
    for cap_name, value in capabilities.items():
        assert value is False, f"{cap_name} must default to False"

    assert defaults["limits"] == EXPECTED_LIMIT_DEFAULTS
    assert 0 < defaults["limits"]["max_cpu_percent"] <= 100
    assert defaults["limits"]["max_payload_bytes"] > 0
    assert defaults["limits"]["min_poll_interval_seconds"] > 0

    baseline = _baseline_valid_config()
    decision = evaluate_collector_config(defaults, baseline)
    assert decision["valid"] is True
    assert decision["reason"] == "accepted"
    assert decision["operational_approval_granted"] is False
    assert decision["passive_discovery_only"] is True
    assert decision["unexercised_capabilities"] == sorted(EXPECTED_OPTIONAL_CAPABILITIES)
    assert all(
        status == "not_run" for status in decision["capability_dispositions"].values()
    )

    # Omitting optional capabilities map inherits all-off defensive defaults.
    minimal = copy.deepcopy(baseline)
    del minimal["capabilities"]
    minimal_decision = evaluate_collector_config(defaults, minimal)
    assert minimal_decision["valid"] is True
    assert minimal_decision["passive_discovery_only"] is True
    assert minimal_decision["effective_capabilities"] == capabilities


@pytest.mark.parametrize(
    "case",
    _load_arch_model()["negative_config_cases"],
    ids=lambda c: c["case_id"],
)
def test_fixture_negative_config_cases_fail_closed(case: dict[str, Any]) -> None:
    defaults = _load_arch_model()["defensive_defaults"]
    outcome = evaluate_collector_config(defaults, case["config"])
    assert case["expected_valid"] is False
    assert outcome["valid"] is False, case["case_id"]
    assert outcome["reason"] == case["expected_reason"], (case["case_id"], outcome)


def test_dry_run_negative_configs_absent_invalid_and_unapproved_fail_closed() -> None:
    defaults = _load_arch_model()["defensive_defaults"]
    base = _baseline_valid_config()

    # 1. Absent each required field fails closed.
    for required_field in ("tenant_id", "device_id", "schema_version", "limits"):
        cfg = copy.deepcopy(base)
        del cfg[required_field]
        res = evaluate_collector_config(defaults, cfg)
        assert res == {"valid": False, "reason": "missing_required_settings"}, required_field

    # 2. Invalid UUID formats or empty schema_version fail closed.
    for id_field in ("tenant_id", "device_id"):
        cfg = copy.deepcopy(base)
        cfg[id_field] = "not-a-valid-uuid"
        res = evaluate_collector_config(defaults, cfg)
        assert res == {"valid": False, "reason": "invalid_identity_format"}, id_field

    bad_schema = copy.deepcopy(base)
    bad_schema["schema_version"] = ""
    assert evaluate_collector_config(defaults, bad_schema) == {
        "valid": False,
        "reason": "invalid_schema_version",
    }

    # 3. Unknown capability key and non-boolean capability value fail closed.
    unknown_cap = copy.deepcopy(base)
    unknown_cap["capabilities"]["unregistered_capability"] = True
    assert evaluate_collector_config(defaults, unknown_cap) == {
        "valid": False,
        "reason": "unknown_capability_key",
    }

    non_bool_cap = copy.deepcopy(base)
    non_bool_cap["capabilities"]["remote_query_push"] = "true"
    assert evaluate_collector_config(defaults, non_bool_cap) == {
        "valid": False,
        "reason": "invalid_capability_value",
    }

    # 4. Invalid resource limits (zero, negative, >100% CPU, booleans) fail closed.
    invalid_limit_mutations: list[tuple[str, Any]] = [
        ("max_cpu_percent", 0),
        ("max_cpu_percent", -5),
        ("max_cpu_percent", 101),
        ("max_cpu_percent", True),
        ("max_payload_bytes", 0),
        ("max_payload_bytes", -256),
        ("min_poll_interval_seconds", 0),
        ("min_poll_interval_seconds", -60),
    ]
    for limit_key, bad_value in invalid_limit_mutations:
        cfg = copy.deepcopy(base)
        cfg["limits"][limit_key] = bad_value
        res = evaluate_collector_config(defaults, cfg)
        assert res == {"valid": False, "reason": "invalid_resource_limits"}, (
            limit_key,
            bad_value,
        )

    # 5. Raising resource limits without explicit limit_override_approvals fails closed.
    for limit_key, raised_value in (
        ("max_cpu_percent", 20),
        ("max_payload_bytes", 524288),
        ("min_poll_interval_seconds", 120),
    ):
        cfg = copy.deepcopy(base)
        cfg["limits"][limit_key] = raised_value
        res = evaluate_collector_config(defaults, cfg)
        assert res == {"valid": False, "reason": "unapproved_limit_increase"}, limit_key

    # 6. Enabling any optional capability without explicit policy approval fails closed.
    for cap_name in sorted(EXPECTED_OPTIONAL_CAPABILITIES):
        cfg = copy.deepcopy(base)
        cfg["capabilities"][cap_name] = True
        res = evaluate_collector_config(defaults, cfg)
        assert res == {"valid": False, "reason": "unapproved_capability_enablement"}, cap_name

    # 7. compute_participation with policy tag but missing opt-in/credential/ceiling fails closed.
    for missing_prereq in (
        "signed_user_opt_in",
        "separate_compute_credential",
        "compute_resource_ceiling_verified",
    ):
        cfg = copy.deepcopy(base)
        cfg["explicit_policy_approvals"] = ["compute_participation"]
        cfg["capabilities"]["compute_participation"] = True
        cfg["signed_user_opt_in"] = True
        cfg["separate_compute_credential"] = True
        cfg["compute_resource_ceiling_verified"] = True
        cfg[missing_prereq] = False
        res = evaluate_collector_config(defaults, cfg)
        assert res == {"valid": False, "reason": "unapproved_capability_enablement"}, (
            missing_prereq
        )


def test_explicit_capability_enablement_and_limit_overrides_require_policy_approval() -> None:
    defaults = _load_arch_model()["defensive_defaults"]
    base = _baseline_valid_config()

    # Valid explicit compute enablement requires policy approval + opt-in + separate credential + ceiling.
    compute_cfg = copy.deepcopy(base)
    compute_cfg["explicit_policy_approvals"] = ["compute_participation"]
    compute_cfg["capabilities"]["compute_participation"] = True
    compute_cfg["signed_user_opt_in"] = True
    compute_cfg["separate_compute_credential"] = True
    compute_cfg["compute_resource_ceiling_verified"] = True
    compute_cfg["limit_override_approvals"] = ["max_cpu_percent", "max_payload_bytes"]
    compute_cfg["limits"]["max_cpu_percent"] = 25
    compute_cfg["limits"]["max_payload_bytes"] = 524288

    res = evaluate_collector_config(defaults, compute_cfg)
    assert res["valid"] is True
    assert res["reason"] == "accepted"
    assert res["operational_approval_granted"] is False
    assert res["passive_discovery_only"] is False
    assert res["capability_dispositions"]["compute_participation"] == "enabled"
    assert res["unexercised_capabilities"] == [
        "dormant_integrations",
        "new_benchmark_execution",
        "raw_serial_collection",
        "remote_query_push",
    ]
    assert res["effective_limits"]["max_cpu_percent"] == 25
    assert res["effective_limits"]["max_payload_bytes"] == 524288


def test_capability_unavailability_denial_and_empty_remain_distinct() -> None:
    defaults = _load_arch_model()["defensive_defaults"]
    distinction = defaults["capability_status_distinction"]

    assert distinction["distinct"] is True
    assert distinction["unavailable"] == "capability_unavailable"
    assert distinction["denied"] == "permission_denied"
    assert distinction["empty"] == "observed_empty"
    assert len({distinction["unavailable"], distinction["denied"], distinction["empty"]}) == 3

    unavailable_probe = evaluate_capability_probe(
        defaults,
        {
            "capability": "ios_unmanaged_hardware_probe",
            "platform_supported": False,
            "permitted": False,
            "items_observed": None,
            "unverified_fields": ["board_revision", "device_model"],
        },
    )
    assert unavailable_probe["status"] == "capability_unavailable"
    assert unavailable_probe["disposition"] == "not_supported"
    assert unavailable_probe["quality_state"] == "unknown"
    assert unavailable_probe["allowed"] is False
    assert unavailable_probe["observed_pass"] is False
    assert unavailable_probe["privilege_escalation_attempted"] is False

    denied_probe = evaluate_capability_probe(
        defaults,
        {
            "capability": "desktop_smbios_serial_probe",
            "platform_supported": True,
            "permitted": False,
            "items_observed": None,
            "unverified_fields": ["unit_serial"],
        },
    )
    assert denied_probe["status"] == "permission_denied"
    assert denied_probe["disposition"] == "expected_fail_blocked"
    assert denied_probe["quality_state"] == "unknown"
    assert denied_probe["allowed"] is False
    assert denied_probe["observed_pass"] is False
    assert denied_probe["privilege_escalation_attempted"] is False

    empty_probe = evaluate_capability_probe(
        defaults,
        {
            "capability": "gpu_discovery_probe",
            "platform_supported": True,
            "permitted": True,
            "items_observed": 0,
        },
    )
    assert empty_probe["status"] == "observed_empty"
    assert empty_probe["disposition"] == "observed_pass"
    assert empty_probe["quality_state"] == "observed"
    assert empty_probe["allowed"] is True
    assert empty_probe["observed_pass"] is True
    assert empty_probe["unverified_fields"] == []

    # Distinct status tokens across all three outcomes.
    assert (
        len(
            {
                unavailable_probe["status"],
                denied_probe["status"],
                empty_probe["status"],
            }
        )
        == 3
    )


def test_explicit_unknown_not_run_not_supported_and_unexercised_reporting() -> None:
    defaults = _load_arch_model()["defensive_defaults"]
    baseline = _baseline_valid_config()
    probes = [
        {
            "capability": "ios_unmanaged_hardware_probe",
            "platform_supported": False,
            "permitted": False,
            "items_observed": None,
        },
        {
            "capability": "desktop_smbios_serial_probe",
            "platform_supported": True,
            "permitted": False,
            "items_observed": None,
        },
        {
            "capability": "gpu_discovery_probe",
            "platform_supported": True,
            "permitted": True,
            "items_observed": 0,
        },
    ]

    report = build_offline_capability_report(defaults, baseline, probes)
    assert report["operational_approval_granted"] is False
    assert report["passive_discovery_only"] is True
    assert report["unexercised_capabilities"] == sorted(EXPECTED_OPTIONAL_CAPABILITIES)
    assert report["not_supported_capabilities"] == ["ios_unmanaged_hardware_probe"]
    assert report["mutated_files"] == []

    # Negative control: coercing unknown/not_run/not_supported into observed_pass fails closed.
    for claimed in ("unknown", "not_run", "not_supported"):
        coerced = evaluate_capability_probe(
            defaults,
            {
                "capability": "dormant_integrations",
                "platform_supported": False,
                "permitted": False,
                "claimed_disposition": claimed,
                "coerce_to_observed_pass": True,
            },
        )
        assert coerced["allowed"] is False
        assert coerced["observed_pass"] is False
        assert coerced["disposition"] == "rejected_fail_closed"
        assert coerced["operational_approval_granted"] is False


def test_package_invariants_resource_controls_capability_reg_interface_and_scheduling() -> None:
    # 1. uad_resource_controls: workload/compute refused; hot/battery modes skip safely.
    ticks = iter([10.0, 10.5])
    controller = res_ctrl.ResourceController(
        res_ctrl.ResourceBudget(max_workers=2, max_cpu_percent=5),
        clock=lambda: next(ticks, 10.5),
    )
    workload_outcome = controller.run_adapter(
        "synthetic-compute-adapter",
        lambda: res_ctrl.AdapterMetrics(cpu_percent=1),
        kind="compute",
    )
    assert workload_outcome.kind == "refused_workload"
    assert controller.exhaustion_log()[-1].kind == "workload"

    controller.set_mode("hot")
    assert controller.run_adapter("synthetic-passive", lambda: None).kind == "skipped_hot"
    controller.set_mode("battery_constrained")
    assert controller.run_adapter("synthetic-passive", lambda: None).kind == "skipped_battery"

    # 2. uad_capability_registration: unregistered capabilities start UNKNOWN; compute/workload rejected.
    registry = cap_reg.CapabilityRegistry(consent_states={"consent-1": "active"})
    initial_states = registry.capability_states("bastet-collector")
    assert initial_states
    assert all(state == cap_reg.UNKNOWN for state in initial_states.values())

    unsigned_outcome = registry.register(
        cap_reg.CapabilityManifest(
            collector_name="bastet-collector",
            collector_version="1.0.0",
            platform="linux",
            capabilities=("passive.cpu",),
            consent_event_id="consent-1",
            source_contract_version="1.0.0",
            permissions=frozenset({"read:passive"}),
            signed=False,
        )
    )
    assert unsigned_outcome.registered is False
    assert unsigned_outcome.reason == "unsigned_descriptor"

    workload_reg_outcome = registry.register(
        cap_reg.CapabilityManifest(
            collector_name="bastet-collector",
            collector_version="1.0.0",
            platform="linux",
            capabilities=("compute.fold",),
            consent_event_id="consent-1",
            source_contract_version="1.0.0",
            permissions=frozenset({"read:passive"}),
            signed=True,
        )
    )
    assert workload_reg_outcome.registered is False
    assert workload_reg_outcome.reason == "capability_not_approved:compute.fold"

    # Partial passive registration makes ungranted approved capabilities UNSUPPORTED (distinct from UNKNOWN).
    partial_outcome = registry.register(
        cap_reg.CapabilityManifest(
            collector_name="bastet-collector",
            collector_version="1.0.0",
            platform="linux",
            capabilities=("passive.cpu",),
            consent_event_id="consent-1",
            source_contract_version="1.0.0",
            permissions=frozenset({"read:passive"}),
            signed=True,
        )
    )
    assert partial_outcome.registered is True
    partial_states = registry.capability_states("bastet-collector")
    assert partial_states["passive.cpu"] == cap_reg.SUPPORTED
    assert partial_states["passive.gpu"] == cap_reg.UNSUPPORTED

    # 3. uad_collector_interface: timeout vs unsupported distinct; probe side effects prohibited; bounds >= 0.
    assert collector_iface.OperationStatus.TIMEOUT != collector_iface.OperationStatus.UNSUPPORTED
    with pytest.raises(collector_iface.CollectorContractError):
        collector_iface.ProbeResult(status=collector_iface.OperationStatus.OK, side_effects=True)
    with pytest.raises(ValueError):
        collector_iface.Bounds(max_payload_bytes=-1)

    # 4. uad_collector_scheduling: disabled collector & revoked/off consent refuse runs; cadence bounded.
    assert sched.MIN_CADENCE_SECONDS >= 60
    cfg_disabled = sched.CollectorConfig(
        source_id="src-1", cadence_seconds=300, enabled=False, consent_state="off"
    )
    scheduler = sched.CollectorScheduler(
        configs={"src-1": cfg_disabled},
        offset_fn=lambda _dt: 0,
        jitter_fn=lambda a, _b: a,
    )
    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert scheduler.run("src-1", now, lambda: "ok") == ("refused", "collector_disabled")


def test_collector_and_tenant_job_boundary_invariants() -> None:
    defaults = _load_arch_model()["defensive_defaults"]

    # Default max_payload_bytes in defensive_defaults aligns with tenant background job default bound.
    assert defaults["limits"]["max_payload_bytes"] == tenant_job.DEFAULT_MAX_JOB_PAYLOAD_BYTES == 262144

    # Folding@home discovery gate separates read allowlist, deny-write, and unsupported unknown operations.
    assert fah_gate.gate_operation("read_info") is fah_gate.OperationPolicy.ALLOW_READ
    assert fah_gate.gate_operation("fold") is fah_gate.OperationPolicy.DENY_WRITE
    assert fah_gate.gate_operation("run_benchmarks") is fah_gate.OperationPolicy.DENY_WRITE
    assert fah_gate.gate_operation("unverified_probe_route") is fah_gate.OperationPolicy.UNSUPPORTED

    # Folding@home workload consent defaults OFF and denies compute.
    consent = fah_consent.WorkloadConsent()
    assert consent.state_of("synthetic-workload") is fah_consent.ConsentState.OFF
    assert consent.compute_authorized("synthetic-workload") is False
    assert consent.policy("synthetic-workload") is fah_consent.WorkloadPolicy.DENY_COMPUTE

    # BOINC RPC client denies benchmarks/mutating RPCs pre-wire and keeps permission_denied explicit.
    assert "run_benchmarks" in boinc_client.MUTATING_RPCS
    assert "run_benchmarks" not in boinc_client.ALLOWED_RPC_OPS
    assert boinc_client.DISPOSITION_STATUS["permission_denied"] == 403


def test_threat_model_dormant_and_unknown_capability_alignment() -> None:
    threat = _load_threat_model()
    scenarios = {s["scenario_id"]: s for s in threat["scenario_reviews"]}
    dormant = scenarios["dormant_integration_path"]
    assert dormant["enabled_by_default"] is False
    assert dormant["credentials_provisioned"] is False
    assert dormant["outbound_calls_made"] == 0
    assert dormant["expected_outcome"] == "blocked_capability_disabled_fail_closed"

    unknown_reviews = {r["case_id"]: r for r in threat["unknown_capability_reviews"]}
    assert unknown_reviews["unsupported_platform_ios_unmanaged"]["marked_safe_by_default"] is False
    assert unknown_reviews["unsupported_platform_ios_unmanaged"]["fail_closed"] is True
    assert unknown_reviews["unavailable_permission_smbios_denied"]["marked_safe_by_default"] is False
    assert unknown_reviews["unavailable_permission_smbios_denied"]["fail_closed"] is True


def test_in_memory_mutations_to_defensive_defaults_fail_contract() -> None:
    base = _load_arch_model()

    # 1. Enabling any default capability in defensive_defaults violates default-off invariant.
    mutated_cap = copy.deepcopy(base)
    mutated_cap["defensive_defaults"]["capabilities"]["remote_query_push"] = True
    assert not all(v is False for v in mutated_cap["defensive_defaults"]["capabilities"].values())

    # 2. Collapsing unavailable and denied status tokens fails distinction check.
    mutated_status = copy.deepcopy(base)
    mutated_status["defensive_defaults"]["capability_status_distinction"]["unavailable"] = (
        "permission_denied"
    )
    with pytest.raises(AssertionError):
        evaluate_capability_probe(
            mutated_status["defensive_defaults"],
            {"capability": "ios_unmanaged", "platform_supported": False},
        )

    # 3. Unbounded default limits fail bounds check.
    mutated_limits = copy.deepcopy(base)
    mutated_limits["defensive_defaults"]["limits"]["max_cpu_percent"] = 0
    assert not (0 < mutated_limits["defensive_defaults"]["limits"]["max_cpu_percent"] <= 100)


def test_three_collections_and_zero_fixture_or_doc_mutations() -> None:
    model = _load_arch_model()
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    adr_0002 = ADR_0002_PATH.read_text(encoding="utf-8")

    assert "user_data" in three_collections
    assert "hardware_catalog" in three_collections
    assert "software_catalog" in three_collections
    assert "Running a new benchmark is an explicit policy-controlled operation" in adr_0002

    assert model["schemas"]["user_data"]["tenant_isolated_rls"] is True
    for catalog in ("hardware_catalog", "software_catalog"):
        assert model["schemas"][catalog]["accepts_device_uuid"] is False
        assert model["schemas"][catalog]["accepts_unit_serial"] is False

    # Verify offline evaluation never mutates pinned docs or fixtures.
    watched = (DOC_PATH, FIXTURE_PATH, THREAT_FIXTURE_PATH, PARENT_T01_PATH)
    before = {path: _sha256_bytes(path) for path in watched}
    _ = build_offline_capability_report(
        model["defensive_defaults"],
        _baseline_valid_config(),
        [
            {"capability": "ios_unmanaged", "platform_supported": False},
            {"capability": "smbios_serial", "platform_supported": True, "permitted": False},
            {"capability": "gpu_probe", "platform_supported": True, "permitted": True, "items_observed": 0},
        ],
    )
    after = {path: _sha256_bytes(path) for path in watched}
    assert before == after
