"""Contract tests for UAD-E11-WP05-T01-ST01 (#795): offline iOS discovery fixtures.

Exercises every synthetic unmanaged, BYOD, supervised, restricted-field,
bounded-probe, malformed, and negative-control fixture under
``tests/fixtures/uad/e11/apple/ios/`` against the parent iOS capability policy
and adapter under ``collectors/apple/ios/`` (UAD-E11-WP05-T01).

100% offline, Python 3.12+ stdlib + pytest only, synthetic data only.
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
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
IOS_COLLECTOR_DIR = ROOT / "collectors" / "apple" / "ios"
POLICY_PATH = IOS_COLLECTOR_DIR / "e11_wp05_ios_capability_policy.py"
ADAPTER_PATH = IOS_COLLECTOR_DIR / "e11_wp05_ios_capability_adapter.py"
DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-05-apple-ios.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "apple" / "ios"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUTS_PATH = FIXTURE_DIR / "expected-outputs.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("uad_e11_wp05_st01_ios_capability_policy", POLICY_PATH)
adapter = _load_module("uad_e11_wp05_st01_ios_capability_adapter", ADAPTER_PATH)

_RAW_FIXTURES = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
_FIXTURE_DOC = adapter.load_fixture(FIXTURES_PATH)
_EXPECTED_OUTPUTS = json.loads(EXPECTED_OUTPUTS_PATH.read_text(encoding="utf-8"))
_NEGATIVE_CONTROLS = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
_OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

EXPECTED_ATTRS = {
    "status": lambda rec: rec.status,
    "partial_reasons": lambda rec: list(rec.partial_reasons),
    "device_wide_software_available": lambda rec: rec.device_wide_software[
        "device_wide_software_available"
    ],
    "installed_applications_scope": lambda rec: rec.device_wide_software[
        "installed_applications_scope"
    ],
    "device_descriptors": lambda rec: dict(rec.device_descriptors),
    "self_app_bundle": lambda rec: dict(rec.self_app_bundle),
    "restricted_fields": lambda rec: {
        k: dict(v) for k, v in rec.restricted_fields.items()
    },
    "enrollment_identifiers": lambda rec: dict(rec.enrollment_identifiers),
    "redacted_fields": lambda rec: list(rec.redacted_fields),
    "user_data_fields": lambda rec: list(rec.user_data_fields),
}


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def _apply_mutation(document: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(document)
    op = mutation["op"]
    if op == "set_top":
        mutated[mutation["key"]] = mutation["value"]
    elif op == "set_ios_capability":
        mutated["ios_capability"][mutation["key"]] = mutation["value"]
    elif op == "duplicate_case_id":
        mutated["cases"][mutation["target_index"]]["id"] = mutated["cases"][
            mutation["source_index"]
        ]["id"]
    elif op == "set_case":
        mutated["cases"][mutation["index"]][mutation["key"]] = mutation["value"]
    elif op == "set_case_expected":
        mutated["cases"][mutation["index"]]["expected"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "set_case_scope":
        mutated["cases"][mutation["index"]]["scope"][mutation["key"]] = mutation[
            "value"
        ]
    elif op == "strip_tag":
        target = mutation["tag"]
        for case in mutated["cases"]:
            case["tags"] = [tag for tag in case["tags"] if tag != target]
    else:
        raise ValueError(f"unknown mutation op: {op!r}")
    return mutated


def test_fixture_bundle_layout_synthetic_markers_and_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert FIXTURES_PATH.is_file()
    assert EXPECTED_OUTPUTS_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert POLICY_PATH.is_file()
    assert ADAPTER_PATH.is_file()
    assert DOC_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert _FIXTURE_DOC["synthetic"] is True
    assert _EXPECTED_OUTPUTS["synthetic"] is True
    assert _EXPECTED_OUTPUTS["contains_real_pii_or_serials"] is False
    assert _NEGATIVE_CONTROLS["synthetic"] is True
    assert _NEGATIVE_CONTROLS["contains_real_pii_or_serials"] is False

    meta = _FIXTURE_DOC["ios_capability"]
    assert meta["pinned_platform"] == policy.PINNED_PLATFORM
    assert meta["documentation_read_at"] == policy.DOCUMENTATION_READ_AT
    assert set(meta["project_platforms"]) == policy.PROJECT_PLATFORMS
    assert meta["platform_matrix_status"] == "not-yet-verified"

    for path in (FIXTURES_PATH, EXPECTED_OUTPUTS_PATH, NEGATIVE_CONTROLS_PATH):
        raw = path.read_text(encoding="utf-8")
        assert "BEGIN " not in raw, path.name
        assert not re.search(r"AKIA[0-9A-Z]{16}", raw), path.name
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw), path.name

    all_tags = {tag for case in _FIXTURE_DOC["cases"] for tag in case["tags"]}
    assert adapter.REQUIRED_FIXTURE_TAGS <= all_tags
    assert {"ipados", "entitled", "url_schemes", "ordinary_app", "authorized_mdm"} <= all_tags


@pytest.mark.parametrize(
    "case",
    _FIXTURE_DOC["cases"],
    ids=[case["id"] for case in _FIXTURE_DOC["cases"]],
)
def test_fixture_case_matches_expected_contract(
    case: dict[str, Any], offline_guard: None
) -> None:
    scope = adapter.build_scope(_FIXTURE_DOC["base_scope"], case["scope"])
    report = adapter.adapt_ios_device_signals(case["payload"], scope)
    expected = case["expected"]

    for attr_name, getter in EXPECTED_ATTRS.items():
        assert getter(report) == expected[attr_name], (case["id"], attr_name)

    dumped = report.to_dict()
    assert dumped["source"] == "apple_ios"
    assert dumped["collection"] == "user_data"
    assert dumped["platform_matrix_status"] == "not-yet-verified"
    assert dumped["passive_discovery_only"] is True
    assert dumped["zero_device_control_commands"] is True
    assert dumped["compute_opt_in_granted"] is False
    assert dumped["query_scope"] == scope.to_dict()
    assert report.device_wide_software["inferred"] is False
    assert report.device_wide_software["uninstall_inferred"] is False

    # Deterministic source_record_id and observation_id.
    again = adapter.adapt_ios_device_signals(case["payload"], scope)
    assert report.source_record_id == again.source_record_id
    assert (
        report.observation_envelope["observation_id"]
        == again.observation_envelope["observation_id"]
    )

    # Validate observation_envelope against schemas/observations/v1.json structure.
    env = report.observation_envelope
    assert set(_OBS_SCHEMA["required"]) <= set(env)
    assert set(env) <= set(_OBS_SCHEMA["properties"])
    for uuid_key in ("source_id", "device_id", "observation_id"):
        assert _UUID_RE.fullmatch(env[uuid_key]), (case["id"], uuid_key)
    assert env["schema_version"] == "1.0.0"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["observed_at"] == scope.queried_at
    assert env["ingested_at"] == scope.ingested_at
    assert env["quality"]["state"] in {"observed", "partial", "unknown", "conflicting"}

    if report.status in {"denied", "unsupported", "unavailable", "malformed"}:
        assert report.device_descriptors == {}
        assert report.self_app_bundle == {}
        assert report.device_wide_software["device_wide_software_available"] is False
        assert report.device_wide_software["installed_applications"] is None


@pytest.mark.parametrize(
    "case_id,expected_projection",
    sorted(_EXPECTED_OUTPUTS["expected_catalog_projections_by_case_id"].items()),
)
def test_expected_catalog_projections_match_and_stay_isolated(
    case_id: str, expected_projection: dict[str, Any], offline_guard: None
) -> None:
    by_id = {c["id"]: c for c in _FIXTURE_DOC["cases"]}
    case = by_id[case_id]
    scope = adapter.build_scope(_FIXTURE_DOC["base_scope"], case["scope"])
    report = adapter.adapt_ios_device_signals(case["payload"], scope)
    projection = adapter.catalog_projection(report)
    assert projection == expected_projection


@pytest.mark.parametrize(
    "sweep",
    _EXPECTED_OUTPUTS["expected_policy_matrix_sweeps"],
    ids=[s["id"] for s in _EXPECTED_OUTPUTS["expected_policy_matrix_sweeps"]],
)
def test_expected_policy_matrix_sweeps(sweep: dict[str, Any]) -> None:
    ctx = sweep["context"]
    all_res = policy.resolve_all(**ctx)
    assert set(all_res) == policy.CAPABILITY_IDS
    for cid, entry in all_res.items():
        assert entry["capability_id"] == cid
        assert entry["status"] in policy.CAPABILITY_DISPOSITIONS
        assert entry["inferred"] is False
        assert entry["evidence"]["os_version"] == ctx["os_version"]

    for cid, expected_status in sweep["expected_statuses"].items():
        assert all_res[cid]["status"] == expected_status, (sweep["id"], cid)


def test_redaction_url_bounds_and_restricted_field_leaks_prevented(
    offline_guard: None,
) -> None:
    by_id = {c["id"]: c for c in _FIXTURE_DOC["cases"]}

    smuggled_case = by_id["unmanaged-iphone-smuggled-hw-ids-and-secrets"]
    smuggled = adapter.adapt_ios_device_signals(
        smuggled_case["payload"],
        adapter.build_scope(_FIXTURE_DOC["base_scope"], smuggled_case["scope"]),
    )
    serialized_smuggled = json.dumps(smuggled.to_dict())
    for secret_marker in (
        "EXAMPLE-REDACTED-DEVICE-NAME",
        "SYNTH-SERIAL-UNMANAGED-0001",
        "EXAMPLE-UDID-UNMANAGED-0001",
        "SYNTH-IMEI-UNMANAGED-0001",
        "02:00:00:00:01:01",
        "02:00:00:00:01:02",
        "EXAMPLE-SHOULD-BE-DROPPED",
        "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED",
        "synth-ios-01.example.invalid",
    ):
        assert secret_marker not in serialized_smuggled

    byod_leak_case = by_id["managed-byod-ipados-leaked-hw-ids-redacted"]
    byod_leak = adapter.adapt_ios_device_signals(
        byod_leak_case["payload"],
        adapter.build_scope(_FIXTURE_DOC["base_scope"], byod_leak_case["scope"]),
    )
    serialized_byod = json.dumps(byod_leak.to_dict())
    for leaked in (
        "SYNTH-SERIAL-BYOD-NEVER-KEEP",
        "EXAMPLE-UDID-BYOD-NEVER-KEEP",
        "SYNTH-IMEI-BYOD-NEVER-KEEP",
        "SYNTH-MEID-BYOD-NEVER-KEEP",
        "02:00:00:00:01:22",
        "02:00:00:00:01:23",
        "02:00:00:00:01:24",
    ):
        assert leaked not in serialized_byod

    sup_case = by_id["managed-supervised-ios-mdm-complete"]
    sup_report = adapter.adapt_ios_device_signals(
        sup_case["payload"],
        adapter.build_scope(_FIXTURE_DOC["base_scope"], sup_case["scope"]),
    )
    serialized_sup = json.dumps(sup_report.to_dict())
    for secret_sup in (
        "EXAMPLE-PUSH-TOKEN-SUPERVISED",
        "EXAMPLE-RECOVERY-KEY-NEVER-RETAINED",
        "synth-mdm-relay.example.invalid",
        "/private/var/containers/Bundle/ExampleOne.app",
    ):
        assert secret_sup not in serialized_sup

    url_case = by_id["unmanaged-iphone-url-schemes-exceeds-50"]
    url_report = adapter.adapt_ios_device_signals(
        url_case["payload"],
        adapter.build_scope(_FIXTURE_DOC["base_scope"], url_case["scope"]),
    )
    assert url_report.url_scheme_probes is not None
    assert len(url_report.url_scheme_probes["declared_schemes"]) == 50
    assert url_report.url_scheme_probes["truncated"] is True
    assert url_report.url_scheme_probes["not_device_wide_inventory"] is True
    assert url_report.device_wide_software["device_wide_software_available"] is False


def test_catalog_projection_and_admission_isolate_user_data(
    offline_guard: None,
) -> None:
    controls = _NEGATIVE_CONTROLS["catalog_admission_controls"]
    forbidden = controls["forbidden_in_catalog_projection"]

    for case in _FIXTURE_DOC["cases"]:
        scope = adapter.build_scope(_FIXTURE_DOC["base_scope"], case["scope"])
        report = adapter.adapt_ios_device_signals(case["payload"], scope)
        projection = adapter.catalog_projection(report)
        assert projection["catalog_id"] is None
        assert projection["match_confidence"] is None
        dumped = json.dumps(projection)
        for token in forbidden:
            assert token not in dumped, (case["id"], token)

    for field in controls["user_data_only_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "user_data_only", field
    for field in controls["catalog_safe_fields"]:
        assert policy.catalog_admission(f"record.{field}") == "catalog_safe", field

    with pytest.raises(ValueError):
        policy.catalog_admission("")
    with pytest.raises(adapter.IosContractError):
        adapter.catalog_projection("not-a-report")


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_scopes"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_scopes"]],
)
def test_negative_control_invalid_scope_fails_closed(case: dict[str, Any]) -> None:
    with pytest.raises(adapter.IosContractError) as exc_info:
        adapter.build_scope(_FIXTURE_DOC["base_scope"], case["override"])
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_fixtures"],
    ids=[case["id"] for case in _NEGATIVE_CONTROLS["invalid_fixtures"]],
)
def test_negative_control_invalid_fixture_fails_closed(case: dict[str, Any]) -> None:
    mutated = _apply_mutation(_RAW_FIXTURES, case["mutation"])
    with pytest.raises(adapter.IosContractError) as exc_info:
        adapter.validate_fixture(mutated)
    assert case["expected_error"] in str(exc_info.value)


@pytest.mark.parametrize("action", _NEGATIVE_CONTROLS["refused_actions"])
def test_negative_control_passive_phase1_action_refused(
    action: str, offline_guard: None
) -> None:
    assert policy.classify_action(action) == "refused"
    cap_res = policy.resolve_capability(action, os_version="18.1")
    assert cap_res["status"] == policy.STATUS_UNSUPPORTED
    assert cap_res["inferred"] is False
    assert cap_res["evidence"]["reason_code"] == "passive_phase1_violation"

    scope = adapter.build_scope(_FIXTURE_DOC["base_scope"], {"action": action})
    report = adapter.adapt_ios_device_signals(
        {"device_descriptors": {"os_name": "iOS", "os_version": "18.1", "device_model": "iPhone"}},
        scope,
    )
    assert report.status == adapter.STATUS_UNSUPPORTED
    assert report.partial_reasons == (adapter.REASON_PASSIVE_VIOLATION,)
    assert report.to_dict()["zero_device_control_commands"] is True


@pytest.mark.parametrize("cap_id", _NEGATIVE_CONTROLS["unknown_capabilities"])
def test_negative_control_unknown_capability_unsupported(cap_id: str) -> None:
    res = policy.resolve_capability(cap_id, os_version="18.1")
    assert res["status"] == policy.STATUS_UNSUPPORTED
    assert res["inferred"] is False
    assert res["evidence"]["reason_code"] == "unknown_capability"


@pytest.mark.parametrize(
    "case",
    _NEGATIVE_CONTROLS["invalid_policy_contexts"],
    ids=[c["id"] for c in _NEGATIVE_CONTROLS["invalid_policy_contexts"]],
)
def test_negative_control_invalid_policy_context_raises(case: dict[str, Any]) -> None:
    with pytest.raises(ValueError) as exc_info:
        policy.resolve_capability(**case["kwargs"])
    assert case["expected_error"] in str(exc_info.value)
