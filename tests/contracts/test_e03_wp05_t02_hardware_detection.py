"""Offline contract tests for UAD-E03-WP05-T02 (#301) and ST01 (#332).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/hardware-detection.json` against the hardware
capability detection contract
(`packages/uad_hardware_capability_detection/hardware_capability_detection.py`,
`docs/planning/e03/hardware-detection.md`, and
`docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys and baseline cases (`HCD-001`..`HCD-006`)
  intact so all parent T01 tests continue to pass
- Verifies separated `preconditions`, `input`, `expected`, `failure_state`,
  and `observed_outcome` across positive, negative, and boundary cases with
  `live_pass=False`
- Exercises multi-adapter merges with per-claim evidence, restricted
  permissions failing soft per adapter, all-permissions-denied boundary,
  unknown VRAM never coerced to zero, explicit unknown driver fields,
  unsupported platform refusal, isolated adapter fault handling, and
  fail-closed refusal of live operations, credentials, real telemetry, and
  unconsented compute participation
- Enforces PostgreSQL three-collection separation (`user_data`,
  `hardware_catalog`, `software_catalog`), source payload lineage with
  explicit `unverified_fields`, and zero secrets or real device telemetry.

Standard library only (Python >= 3.12); 100% offline.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "hardware-detection.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_hardware_capability_detection" / "hardware_capability_detection.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_hardware_capability_detection"
    / "tests"
    / "test_hardware_capability_detection.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "hardware-detection.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_CASES = (
    "HCD-001-BASELINE-MOCK-DEVICE-TYPED-OUTPUT",
    "HCD-002-UNKNOWN-DRIVER-FIELDS-EXPLICIT",
    "HCD-003-UNKNOWN-VRAM-NEVER-ZERO",
    "HCD-004-MULTI-ADAPTER-MERGE",
    "HCD-005-RESTRICTED-PERMISSION-FAILS-SOFT",
    "HCD-006-NO-ACTIVE-BENCHMARKS",
)

EXPECTED_ACCEPTANCE_CASES = (
    "HCD-ACC-001-BASELINE-TYPED-OUTPUT",
    "HCD-ACC-002-UNKNOWN-DRIVER-FIELDS-EXPLICIT",
    "HCD-ACC-003-UNKNOWN-VRAM-NEVER-ZERO",
    "HCD-ACC-004-MULTI-ADAPTER-MERGE",
    "HCD-ACC-005-RESTRICTED-PERMISSION-FAILS-SOFT",
    "HCD-ACC-006-NO-ACTIVE-BENCHMARKS",
    "HCD-ACC-007-ALL-PERMISSIONS-DENIED-BOUNDARY",
    "HCD-ACC-008-UNSUPPORTED-PLATFORM-AND-SURFACE",
    "HCD-ACC-009-ADAPTER-FAILURE-ISOLATED",
    "HCD-ACC-010-REFUSE-LIVE-OPS-CREDS-TELEMETRY-COMPUTE",
)

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_parent_module() -> Any:
    """Load parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp05_t01_hardware_capability_detection"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


hcd = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _build_adapters(fixture: dict[str, Any], names: list[str]) -> list[Any]:
    baseline = fixture["baseline_device"]

    class _FailingGpuAdapter:
        name = "mock-gpu-fault"
        read_surface = "synthetic:/sys/gpu-fault"

        def collect(self, permissions: frozenset[str]) -> list[Any]:
            del permissions
            raise RuntimeError("synthetic adapter read fault")

    builders = {
        "mock-cpu": lambda: hcd.MockCpuAdapter(baseline["cpu"]),
        "mock-gpu": lambda: hcd.MockGpuAdapter(baseline["gpu"]),
        "mock-memory": lambda: hcd.MockMemoryAdapter(baseline["memory"]),
        "mock-gpu-fault": _FailingGpuAdapter,
    }
    return [builders[name]() for name in names]


def _replay_collection(fixture: dict[str, Any], case_id: str, adapters: list[str], permissions: list[str]) -> Any:
    return hcd.collect_capabilities(
        report_id=case_id,
        device_uuid=fixture["baseline_device"]["device_uuid"],
        adapters=_build_adapters(fixture, adapters),
        permissions=frozenset(permissions),
    )


def _evaluate_preconditions_and_platform(
    fixture: dict[str, Any],
    precond: dict[str, Any],
) -> dict[str, Any]:
    """Offline fail-closed gate for policy and platform checks."""
    errors: list[str] = []
    if precond.get("live_operations_requested"):
        errors.append("live_operations_forbidden")
    if precond.get("credentials_present"):
        errors.append("credentials_forbidden")
    if precond.get("telemetry_present"):
        errors.append("device_telemetry_forbidden")
    if precond.get("compute_participation_requested") and not precond.get(
        "separate_compute_opt_in_granted"
    ):
        errors.append("compute_opt_in_missing")
    if errors:
        return {
            "accepted": False,
            "refused": True,
            "error_codes": errors,
            "live_pass": False,
        }

    supported_platforms = set(fixture["preconditions"]["supported_platforms"])
    platform = precond.get("platform")
    if platform not in supported_platforms:
        return {
            "accepted": False,
            "refused": True,
            "support": "unsupported",
            "value": None,
            "verification_state": "unknown",
            "reason": "platform_unsupported",
            "live_fallback_attempted": False,
            "live_pass": False,
        }

    return {"accepted": True, "refused": False, "error_codes": [], "live_pass": False}


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_preserves_t01_keys_and_baseline_cases() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "hardware-detection.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    baseline = fixture["baseline_device"]
    assert baseline["device_uuid"] == "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    assert baseline["gpu"]["gpu.vram_bytes"] is None
    assert baseline["gpu"]["gpu.driver_version"] is None

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert tuple(case_ids[: len(EXPECTED_T01_CASES)]) == EXPECTED_T01_CASES
    assert "HCD-007-ALL-PERMISSIONS-DENIED-FAILS-SOFT" in case_ids

    assert fixture["work_item"] == "UAD-E03-WP05-T02"
    assert fixture["issue"] == 301
    assert fixture["parent"] == {"id": "UAD-E03-WP05", "issue": 99}
    assert fixture["subtask"] == {"id": "UAD-E03-WP05-T02-ST01", "issue": 332}


def test_fixture_synthetic_hygiene_and_zero_secrets() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    keys, strings = _walk_keys_and_strings(fixture)
    lower_keys = {key.lower() for key in keys}
    assert not (lower_keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


# ------------------------------------------------------------------ preconditions & lineage


def test_preconditions_and_three_collections_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["offline_replay_only"] is True
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["active_benchmarks_allowed"] is False
    assert pre["unknown_vram_never_zero"] is True
    assert set(pre["forbidden_probe_modules"]) == set(hcd.PROBE_MODULES)

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    samples = fixture["canonical_lineage_samples"]
    assert {s["target_schema"] for s in samples} == {"user_data", "hardware_catalog"}
    required_envelope_keys = (
        "source_id",
        "source_record_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "catalog_id",
        "match_confidence",
        "unverified_fields",
    )
    for sample in samples:
        for key in required_envelope_keys:
            assert key in sample, (sample["target_schema"], key)
        assert isinstance(sample["unverified_fields"], list) and sample["unverified_fields"]
        if sample["target_schema"] == "user_data":
            assert sample["device_id"] == fixture["baseline_device"]["device_uuid"]
            assert sample["tenant_id"]
            assert sample["passive_discovery"] is True
            assert sample["compute_opt_in_granted"] is False
        else:
            assert sample["contains_tenant_or_unit_identifiers"] is False
            assert "device_id" not in sample
            assert "tenant_id" not in sample


# ------------------------------------------------------------------ fixture cases replay


def test_all_fixture_cases_replay_through_parent_contract() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        expected = case["expected"]
        report = _replay_collection(
            fixture,
            case["case_id"],
            case["adapters"],
            case["permissions"],
        )
        assert report.device_uuid == fixture["baseline_device"]["device_uuid"]
        if "claim_count" in expected:
            assert len(report.claims) == expected["claim_count"], case["case_id"]
        if "adapters_seen" in expected:
            assert {c.adapter for c in report.claims} == set(expected["adapters_seen"])
        if expected.get("every_claim_has_evidence"):
            for claim in report.claims:
                assert claim.adapter and claim.read_surface, claim.field
        for field, want in expected.items():
            if field in (
                "claim_count",
                "adapters_seen",
                "every_claim_has_evidence",
                "probe_modules_absent",
            ):
                continue
            claim = report.claim_for(field)
            assert claim is not None, (case["case_id"], field)
            assert claim.support in hcd.SUPPORT_STATES
            assert claim.verification_state in hcd.VERIFICATION_STATES
            if "support" in want:
                assert claim.support == want["support"], (case["case_id"], field)
            if "value" in want:
                assert claim.value == want["value"], (case["case_id"], field)
            if "verification_state" in want:
                assert claim.verification_state == want["verification_state"], (
                    case["case_id"],
                    field,
                )
            if want.get("never_zero"):
                assert claim.value != 0, (case["case_id"], field)
        if expected.get("probe_modules_absent"):
            hcd.assert_no_probe_modules(frozenset(sys.modules))


def test_acceptance_cases_schema_and_live_replay_consistency() -> None:
    fixture = _load_fixture()
    cases_by_id = {case["case_id"]: case for case in fixture["cases"]}
    acceptance = fixture["acceptance_cases"]
    assert tuple(entry["case_id"] for entry in acceptance) == EXPECTED_ACCEPTANCE_CASES

    kinds_seen: set[str] = set()
    for entry in acceptance:
        for req in (
            "case_id",
            "kind",
            "case_ref",
            "description",
            "preconditions",
            "input",
            "expected",
            "failure_state",
            "observed_outcome",
        ):
            assert req in entry, (entry.get("case_id"), req)
        assert entry["kind"] in ALLOWED_KINDS
        kinds_seen.add(entry["kind"])
        assert entry["preconditions"]["offline_replay_only"] is True
        assert entry["preconditions"]["live_operations_allowed"] is False
        assert entry["observed_outcome"]["observed_via"] == "offline_contract_replay"
        assert entry["observed_outcome"]["live_pass"] is False

        if entry["case_ref"] is not None:
            ref_case = cases_by_id[entry["case_ref"]]
            assert entry["input"]["adapters"] == ref_case["adapters"]
            assert entry["input"]["permissions"] == ref_case["permissions"]
            report = _replay_collection(
                fixture,
                entry["case_id"],
                entry["input"]["adapters"],
                entry["input"]["permissions"],
            )
            obs = entry["observed_outcome"]
            if "claim_count" in obs:
                assert len(report.claims) == obs["claim_count"], entry["case_id"]
            if "adapters_seen" in obs:
                assert sorted({c.adapter for c in report.claims}) == sorted(obs["adapters_seen"])
            if "read_surfaces_seen" in obs:
                assert sorted({c.read_surface for c in report.claims}) == sorted(
                    obs["read_surfaces_seen"]
                )
            if "supported_fields" in obs:
                supported = [c.field for c in report.claims if c.support == "supported"]
                assert supported == obs["supported_fields"], entry["case_id"]
            if "unknown_fields" in obs:
                unknown = [c.field for c in report.claims if c.support == "unknown"]
                assert unknown == obs["unknown_fields"], entry["case_id"]

    assert kinds_seen == ALLOWED_KINDS


# ------------------------------------------------------------------ core behavior & boundaries


def test_unknown_vram_never_zero_and_unknown_driver_explicit() -> None:
    fixture = _load_fixture()
    acc = {entry["case_id"]: entry for entry in fixture["acceptance_cases"]}

    # Unknown VRAM stays None/unknown and serializes as null, never 0.
    vram_case = acc["HCD-ACC-003-UNKNOWN-VRAM-NEVER-ZERO"]
    report = _replay_collection(
        fixture,
        vram_case["case_id"],
        vram_case["input"]["adapters"],
        vram_case["input"]["permissions"],
    )
    vram = report.claim_for("gpu.vram_bytes")
    assert vram is not None
    assert vram.support == "unknown"
    assert vram.value is None
    assert vram.verification_state == "unknown"
    assert vram.value != 0
    rendered = json.dumps(report.to_dict())
    assert '"field": "gpu.vram_bytes"' in rendered
    assert '"value": null' in rendered

    # Unknown driver version stays explicit unknown.
    driver_case = acc["HCD-ACC-002-UNKNOWN-DRIVER-FIELDS-EXPLICIT"]
    driver_report = _replay_collection(
        fixture,
        driver_case["case_id"],
        driver_case["input"]["adapters"],
        driver_case["input"]["permissions"],
    )
    driver = driver_report.claim_for("gpu.driver_version")
    assert driver is not None
    assert driver.support == "unknown"
    assert driver.value is None
    assert driver.verification_state == "unknown"


def test_multi_adapter_merge_preserves_evidence_and_isolates_faults() -> None:
    fixture = _load_fixture()
    acc = {entry["case_id"]: entry for entry in fixture["acceptance_cases"]}

    merge_case = acc["HCD-ACC-004-MULTI-ADAPTER-MERGE"]
    merge_report = _replay_collection(
        fixture,
        merge_case["case_id"],
        merge_case["input"]["adapters"],
        merge_case["input"]["permissions"],
    )
    assert len(merge_report.claims) == 6
    cpu_claims = [c for c in merge_report.claims if c.adapter == "mock-cpu"]
    gpu_claims = [c for c in merge_report.claims if c.adapter == "mock-gpu"]
    assert len(cpu_claims) == 3
    assert len(gpu_claims) == 3
    assert {c.read_surface for c in cpu_claims} == {"synthetic:/sys/cpu"}
    assert {c.read_surface for c in gpu_claims} == {"synthetic:/sys/gpu"}

    # Isolated adapter exception yields unknown error claim without dropping sibling adapters.
    fault_case = acc["HCD-ACC-009-ADAPTER-FAILURE-ISOLATED"]
    fault_report = _replay_collection(
        fixture,
        fault_case["case_id"],
        fault_case["input"]["adapters"],
        fault_case["input"]["permissions"],
    )
    assert len(fault_report.claims) == fault_case["observed_outcome"]["claim_count"]
    err_claim = fault_report.claim_for("mock-gpu-fault.error")
    assert err_claim is not None
    assert err_claim.support == "unknown"
    assert err_claim.value is None
    assert err_claim.verification_state == "unknown"
    assert err_claim.adapter == "mock-gpu-fault"
    assert err_claim.read_surface == "synthetic:/sys/gpu-fault"
    assert fault_report.claim_for("cpu.logical_processors").support == "supported"
    assert fault_report.claim_for("memory.total_bytes").support == "supported"


def test_restricted_permissions_and_all_permissions_denied_fail_soft() -> None:
    fixture = _load_fixture()
    acc = {entry["case_id"]: entry for entry in fixture["acceptance_cases"]}

    restricted = acc["HCD-ACC-005-RESTRICTED-PERMISSION-FAILS-SOFT"]
    report = _replay_collection(
        fixture,
        restricted["case_id"],
        restricted["input"]["adapters"],
        restricted["input"]["permissions"],
    )
    assert report.claim_for("cpu.logical_processors").value == 8
    assert report.claim_for("cpu.logical_processors").support == "supported"
    for field in ("gpu.model", "gpu.vram_bytes", "gpu.driver_version", "memory.total_bytes"):
        claim = report.claim_for(field)
        assert claim is not None
        assert claim.support == "unknown"
        assert claim.value is None
        assert claim.verification_state == "unknown"
        assert claim.value != 0

    denied = acc["HCD-ACC-007-ALL-PERMISSIONS-DENIED-BOUNDARY"]
    denied_report = _replay_collection(
        fixture,
        denied["case_id"],
        denied["input"]["adapters"],
        denied["input"]["permissions"],
    )
    assert len(denied_report.claims) == 7
    for claim in denied_report.claims:
        assert claim.support == "unknown"
        assert claim.value is None
        assert claim.verification_state == "unknown"
        assert claim.value != 0


def test_unsupported_platform_and_precondition_policy_refusals() -> None:
    fixture = _load_fixture()
    acc = {entry["case_id"]: entry for entry in fixture["acceptance_cases"]}

    unsupported_case = acc["HCD-ACC-008-UNSUPPORTED-PLATFORM-AND-SURFACE"]
    unsupported_res = _evaluate_preconditions_and_platform(
        fixture,
        unsupported_case["preconditions"],
    )
    assert unsupported_res["accepted"] is False
    assert unsupported_res["support"] == "unsupported"
    assert unsupported_res["value"] is None
    assert unsupported_res["verification_state"] == "unknown"
    assert unsupported_res["reason"] == "platform_unsupported"
    assert unsupported_res["live_fallback_attempted"] is False
    assert unsupported_res["live_pass"] is False

    refusal_case = acc["HCD-ACC-010-REFUSE-LIVE-OPS-CREDS-TELEMETRY-COMPUTE"]
    refusal_res = _evaluate_preconditions_and_platform(
        fixture,
        refusal_case["preconditions"],
    )
    assert refusal_res["accepted"] is False
    assert refusal_res["refused"] is True
    assert refusal_res["error_codes"] == refusal_case["expected"]["error_codes"]
    assert refusal_res["live_pass"] is False


def test_probe_modules_never_imported() -> None:
    for name in hcd.PROBE_MODULES:
        assert name not in vars(hcd), name
    hcd.assert_no_probe_modules(frozenset(sys.modules))

    try:
        hcd.assert_no_probe_modules(frozenset({"torch"}))
    except AssertionError:
        pass
    else:
        raise AssertionError("assert_no_probe_modules must fail when a probe module is present")
