"""Offline stdlib-only contract tests for UAD-E19-WP09-T01 (#1418) and ST01 (#1439).

Verifies ``docs/platforms/support.md`` and its synthetic fixture
``tests/fixtures/platform-support/e19-wp09/collector-capabilities-matrix.json``
via ``tests/contracts/e19_wp09_publish_tested_untested_collecto.py`` and live
offline replay of the repository's collector contracts:

  - Every support cell is backed by scoped evidence or labeled ``unverified``
    (``not-yet-verified``); ``unsupported`` stays strictly distinct from
    ``failed`` and ``unverified``.
  - Compares the matrix against approved local fixture receipts and native F3
    receipt states, ensuring skipped/``not_run`` tests never infer native.
  - Verifies ST01 permission labels: every platform lists device policy,
    approved least privilege, permission refusal behavior, and browser or
    background restrictions per source, plus fixture-to-native evidence tags and
    explicit representation of missing native receipts.
  - Enforces PostgreSQL three-collection isolation (``user_data`` vs shared
    catalogs), preserved payload lineage, and separate compute opt-in.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "platforms" / "support.md"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "platform-support"
    / "e19-wp09"
    / "collector-capabilities-matrix.json"
)
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp09_publish_tested_untested_collecto.py"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from disk, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


VERIFIER = _load_module("e19_wp09_publish_tested_untested_collecto", VERIFIER_PATH)
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


def test_deliverable_end_to_end_verification() -> None:
    """Verify full parity across docs/platforms/support.md, fixture, and pinned sources."""
    result = VERIFIER.evaluate_support_deliverable(
        DOC_TEXT, FIXTURE, PLATFORM_MATRIX, OBS_SCHEMA, ROOT
    )
    assert result["valid"] is True
    assert result["platforms_covered"] == 22
    assert result["operational_approval_granted"] is False
    assert result["counts"]["support_rows"] == 28
    assert result["counts"]["permission_rows"] == 10
    assert result["counts"]["reconciliation_rows"] == 11


def test_markdown_links_and_hygiene() -> None:
    """All local markdown links resolve inside repo; zero secrets or local paths."""
    for target_text in (DOC_TEXT, FIXTURE_PATH.read_text(encoding="utf-8")):
        assert not LOCAL_PATH_RE.search(target_text)
        for rx, label in SECRET_PATTERNS:
            assert not rx.search(target_text), label

    md_links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
    local_links = [lnk for lnk in md_links if not lnk.startswith(("http://", "https://", "#"))]
    assert len(local_links) >= 20
    for rel in local_links:
        clean_rel = rel.split("#", 1)[0]
        resolved = (DOC_PATH.parent / clean_rel).resolve()
        assert resolved.exists(), f"broken markdown link: {rel} -> {resolved}"


def test_required_core_platforms_and_platform_matrix_alignment() -> None:
    """All 6 required platform families and all 22 platform-matrix entries are covered."""
    required_platforms = {
        "Windows x86-64",
        "Windows ARM64",
        "Linux x86-64",
        "Linux ARM64",
        "macOS Intel",
        "macOS Apple Silicon",
        "Android",
        "iPhone",
        "iPad",
        "Network devices",
    }
    covered = {row["platform"] for row in FIXTURE["support_matrix"]}
    assert required_platforms <= covered
    assert {entry["platform"] for entry in PLATFORM_MATRIX["platforms"]} == covered
    for entry in PLATFORM_MATRIX["platforms"]:
        assert entry["status"] == "not-yet-verified"
        assert entry["evidence"] is None


def test_dual_source_and_observation_v1_lineage_alignment() -> None:
    """Synthetic observation example matches dual-source.json and schemas/observations/v1.json."""
    sample = FIXTURE["synthetic_samples"]["observation_v1_user_data"]
    assert sample == DUAL_SOURCE[0]
    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample["catalog_id"] is None
    assert sample["match_confidence"] is None


def test_android_and_apple_mdm_and_network_and_desktop_contracts_offline() -> None:
    """Replay offline collector modules to confirm refusal vs unsupported vs user_data isolation."""
    android_reg = _load_module(
        "uad_e19_wp09_android_registry",
        ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
    )
    serial_res = android_reg.resolve_capability(
        "build_serial", api_level=35, target_sdk=35, permissions=(), enrollment="none"
    )
    assert serial_res["status"] == "restricted"
    assert serial_res["inferred"] is False
    assert serial_res["evidence"]["reason_code"] == "os_permission_limited"
    ctrl_res = android_reg.resolve_capability(
        "device_control", api_level=35, target_sdk=35, permissions=(), enrollment="device_owner"
    )
    assert ctrl_res["status"] == "unsupported"
    assert ctrl_res["evidence"]["reason_code"] == "passive_phase1_violation"

    apple_mdm_dir = ROOT / "collectors" / "apple" / "mdm"
    if str(apple_mdm_dir) not in sys.path:
        sys.path.insert(0, str(apple_mdm_dir))
    apple_mdm = _load_module("uad_e19_wp09_apple_mdm", apple_mdm_dir / "apple_mdm.py")
    apple_fixtures = json.loads((apple_mdm_dir / "fixtures.json").read_text(encoding="utf-8"))
    base_scope = apple_fixtures["base_scope"]
    cases_by_id = {c["id"]: c for c in apple_fixtures["cases"]}

    erase_case = cases_by_id["unsupported-device-control-command"]
    erase_res = apple_mdm.parse_inventory_response(
        erase_case["response"],
        apple_mdm.QueryScope(**{**base_scope, **erase_case.get("scope", {}), "command": erase_case["command"]}),
    )
    assert erase_res.status == "unsupported"
    assert erase_res.to_dict()["zero_device_control_commands"] is True

    byod_denied_case = cases_by_id["byod-installed-applications-not-managed-only"]
    byod_denied_res = apple_mdm.parse_inventory_response(
        byod_denied_case["response"],
        apple_mdm.QueryScope(
            **{**base_scope, **byod_denied_case.get("scope", {}), "command": byod_denied_case["command"]}
        ),
    )
    assert byod_denied_res.status == "denied"
    assert "managed_apps_only_required" in byod_denied_res.partial_reasons

    byod_unexp_case = cases_by_id["byod-unexpected-hardware-identifiers"]
    byod_unexp_res = apple_mdm.parse_inventory_response(
        byod_unexp_case["response"],
        apple_mdm.QueryScope(
            **{**base_scope, **byod_unexp_case.get("scope", {}), "command": byod_unexp_case["command"]}
        ),
    )
    assert byod_unexp_res.status == "partial"
    assert "unexpected_hardware_identifiers" in byod_unexp_res.partial_reasons
    assert "SerialNumber" not in byod_unexp_res.device_information

    net_import = _load_module(
        "uad_e19_wp09_network_import",
        ROOT / "collectors" / "network" / "import" / "inventory_import.py",
    )
    net_cases = json.loads(
        (ROOT / "tests" / "fixtures" / "uad" / "e11" / "network" / "import" / "cases.json").read_text(
            encoding="utf-8"
        )
    )
    signing_key = net_cases["signing_keys"]["synthetic-test-key-owner-export-01"].encode("utf-8")
    baseline = copy.deepcopy(net_cases["baseline_export"])
    canonical_bytes = json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode("utf-8")
    baseline["signature"] = hmac.new(signing_key, canonical_bytes, hashlib.sha256).hexdigest()
    ok_net = net_import.import_inventory(baseline, signature_key=signing_key)
    assert ok_net["valid"] is True
    for cat_rec in ok_net["catalog_records"]:
        assert "SYNTH-SN-EXAMPLE-0001" not in json.dumps(cat_rec)
        assert "02:00:00:00:01:01" not in json.dumps(cat_rec)

    bad_snmp = copy.deepcopy(net_cases["baseline_export"])
    bad_snmp["protocol"]["version"] = 2
    bad_bytes = json.dumps(bad_snmp, sort_keys=True, separators=(",", ":")).encode("utf-8")
    bad_snmp["signature"] = hmac.new(signing_key, bad_bytes, hashlib.sha256).hexdigest()
    bad_net = net_import.import_inventory(bad_snmp, signature_key=signing_key)
    assert bad_net["valid"] is False
    assert any(err["code"] == "insecure_transport" for err in bad_net["errors"])

    boinc_client = _load_module(
        "uad_e19_wp09_boinc",
        ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py",
    )
    assert "run_benchmarks" in boinc_client.MUTATING_RPCS
    assert "get_host_info" in boinc_client.ALLOWED_RPC_OPS

    fah_client = _load_module(
        "uad_e19_wp09_fah",
        ROOT / "collectors" / "foldingathome" / "client.py",
    )
    assert fah_client.classify_cmd("state", "fold") == fah_client.Policy.DENY_BY_DEFAULT

    fleet_assessment = _load_module(
        "uad_e19_wp09_fleet",
        ROOT / "collectors" / "fleet" / "assessment.py",
    )
    assert fleet_assessment.observer_request_allowed("POST", "/api/v1/fleet/scripts/run") is False
    assert fleet_assessment.observer_request_allowed("GET", "/api/v1/fleet/hosts") is True


def test_negative_skipped_test_cannot_infer_native_receipt() -> None:
    """Skipped/not_run tests or missing native receipts must never infer F3-approved-native."""
    bad = copy.deepcopy(FIXTURE)
    bad["native_receipts"]["Windows x86-64"]["skipped_tests_inferred_native"] = True
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info:
        VERIFIER.verify_receipt_reconciliation(bad, PLATFORM_MATRIX, ROOT)
    assert exc_info.value.code == "skipped_test_inferred_native"

    bad_tag = copy.deepcopy(FIXTURE)
    bad_tag["support_matrix"][0]["evidence_tag"] = "F3-approved-native"
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info2:
        VERIFIER.verify_support_matrix_rows(bad_tag, PLATFORM_MATRIX, ROOT)
    assert exc_info2.value.code == "skipped_test_inferred_native"

    bad_not_run = copy.deepcopy(FIXTURE)
    bad_not_run["evidence_reconciliation"][1]["evidence_tag"] = "F1-replay-golden"
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info3:
        VERIFIER.verify_receipt_reconciliation(bad_not_run, PLATFORM_MATRIX, ROOT)
    assert exc_info3.value.code == "skipped_test_inferred_native"


def test_negative_supported_without_scoped_evidence_fails_closed() -> None:
    """A tested_synthetic row lacking a pinned local fixture receipt is rejected."""
    bad = copy.deepcopy(FIXTURE)
    bad["support_matrix"][0]["scoped_evidence_refs"] = ["project/platform-matrix.yaml"]
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info:
        VERIFIER.verify_support_matrix_rows(bad, PLATFORM_MATRIX, ROOT)
    assert exc_info.value.code == "missing_scoped_evidence"


def test_negative_unsupported_conflated_with_failed_or_unverified() -> None:
    """Unsupported stays distinct from failed and unverified."""
    bad = copy.deepcopy(FIXTURE)
    bad["support_matrix"][0]["cell_state"] = "unsupported"
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info:
        VERIFIER.verify_support_matrix_rows(bad, PLATFORM_MATRIX, ROOT)
    assert exc_info.value.code == "unsupported_conflated_with_failed"

    bad_samples = copy.deepcopy(FIXTURE)
    bad_samples["synthetic_samples"]["permission_refusal_sample"]["cell_state"] = "unsupported"
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info2:
        VERIFIER.verify_three_collections_and_passive_boundaries(bad_samples, OBS_SCHEMA)
    assert exc_info2.value.code == "unsupported_conflated_with_failed"


def test_negative_missing_permission_label_fields_and_missing_receipt_fields() -> None:
    """Missing least privilege, refusal behavior, browser/background limits, or missing receipt reason fails."""
    for field in (
        "device_policy",
        "least_privilege",
        "permission_refusal_behavior",
        "browser_or_background_restrictions",
    ):
        bad = copy.deepcopy(FIXTURE)
        bad["permission_labels"][0][field] = ""
        with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info:
            VERIFIER.verify_permission_labels(bad, PLATFORM_MATRIX)
        assert exc_info.value.code == "missing_permission_label_fields"

    bad_rec = copy.deepcopy(FIXTURE)
    bad_rec["native_receipts"]["Android"]["next_action"] = ""
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info2:
        VERIFIER.verify_receipt_reconciliation(bad_rec, PLATFORM_MATRIX, ROOT)
    assert exc_info2.value.code == "invalid_missing_receipt"


def test_negative_three_collections_and_passive_and_digest_and_coverage() -> None:
    """Reject catalog unit leaks, compute_opt_in enabled, digest drift, and missing platforms."""
    bad_cat = copy.deepcopy(FIXTURE)
    bad_cat["synthetic_samples"]["catalog_projection_sample"]["SerialNumber"] = "EXAMPLE-SERIAL-LEAK"
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info:
        VERIFIER.verify_three_collections_and_passive_boundaries(bad_cat, OBS_SCHEMA)
    assert exc_info.value.code == "unit_identifier_in_catalog"

    bad_opt = copy.deepcopy(FIXTURE)
    bad_opt["operational_approval_granted"] = True
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info2:
        VERIFIER.verify_three_collections_and_passive_boundaries(bad_opt, OBS_SCHEMA)
    assert exc_info2.value.code == "passive_discovery_violation"

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"]["schemas/observations/v1.json"] = "sha256:" + ("0" * 64)
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info3:
        VERIFIER.verify_pinned_inputs(ROOT, bad_pin["pinned_inputs"])
    assert exc_info3.value.code == "pinned_digest_mismatch"

    bad_cov = copy.deepcopy(FIXTURE)
    bad_cov["support_matrix"] = [
        row for row in bad_cov["support_matrix"] if row["platform"] != "Network devices"
    ]
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info4:
        VERIFIER.verify_platform_coverage(bad_cov, PLATFORM_MATRIX)
    assert exc_info4.value.code == "missing_platform_coverage"


def test_osquery_adapter_replay_and_markdown_drift_controls() -> None:
    """Verify osquery replay distinguishes unsupported_for_os vs permission refusal and doc drift fails."""
    osq_dir = ROOT / "collectors" / "osquery" / "osquery-integration"
    if str(osq_dir) not in sys.path:
        sys.path.insert(0, str(osq_dir))
    _load_module("osquery_policy", osq_dir / "osquery_policy.py")
    osq_adapter = _load_module("uad_e19_wp09_osquery", osq_dir / "osquery_adapter.py")
    osq_fixture = osq_adapter.load_fixture(
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "osquery-integration.json"
    )
    results = osq_adapter.replay(osq_fixture)
    dispositions = {r.disposition for r in results}
    assert osq_adapter.ACCEPTED in dispositions
    assert osq_adapter.UNSUPPORTED_FOR_OS in dispositions
    assert osq_adapter.OS_PERMISSION_LIMITED in dispositions
    assert osq_adapter.UNSUPPORTED_FOR_OS != osq_adapter.OS_PERMISSION_LIMITED

    drifted = copy.deepcopy(FIXTURE)
    drifted["support_matrix"][0]["evidence_tag"] = "none-unverified"
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info:
        VERIFIER.verify_markdown_parity(DOC_TEXT, drifted, ROOT)
    assert exc_info.value.code == "capability_matrix_drift"

    drifted_doc = DOC_TEXT.replace("`CAP-WIN-X64-BOINC`", "`CAP-WIN-X64-MUTATED`", 1)
    with pytest.raises(VERIFIER.SupportMatrixValidationError) as exc_info2:
        VERIFIER.verify_markdown_parity(drifted_doc, FIXTURE, ROOT)
    assert exc_info2.value.code == "capability_matrix_drift"
