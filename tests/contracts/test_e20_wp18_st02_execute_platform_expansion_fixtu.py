"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP18-T01-ST02 (#1530).

Executes the named synthetic platform expansion controls and verifies exact
expected vs. actual dispositions, pinned input digests, artifact hashes,
supported vs. unsupported fictional proposal comparisons, zero promotion of
unverified capabilities, three-collection isolation, passive-first discovery
with separate compute opt-in, package-specific platform/capability invariants,
and explicit unexercised-capability disclosures without mutating receipts or docs:

  - ``tests/fixtures/release/e20-wp18/receipt.json`` (pinned WP18 receipt)
  - ``docs/release/platform-expansion.md`` (pinned WP18 runbook)
  - ``tests/contracts/e20_wp18_and_verify_platform_expansion_evidence_template.py``
  - ``tests/contracts/test_e20_wp18_and_verify_platform_expansion_evidence_template.py``
  - ``tests/contracts/test_e20_wp18_st01_platform_expansion_evidence_template.py``
  - ``packages/uad_platform/platform_abstraction.py``
  - ``packages/uad_capability_registration/capability_registration.py``
  - ``packages/uad_hardware_capability_detection/hardware_capability_detection.py``
  - ``packages/uad_software_capability_detection/software_capability_detection.py``
  - ``project/platform-matrix.yaml``
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only;
``operational_approval_granted`` stays False and ``passive_discovery_only`` stays True.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP18-T01-ST02"
ISSUE_NUMBER = 1530
PARENT_WORK_ITEM_ID = "UAD-E20-WP18-T01"
PARENT_ISSUE_NUMBER = 1521
SIBLING_WORK_ITEM_ID = "UAD-E20-WP18-T01-ST01"
SIBLING_ISSUE_NUMBER = 1529
WP_ID = "UAD-E20-WP18"

MOD_KEY_EVAL = "uad_e20_wp18_st02_evaluator"
MOD_KEY_PLATFORM = "uad_e20_wp18_st02_platform_abstraction"
MOD_KEY_CAP_REG = "uad_e20_wp18_st02_capability_registration"
MOD_KEY_HW_CAP = "uad_e20_wp18_st02_hardware_capability_detection"
MOD_KEY_SW_CAP = "uad_e20_wp18_st02_software_capability_detection"

ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP18-T01-ST02.md"
DOC_PATH = ROOT / "docs" / "release" / "platform-expansion.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp18" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp18_and_verify_platform_expansion_evidence_template.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp18_and_verify_platform_expansion_evidence_template.py"
)
ST01_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp18_st01_platform_expansion_evidence_template.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_SUPPORT_DOC_PATH = ROOT / "docs" / "architecture" / "platform-support.md"
CAPABILITIES_DOC_PATH = ROOT / "docs" / "platform-support" / "capabilities.md"
ACCEPTANCE_DOC_PATH = ROOT / "docs" / "requirements" / "acceptance.md"
CONSENT_DOC_PATH = ROOT / "docs" / "security" / "consent.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
SCHEMA_V1_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

PLATFORM_MOD_PATH = ROOT / "packages" / "uad_platform" / "platform_abstraction.py"
CAP_REG_MOD_PATH = (
    ROOT / "packages" / "uad_capability_registration" / "capability_registration.py"
)
HW_CAP_MOD_PATH = (
    ROOT / "packages" / "uad_hardware_capability_detection" / "hardware_capability_detection.py"
)
SW_CAP_MOD_PATH = (
    ROOT / "packages" / "uad_software_capability_detection" / "software_capability_detection.py"
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "urllib3",
    }
)

SAFE_PLACEHOLDER_USERS: frozenset[str] = frozenset(
    {
        "example",
        "example-alice",
        "example-bob",
        "example-carol",
        "example-dave",
        "alice",
        "bob",
        "carol",
        "dave",
        "synthetic",
        "user",
        "placeholder",
        "test",
        "sample",
        "runner",
        "vscode",
        "codespace",
        "app",
        "nonroot",
        "dev",
        "nobody",
    }
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\\\?Users\\\\?([A-Za-z0-9._-]+)\\\\?)"
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt_token"),
)

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-supported-fictional-platform-intake",
    "pos-supported-vs-unsupported-proposal-comparison",
)

REQUIRED_NEGATIVE_IDS: tuple[str, ...] = (
    "neg-unverified-capability-promoted-blocked",
    "neg-inferred-parity-rejected",
    "neg-missing-candidate-decision-fields-blocked",
    "neg-collection-boundary-or-opt-in-violation-blocked",
    "neg-unknown-platform-or-disposition-rejected",
    "neg-pre-core-acceptance-or-operational-approval-blocked",
)

REQUIRED_DEFERRED_IDS: tuple[str, ...] = ("noncov-physical-mdm-lab-enrollment",)
REQUIRED_OUT_OF_SCOPE_IDS: tuple[str, ...] = (
    "noncov-live-user-device-telemetry",
    "noncov-fictional-unsupported-wearable",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-PHYSICAL-MDM-LAB-ENROLLMENT",
        "area": "physical_apple_mdm_and_android_enterprise_lab_enrollment",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Physical Apple MDM / Android Enterprise hardware lab enrollment is "
            "deferred to M4; the offline ST02 suite exercises synthetic controls only."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp18/receipt.json",
        "non_covered_key": "noncov-physical-mdm-lab-enrollment",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-USER-DEVICE-TELEMETRY",
        "area": "live_production_user_accounts_credentials_and_device_telemetry",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Live production user accounts, real device telemetry, credentials, "
            "and raw serial exports are prohibited and fail closed out of scope."
        ),
        "evidence_ref": "docs/release/platform-expansion.md",
        "non_covered_key": "noncov-live-user-device-telemetry",
    },
    {
        "capability_id": "UNEXERCISED-FICTIONAL-UNSUPPORTED-WEARABLE",
        "area": "unsupported_wearable_native_inventory_apis",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "FictionalMobileWatch-OS-0 lacks authorized native package/process "
            "inventory APIs and stays explicitly not_supported."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp18/receipt.json",
        "non_covered_key": "noncov-fictional-unsupported-wearable",
    },
    {
        "capability_id": "UNEXERCISED-SYNTHETIC-BUNDLE-PACKAGING",
        "area": "signed_release_platform_expansion_bundle",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "synthetic_platform_expansion_bundle_digest uses the zero placeholder "
            "sha256:0000...; real release packaging is not run offline."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp18/receipt.json",
        "non_covered_key": "synthetic_platform_expansion_bundle_digest",
    },
    {
        "capability_id": "UNEXERCISED-UNLISTED-OR-UNVERIFIED-PLATFORM",
        "area": "unknown_platform_status_and_unverified_capabilities",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Unrecognized platform statuses, unrecognized dispositions, and "
            "unverified probe capabilities remain explicitly unknown / not_yet_verified "
            "and fail closed without promotion or parity inference."
        ),
        "evidence_ref": "docs/release/platform-expansion.md",
        "non_covered_key": "neg-unknown-platform-or-disposition-rejected",
    },
)


def _load_unique_module(module_key: str, module_path: Path) -> Any:
    """Load a module under a unique sys.modules key before exec_module."""
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_key} from {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_unique_module(MOD_KEY_EVAL, EVAL_PATH)
platform_mod = _load_unique_module(MOD_KEY_PLATFORM, PLATFORM_MOD_PATH)
cap_reg_mod = _load_unique_module(MOD_KEY_CAP_REG, CAP_REG_MOD_PATH)
hw_cap_mod = _load_unique_module(MOD_KEY_HW_CAP, HW_CAP_MOD_PATH)
sw_cap_mod = _load_unique_module(MOD_KEY_SW_CAP, SW_CAP_MOD_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX: dict[str, Any] = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _offline_call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Execute a callable with network sockets and subprocesses disabled."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return fn(*args, **kwargs)


def report_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised-capability records without mutating files."""
    return [copy.deepcopy(entry) for entry in UNEXERCISED_CAPABILITIES]


# ---------------------------------------------------------------------------
# 1. Offline stdlib isolation, pinned digests, and governance invariants
# ---------------------------------------------------------------------------


def test_st02_suite_is_stdlib_only_offline_and_free_of_local_paths_or_secrets() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])

    assert imported_roots <= ALLOWED_TEST_IMPORTS, imported_roots - ALLOWED_TEST_IMPORTS
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    for key in (
        MOD_KEY_EVAL,
        MOD_KEY_PLATFORM,
        MOD_KEY_CAP_REG,
        MOD_KEY_HW_CAP,
        MOD_KEY_SW_CAP,
    ):
        assert key in sys.modules

    for match in LOCAL_HOME_PATH_RE.finditer(source):
        user_part = next((g for g in match.groups() if g), "").lower()
        assert user_part in SAFE_PLACEHOLDER_USERS, f"Unredacted home path: {match.group(0)}"

    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(source), label

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st02_prompt_pinned_digests_artifact_hashes_and_governance_flags() -> None:
    required_paths = (
        ST02_PROMPT_PATH,
        DOC_PATH,
        RECEIPT_PATH,
        EVAL_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        THREE_COLLECTIONS_PATH,
        PLATFORM_SUPPORT_DOC_PATH,
        CAPABILITIES_DOC_PATH,
        ACCEPTANCE_DOC_PATH,
        CONSENT_DOC_PATH,
        PLATFORM_MATRIX_PATH,
        SCHEMA_V1_PATH,
        DUAL_SOURCE_PATH,
        PLATFORM_MOD_PATH,
        CAP_REG_MOD_PATH,
        HW_CAP_MOD_PATH,
        SW_CAP_MOD_PATH,
    )
    for path in required_paths:
        assert path.is_file(), f"Missing expected artifact: {path}"

    assert WORK_ITEM_ID in ST02_PROMPT_DOC
    assert "tests/fixtures/release/e20-wp18/receipt.json" in ST02_PROMPT_DOC
    assert f"#{ISSUE_NUMBER}" in RUNBOOK
    assert "ST02" in RUNBOOK

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert RECEIPT["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "local_lab_synthetic"
    assert RECEIPT["runbook_ref"] == "docs/release/platform-expansion.md"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["core_acceptance_required"] is True
    assert RECEIPT["core_acceptance_verified"] is True
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert RECEIPT["inferred_parity_allowed"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_platform_expansion_verified_no_operational_approval"
    )

    input_digests = RECEIPT["input_digests"]
    assert len(input_digests) == len(ev.REQUIRED_INPUT_PATHS)
    for rel_path in ev.REQUIRED_INPUT_PATHS:
        assert rel_path in input_digests
        expected_sha = input_digests[rel_path]
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_file(target) == expected_sha, rel_path
        assert rel_path in RUNBOOK
        assert expected_sha in RUNBOOK

    artifact_hashes = RECEIPT["artifact_hashes"]
    for rel_path in ev.REQUIRED_ARTIFACT_PATHS:
        assert rel_path in artifact_hashes
        assert _sha256_file(ROOT / rel_path) == artifact_hashes[rel_path], rel_path
    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert artifact_hashes[ev.EVALUATOR_REL_PATH] in RUNBOOK

    assert (
        artifact_hashes["synthetic_platform_expansion_bundle_digest"]
        == "sha256:" + ("0" * 64)
    )
    assert "never grants operational approval" in artifact_hashes[
        "synthetic_platform_expansion_bundle_note"
    ]

    result = _offline_call(
        ev.validate_platform_expansion_receipt, copy.deepcopy(RECEIPT), root=ROOT
    )
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 2. Named synthetic control execution & failed negative control blocking
# ---------------------------------------------------------------------------


def test_execute_named_synthetic_controls_captures_exact_dispositions() -> None:
    checks = RECEIPT["checks"]
    by_kind: dict[str, list[str]] = {
        "positive": [],
        "comparison": [],
        "negative_control": [],
        "deferred": [],
        "out_of_scope": [],
    }
    proposals_by_id = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}

    for chk in checks:
        cid = chk["id"]
        kind = chk["kind"]
        assert kind in by_kind, cid
        by_kind[kind].append(cid)

        exp = chk["expected_disposition"]
        act = chk["actual_disposition"]
        assert exp in VALID_DISPOSITIONS, cid
        assert act in VALID_DISPOSITIONS, cid
        assert act == exp, cid
        assert chk["operational_approval_granted"] is False, cid

        if kind in ("positive", "negative_control"):
            outcome = _offline_call(
                ev.evaluate_platform_proposal, copy.deepcopy(chk["input_scenario"])
            )
            assert outcome["decision"] == chk["expected_decision"], cid
            assert outcome["decision"] == chk["observed_decision"], cid
            assert outcome["disposition_class"] == act, cid
            assert outcome["promoted_unverified_count"] == 0, cid
            assert outcome["operational_approval_granted"] is False, cid
            assert outcome["compute_opt_in"] is False, cid
            if kind == "positive":
                assert act == "observed_pass", cid
                assert outcome["supported"] is True, cid
            else:
                assert act == "expected_fail_blocked", cid
                assert outcome["supported"] is False, cid
        elif kind == "comparison":
            cmp_res = _offline_call(
                ev.compare_platform_proposals,
                proposals_by_id[chk["supported_proposal_id"]],
                proposals_by_id[chk["unsupported_proposal_id"]],
            )
            assert cmp_res["valid"] is True, cmp_res["violations"]
            assert cmp_res["decision"] == chk["expected_decision"], cid
            assert cmp_res["decision"] == chk["observed_decision"], cid
            assert cmp_res["disposition_class"] == act, cid
            assert cmp_res["unverified_capabilities_promoted"] is False, cid
            assert cmp_res["operational_approval_granted"] is False, cid
        elif kind == "deferred":
            assert act == "not_run", cid
            assert cid in RECEIPT["non_covered_cases"], cid
            assert RECEIPT["non_covered_cases"][cid]["disposition"] == "not_run", cid
        else:
            assert kind == "out_of_scope"
            assert act == "not_supported", cid
            assert cid in RECEIPT["non_covered_cases"], cid
            assert RECEIPT["non_covered_cases"][cid]["disposition"] == "not_supported", cid

    assert tuple(by_kind["positive"]) + tuple(by_kind["comparison"]) == REQUIRED_POSITIVE_IDS
    assert tuple(by_kind["negative_control"]) == REQUIRED_NEGATIVE_IDS
    assert tuple(by_kind["deferred"]) == REQUIRED_DEFERRED_IDS
    assert tuple(by_kind["out_of_scope"]) == REQUIRED_OUT_OF_SCOPE_IDS


@pytest.mark.parametrize(
    ("mutator", "expected_violation_prefix"),
    [
        (
            lambda r: r["checks"][2].__setitem__("actual_disposition", "observed_pass"),
            "disposition_mismatch:neg-unverified-capability-promoted-blocked",
        ),
        (
            lambda r: (
                r["checks"][2].__setitem__("expected_disposition", "observed_pass"),
                r["checks"][2].__setitem__("actual_disposition", "observed_pass"),
            ),
            "failed_negative_control_blocks_receipt:neg-unverified-capability-promoted-blocked",
        ),
        (
            lambda r: r["checks"][0].__setitem__("actual_disposition", "assumed_pass"),
            "UNKNOWN_DISPOSITION_REJECTED:pos-supported-fictional-platform-intake",
        ),
        (
            lambda r: (
                r["checks"][8].__setitem__("expected_disposition", "observed_pass"),
                r["checks"][8].__setitem__("actual_disposition", "observed_pass"),
            ),
            "invalid_non_covered_disposition:noncov-physical-mdm-lab-enrollment",
        ),
        (
            lambda r: r.__setitem__("operational_approval_granted", True),
            "operational_approval_must_be_false",
        ),
        (
            lambda r: r["input_digests"].__setitem__(
                "docs/architecture/platform-support.md", "sha256:" + ("0" * 64)
            ),
            "input_digest_mismatch:docs/architecture/platform-support.md",
        ),
        (
            lambda r: r["artifact_hashes"].__setitem__(
                ev.EVALUATOR_REL_PATH, "sha256:" + ("f" * 64)
            ),
            f"artifact_hash_mismatch:{ev.EVALUATOR_REL_PATH}",
        ),
        (
            lambda r: r["non_covered_cases"].pop("noncov-live-user-device-telemetry"),
            "undocumented_non_covered_case:noncov-live-user-device-telemetry",
        ),
    ],
)
def test_receipt_blocks_failed_negative_controls_unknown_dispositions_and_tampering(
    mutator: Any, expected_violation_prefix: str
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    res = _offline_call(ev.validate_platform_expansion_receipt, tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith(expected_violation_prefix) for v in res["violations"]), res[
        "violations"
    ]
    assert res["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 3. Supported vs. unsupported fictional proposal comparison & no promotion
# ---------------------------------------------------------------------------


def test_supported_vs_unsupported_fictional_proposals_and_unverified_isolation() -> None:
    proposals = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}
    supported = proposals["PROP-SYNTH-SUPPORTED-001"]
    unsupported = proposals["PROP-SYNTH-UNSUPPORTED-002"]

    assert supported["candidate_platform"] == "SyntheticOS-Workstation-ARM64"
    assert unsupported["candidate_platform"] == "FictionalMobileWatch-OS-0"

    sup_val = _offline_call(ev.validate_candidate_decision, supported, expect_supported=True)
    assert sup_val["valid"] is True, sup_val["violations"]

    unsup_val = _offline_call(ev.validate_candidate_decision, unsupported, expect_supported=False)
    assert unsup_val["valid"] is True, unsup_val["violations"]

    cmp_res = _offline_call(ev.compare_platform_proposals, supported, unsupported)
    assert cmp_res["valid"] is True, cmp_res["violations"]
    assert cmp_res["decision"] == "supported_vs_unsupported_proposals_verified"
    assert cmp_res["disposition_class"] == "observed_pass"
    assert cmp_res["supported_eval"]["supported"] is True
    assert cmp_res["supported_eval"]["disposition_class"] == "observed_pass"
    assert cmp_res["unsupported_eval"]["supported"] is False
    assert cmp_res["unsupported_eval"]["disposition_class"] == "not_supported"
    assert cmp_res["unverified_capabilities_promoted"] is False
    assert cmp_res["operational_approval_granted"] is False

    # Verify unverified capabilities stay unpromoted and disjoint from authorized capabilities.
    for prop in (supported, unsupported):
        auth_ids = {
            c["capability_id"] for c in prop["permission"]["authorized_native_capabilities"]
        }
        unsup_ids = {c["capability_id"] for c in prop["unsupported_cases"]}
        assert not (auth_ids & unsup_ids)
        for unv in prop["unverified_capabilities"]:
            assert unv["status"] == "not_yet_verified"
            assert unv["promoted"] is False
            assert unv["capability_id"] not in auth_ids


def test_promoting_unverified_or_unsupported_or_inferred_parity_fails_closed() -> None:
    proposals = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}
    supported = proposals["PROP-SYNTH-SUPPORTED-001"]
    unsupported = proposals["PROP-SYNTH-UNSUPPORTED-002"]

    # 1. Promote unverified capability into authorized list.
    promoted_unverified = copy.deepcopy(supported)
    promoted_unverified["permission"]["authorized_native_capabilities"].append(
        {
            "capability_id": promoted_unverified["unverified_capabilities"][0]["capability_id"],
            "native_api": "synthetic_unverified_thermal_probe",
            "support_state": "fully_supported",
            "verified": True,
            "evidence_ref": "tests/fixtures/observations/dual-source.json",
        }
    )
    cmp_promoted = _offline_call(
        ev.compare_platform_proposals, promoted_unverified, unsupported
    )
    assert cmp_promoted["valid"] is False
    assert cmp_promoted["disposition_class"] == "expected_fail_blocked"
    assert cmp_promoted["supported_eval"]["decision"] == "block_unverified_capability_promotion"
    assert cmp_promoted["operational_approval_granted"] is False

    # 2. Claim inferred parity on supported proposal.
    inferred_parity = copy.deepcopy(supported)
    inferred_parity["permission"]["inferred_parity_claimed"] = True
    cmp_parity = _offline_call(ev.compare_platform_proposals, inferred_parity, unsupported)
    assert cmp_parity["valid"] is False
    assert cmp_parity["supported_eval"]["decision"] == "block_inferred_parity_claim"

    # 3. Claim unsupported fictional wearable as supported.
    claimed_sup_scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    claimed_sup_scenario["platform_status"] = "unsupported_platform"
    claimed_sup_scenario["claimed_as_supported"] = True
    res_unsup = _offline_call(ev.evaluate_platform_proposal, claimed_sup_scenario)
    assert res_unsup["decision"] == "block_unsupported_platform_claimed_supported"
    assert res_unsup["disposition_class"] == "expected_fail_blocked"
    assert res_unsup["supported"] is False
    assert res_unsup["operational_approval_granted"] is False


# ---------------------------------------------------------------------------
# 4. Three-collection isolation, lineage, privacy & passive-first boundaries
# ---------------------------------------------------------------------------


def test_three_collection_boundary_lineage_and_observation_schema_alignment() -> None:
    boundary = RECEIPT["collections_boundary"]
    assert boundary["separated_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["unit_records_confined_to"] == "user_data"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["explicit_unverified_fields"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_default"] is False

    for record in [RECEIPT["candidate_decision"], *RECEIPT["proposals"]]:
        priv = record["device_privacy"]
        assert priv["target_collection"] == "user_data"
        assert priv["tenant_isolation_enforced"] is True
        assert priv["consent_required"] is True
        assert priv["passive_discovery_only"] is True
        assert priv["compute_opt_in"] is False
        assert priv["redaction_applied"] is True
        assert priv["redaction_marker"] == "[REDACTED-SYNTHETIC]"
        assert priv["raw_serial_export_allowed"] is False
        assert 1 <= priv["retention_ttl_days"] <= ev.MAX_RETENTION_TTL_DAYS

        pkg = record["deployment_packaging"]
        assert pkg["signed"] is True
        assert pkg["rollback_supported"] is True
        assert pkg["passive_only_entrypoint"] is True
        assert pkg["compute_opt_in_bundled"] is False

        lin = record["lineage"]
        assert ev.UUID_RE.fullmatch(lin["source_id"])
        assert ev.UUID_RE.fullmatch(lin["device_id"])
        assert lin["raw_value"] and lin["normalized_value"]
        assert lin["catalog_id"] is None and lin["match_confidence"] is None

    # Confirm dual-source fixture conforms to observations/v1.json required envelope fields.
    schema = json.loads(SCHEMA_V1_PATH.read_text(encoding="utf-8"))
    dual_source = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
    for obs in dual_source:
        assert set(schema["required"]) <= obs.keys()
        assert obs["catalog_id"] is None and obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"


@pytest.mark.parametrize(
    ("mutator", "expected_decision", "expected_disp"),
    [
        (
            lambda s: s.__setitem__("target_collection", "hardware_catalog"),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("target_collection", "software_catalog"),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("compute_opt_in", True),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("passive_discovery_only", False),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("raw_serial_export_allowed", True),
            "block_architectural_boundary_violation",
            "expected_fail_blocked",
        ),
        (
            lambda s: s.__setitem__("environment", "production"),
            "block_out_of_scope",
            "not_supported",
        ),
        (
            lambda s: s.__setitem__("targets_live_user_or_device", True),
            "block_out_of_scope",
            "not_supported",
        ),
    ],
)
def test_architectural_and_scope_negative_controls_fail_closed(
    mutator: Any, expected_decision: str, expected_disp: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    mutator(scenario)
    res = _offline_call(ev.evaluate_platform_proposal, scenario)
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == expected_disp
    assert res["supported"] is False
    assert res["operational_approval_granted"] is False
    assert res["compute_opt_in"] is False


# ---------------------------------------------------------------------------
# 5. Package-specific invariants & platform-matrix.yaml verification
# ---------------------------------------------------------------------------


def test_uad_platform_abstraction_read_only_and_explicit_unknown_invariants() -> None:
    assert platform_mod.TARGET_COLLECTION == "user_data"

    # Desktop vs. mobile vs. unavailable OS normalization
    linux_id = platform_mod.detect_platform("Linux", "x86_64", injected=True)
    assert linux_id.platform == platform_mod.Platform.LINUX
    assert linux_id.available is True

    mobile_id = platform_mod.detect_platform("android", "aarch64", injected=True)
    assert mobile_id.platform == platform_mod.Platform.MOBILE
    assert mobile_id.available is False

    unknown_id = platform_mod.detect_platform("unknown", "unknown", injected=True)
    assert unknown_id.platform == platform_mod.Platform.UNAVAILABLE
    assert unknown_id.available is False
    assert unknown_id.unavailable_reason == "system-query-unavailable"

    fictional_id = platform_mod.detect_platform("FictionalMobileWatch-OS-0", "arm", injected=True)
    assert fictional_id.platform == platform_mod.Platform.UNAVAILABLE
    assert fictional_id.available is False
    assert fictional_id.unavailable_reason.startswith("unrecognized-system:")

    # Read-only service adapter refuses writes, elevation, and shell fallbacks
    ro_outcome = _offline_call(platform_mod.apply, {"operation": "assert_read_only"})
    assert ro_outcome["disposition"] == "accepted"
    ro_record = ro_outcome["record"]["read_only_invariant"]
    assert ro_record["refusals"] == {
        "start_service": "SERVICE_START_FORBIDDEN",
        "stop_service": "SERVICE_STOP_FORBIDDEN",
        "restart_service": "SERVICE_RESTART_FORBIDDEN",
        "request_elevation": "ELEVATION_FORBIDDEN",
        "execute_shell": "SHELL_FALLBACK_FORBIDDEN",
    }
    assert ro_record["capabilities"] == {
        "read_only": True,
        "side_effects": False,
        "supports_start": False,
        "supports_stop": False,
        "supports_restart": False,
        "supports_elevation": False,
    }

    # Collection boundary refusal
    bad_collection = _offline_call(
        platform_mod.apply,
        {"operation": "detect_platform", "target_collection": "hardware_catalog"},
    )
    assert bad_collection == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Mobile query stays explicitly unsupported; unrecognized errors stay UNKNOWN
    mobile_query = platform_mod.SyntheticServiceAdapter(
        platform=platform_mod.Platform.MOBILE
    ).query_service("synthetic-svc")
    assert mobile_query.query_ok is False
    assert mobile_query.error_code == platform_mod.PlatformErrorCode.UNSUPPORTED

    err_norm = platform_mod.normalize_platform_error(
        RuntimeError("unrecognized failure"), platform_mod.Platform.LINUX
    )
    assert err_norm.error_code == platform_mod.PlatformErrorCode.UNKNOWN
    assert err_norm.elevated_attempted is False

    priv_res = _offline_call(
        platform_mod.apply,
        {"operation": "verify_no_privilege_change", "known_services": {"svc": True}},
    )
    assert priv_res["record"]["privilege_check"] == {"changed": False, "violations": []}


def test_uad_capability_registration_and_detection_packages_fail_closed() -> None:
    # 1. uad_capability_registration: explicit manifest + active consent, zero workload
    registry = cap_reg_mod.CapabilityRegistry(consent_states={"consent-active-1": "active"})
    assert registry.capability_states("bastet-collector") == {
        "passive.cpu": cap_reg_mod.UNKNOWN,
        "passive.gpu": cap_reg_mod.UNKNOWN,
        "passive.health": cap_reg_mod.UNKNOWN,
    }

    # Negative controls: unknown version, unsigned, workload capability, revoked consent
    assert (
        registry.register(
            {
                "collector_name": "bastet-collector",
                "collector_version": "unknown",
                "platform": "linux",
                "capabilities": ("passive.cpu",),
                "consent_event_id": "consent-active-1",
                "source_contract_version": "1.0.0",
                "permissions": frozenset({"read:passive"}),
                "signed": True,
            }
        ).reason
        == "version_unknown"
    )
    assert (
        registry.register(
            {
                "collector_name": "bastet-collector",
                "collector_version": "1.0.0",
                "platform": "linux",
                "capabilities": ("compute.work_exec",),
                "consent_event_id": "consent-active-1",
                "source_contract_version": "1.0.0",
                "permissions": frozenset({"read:passive"}),
                "signed": True,
            }
        ).reason
        == "capability_not_approved:compute.work_exec"
    )

    ok = registry.register(
        {
            "collector_name": "bastet-collector",
            "collector_version": "1.0.0",
            "platform": "linux",
            "capabilities": ("passive.cpu",),
            "consent_event_id": "consent-active-1",
            "source_contract_version": "1.0.0",
            "permissions": frozenset({"read:passive"}),
            "signed": True,
        }
    )
    assert ok.registered is True
    assert ok.granted == ("passive.cpu",)
    assert registry.capability_states("bastet-collector") == {
        "passive.cpu": cap_reg_mod.SUPPORTED,
        "passive.gpu": cap_reg_mod.UNSUPPORTED,
        "passive.health": cap_reg_mod.UNSUPPORTED,
    }

    registry.revoke_consent("consent-active-1")
    assert registry.granted_capabilities("bastet-collector") == ()

    # 2. uad_hardware_capability_detection: restricted permissions => unknown (never zero)
    hw_cap_mod.assert_no_probe_modules(frozenset(sys.modules))
    report = hw_cap_mod.collect_capabilities(
        report_id="rep-synth-001",
        device_uuid="b8f2b910-4c11-4f82-9a1e-200000000001",
        adapters=[
            hw_cap_mod.MockCpuAdapter({"cpu.logical_processors": 8}),
            hw_cap_mod.MockGpuAdapter({"gpu.model": "Synthetic-GPU", "gpu.vram_bytes": None}),
        ],
        permissions=frozenset({"cpu.read"}),
    )
    vram_claim = report.claim_for("gpu.vram_bytes")
    assert vram_claim is not None
    assert vram_claim.value is None
    assert vram_claim.support == "unknown"
    assert vram_claim.verification_state == "unknown"

    # 3. uad_software_capability_detection: private path redaction & unauthorized rejection
    detector = sw_cap_mod.SoftwareCapabilityDetector()
    stored = detector.ingest(
        {
            "package": "synthetic-tool",
            "version": "1.0.0",
            "platform": "SyntheticOS-Workstation-ARM64",
            "source_namespace": "synthetic-package-query",
            "install_root": "/Users/synthetic/private/bin",
        }
    )
    assert stored.install_root is None
    assert sw_cap_mod.validate_document(detector.to_document()) == []
    with pytest.raises(sw_cap_mod.SoftwareDetectionError, match="unauthorized_source"):
        detector.ingest(
            {
                "package": "synthetic-tool",
                "version": "1.0.0",
                "platform": "SyntheticOS-Workstation-ARM64",
                "source_namespace": "unapproved-source",
            }
        )


def test_platform_matrix_keeps_unverified_platforms_explicitly_not_yet_verified() -> None:
    assert "unsupported" in PLATFORM_MATRIX["statuses"]
    assert "not-yet-verified" in PLATFORM_MATRIX["statuses"]
    platforms = PLATFORM_MATRIX["platforms"]
    assert len(platforms) == 22
    for row in platforms:
        assert row["status"] == "not-yet-verified", row["platform"]
        assert row["evidence"] is None, row["platform"]


# ---------------------------------------------------------------------------
# 6. Explicit unexercised-capability reporting & zero pinned-file mutation
# ---------------------------------------------------------------------------


def test_unexercised_capabilities_reported_explicitly_without_mutating_artifacts() -> None:
    pinned_paths = (RECEIPT_PATH, DOC_PATH, EVAL_PATH)
    before_hashes = {p: _sha256_file(p) for p in pinned_paths}

    unexercised = report_unexercised_capabilities()
    assert len(unexercised) == 5
    statuses = {item["status"] for item in unexercised}
    assert statuses == {"not_run", "not_supported", "unknown"}

    for item in unexercised:
        assert item["operational_approval_granted"] is False
        assert str(item["detail"]).strip()
        assert (ROOT / item["evidence_ref"]).is_file()

    # Cross-check non_covered_cases alignment without mutating receipt.json
    non_covered = RECEIPT["non_covered_cases"]
    for item in unexercised:
        key = item["non_covered_key"]
        if key in non_covered:
            assert non_covered[key]["disposition"] == item["status"]
            assert key in RUNBOOK

    after_hashes = {p: _sha256_file(p) for p in pinned_paths}
    assert after_hashes == before_hashes
