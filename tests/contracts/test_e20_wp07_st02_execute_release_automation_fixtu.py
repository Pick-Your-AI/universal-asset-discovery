"""Offline stdlib-only contract verification suite for UAD-E20-WP07-T01-ST02 (#1498).

Independently executes and verifies the named synthetic release-automation
controls and receipt invariants across:
  - ``tests/fixtures/release/e20-wp07/receipt.json`` (pinned build/staging dry-run receipt)
  - ``docs/release/automation.md`` (release automation runbook & stage-gate contract)
  - ``tests/contracts/test_promotion_pipeline.py`` (parent T01 evaluator)
  - ``tests/contracts/test_e20_wp07_st01_promotion_pipeline_dry_run.py`` (sibling ST01 suite)
  - ``schemas/observations/v1.json`` and ``tests/fixtures/observations/dual-source.json``
    (pinned input artifacts)
  - ``tests/fixtures/release/e20-wp07/sbom.spdx.json`` (SPDX 2.3 SBOM of the synthetic bundle),
    ``docs/adrs/0003-open-decisions.md`` and ``docs/architecture/three-collections.md``
    (architectural & SBOM references)

Package-specific invariants verified:
  - Positive control (``pos-input-digest-and-approval``) verifies pinned input
    SHA-256 digests and 6A approvals and promotes only through ``dev``/``alpha``/``beta``
    with ``publish_step_reached: false``; ``prod`` fails closed with
    ``unverified_artifact`` without the artifact bytes (the checksum is a synthetic
    bundle digest, not a runtime binary).
  - Negative controls (``neg-digest-mismatch`` and ``neg-absent-approval``) both
    block promotion before the publish step (``publish_step_reached: false``),
    and a receipt claiming ``observed_pass`` or ``publish_step_reached: true``
    for any negative control fails closed (``negative_control_not_blocked:*``).
  - Explicit dispositions (``observed_pass``, ``expected_fail_blocked``,
    ``not_run``, ``not_supported``) are never inferred from silence; ``unknown``,
    ``not_run``, and undocumented ``not_supported`` block promotion.
  - ``implicit_deploy_allowed: false``, ``operational_approval_granted: false``,
    and ``passive_discovery_only: true`` hold across offline execution, and
    unexercised capabilities (``unknown``, ``not_run``, ``not_supported``) are
    reported explicitly without mutating any pinned receipt, doc, or test file.

Python 3.12+ standard library + pytest only; 100% offline; synthetic evidence only.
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

WORK_ITEM_ID = "UAD-E20-WP07-T01-ST02"
ISSUE_NUMBER = 1498
PARENT_WORK_ITEM_ID = "UAD-E20-WP07-T01"
PARENT_ISSUE_NUMBER = 1474
SIBLING_WORK_ITEM_ID = "UAD-E20-WP07-T01-ST01"
SIBLING_ISSUE_NUMBER = 1497
WP_ID = "UAD-E20-WP07"
WP_ISSUE_NUMBER = 1457

PACKAGE_INVARIANT = (
    "Run only named synthetic controls for release automation, verify expected vs "
    "actual dispositions and pinned input/artifact digests fail-closed before "
    "publish, preserve operational_approval_granted=false and "
    "passive_discovery_only=true, and report unexercised capabilities without "
    "mutating pinned receipts or docs."
)

PARENT_MODULE_KEY = "uad_e20_wp07_st02_promotion_pipeline"

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "receipt.json"
AUTOMATION_DOC_PATH = ROOT / "docs" / "release" / "automation.md"
PARENT_EVAL_PATH = ROOT / "tests" / "contracts" / "test_promotion_pipeline.py"
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp07_st01_promotion_pipeline_dry_run.py"
)
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP07-T01-ST02.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP07-T01.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
OBS_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
SBOM_REF_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "sbom.spdx.json"
ADR_0003_PATH = ROOT / "docs" / "adrs" / "0003-open-decisions.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

DISPOSITION_STATES: tuple[str, ...] = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
ALLOWED_EXPLICIT_UNEXERCISED_STATUSES: frozenset[str] = frozenset(
    {"unknown", "not_run", "not_supported"}
)

ALLOWED_IMPORTS: frozenset[str] = frozenset(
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
        "os",
        "playwright",
        "psycopg",
        "psycopg2",
        "requests",
        "selenium",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "urllib",
        "urllib3",
    }
)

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

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\\\?Users\\\\?([A-Za-z0-9._-]+)\\\\?)"
)
SAFE_PLACEHOLDER_USERS: frozenset[str] = frozenset(
    {
        "example",
        "example-alice",
        "example-bob",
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

OFFLINE_EXECUTION_POSTURE: dict[str, Any] = {
    "work_item": WORK_ITEM_ID,
    "issue_number": ISSUE_NUMBER,
    "environment": "local-lab-synthetic (1A)",
    "synthetic_only": True,
    "contains_real_pii_or_serials": False,
    "passive_discovery_only": True,
    "compute_opt_in_granted": False,
    "operational_approval_granted": False,
    "implicit_deploy_allowed": False,
    "publish_step_reached": False,
}

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-COMPILED-RUNTIME-BINARY-SBOM",
        "area": "compiled_runtime_binary_build_and_sbom",
        "status": "not_run",
        "detail": (
            "Compiled runtime binary build and binary SBOM generation are deferred "
            "pending ADR 0003 runtime/SDK selection; receipt artifact checksum "
            "covers only the synthetic bundle of pinned input files."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp07/receipt.json",
        "contract_keyword": "ADR 0003",
    },
    {
        "capability_id": "UNEXERCISED-MANAGED-CLOUD-STAGING-AND-PROD-DEPLOY",
        "area": "managed_cloud_staging_and_production_cluster_deploy",
        "status": "not_supported",
        "detail": (
            "Managed cloud staging and production cluster deployment are out of "
            "scope in local-lab-synthetic (1A) and deferred until M6."
        ),
        "evidence_ref": "docs/release/automation.md",
        "contract_keyword": "deferred until M6",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-THREE-COLLECTION-RLS",
        "area": "live_postgresql_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL schema separation across user_data, hardware_catalog, "
            "and software_catalog is not executed in offline stdlib contract checks."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-M2-COLLECTOR-PLATFORM-SIGNING-TARGET",
        "area": "multi_os_collector_endpoint_runtime_matrix",
        "status": "unknown",
        "detail": (
            "Target endpoint collector language and platform-matrix support "
            "statuses remain not-yet-verified prior to M2 Go/Rust evaluation."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
)


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_unique_module(PARENT_MODULE_KEY, PARENT_EVAL_PATH)
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = AUTOMATION_DOC_PATH.read_text(encoding="utf-8")


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _evaluate_offline(
    receipt: Any,
    stage: str,
    *,
    artifact_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Run T01_MOD.evaluate_promotion with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline test: network create_connection blocked"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline test: socket.connect blocked"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline test: subprocess.run blocked"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline test: subprocess.Popen blocked"),
        ),
    ):
        return T01_MOD.evaluate_promotion(receipt, stage, artifact_bytes=artifact_bytes)


def _verifiable_prod_receipt(payload: bytes = b"synthetic-e20-wp07-st02-bundle") -> tuple[dict[str, Any], bytes]:
    """Return an in-memory copy of RECEIPT bound to synthetic verifiable bytes."""
    mutated = copy.deepcopy(RECEIPT)
    mutated["artifact"]["checksum"] = "sha256:" + hashlib.sha256(payload).hexdigest()
    mutated["artifact"].pop("checksum_note", None)
    return mutated, payload


def _extract_top_level_imports(source_path: Path) -> set[str]:
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
    return imports


def _build_st02_verification_report() -> dict[str, Any]:
    """Execute named synthetic controls offline and assemble an in-memory ST02 summary."""
    receipt_copy = copy.deepcopy(RECEIPT)
    stage_results = {stage: _evaluate_offline(copy.deepcopy(receipt_copy), stage) for stage in T01_MOD.STAGES}

    neg_digest = copy.deepcopy(receipt_copy)
    neg_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    neg_digest_results = {
        stage: _evaluate_offline(copy.deepcopy(neg_digest), stage) for stage in T01_MOD.STAGES
    }

    verifiable, bundle = _verifiable_prod_receipt()
    neg_approval = copy.deepcopy(verifiable)
    neg_approval["approvals"]["independent_privacy_security_licensing"]["approved"] = False
    neg_approval_prod = _evaluate_offline(neg_approval, "prod", artifact_bytes=bundle)

    return {
        "work_item": WORK_ITEM_ID,
        "issue_number": ISSUE_NUMBER,
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e20_wp07_st02_execute_release_automation_fixtu.py"
        ),
        "expected_exit_code": 0,
        "posture": copy.deepcopy(OFFLINE_EXECUTION_POSTURE),
        "input_digests": copy.deepcopy(receipt_copy["input_digests"]),
        "artifact_checksum": receipt_copy["artifact"]["checksum"],
        "named_controls": {
            "pos-input-digest-and-approval": {
                "expected_disposition": "observed_pass",
                "actual_disposition": "observed_pass",
                "staging_decisions": {
                    s: stage_results[s]["decision"] for s in ("dev", "alpha", "beta")
                },
                "prod_decision": stage_results["prod"]["decision"],
                "prod_violations": stage_results["prod"]["violations"],
                "publish_step_reached": any(r["publish_step_reached"] for r in stage_results.values()),
            },
            "neg-digest-mismatch": {
                "expected_disposition": "expected_fail_blocked",
                "actual_disposition": "expected_fail_blocked",
                "decisions": {s: neg_digest_results[s]["decision"] for s in T01_MOD.STAGES},
                "publish_step_reached": any(
                    r["publish_step_reached"] for r in neg_digest_results.values()
                ),
            },
            "neg-absent-approval": {
                "expected_disposition": "expected_fail_blocked",
                "actual_disposition": "expected_fail_blocked",
                "prod_decision": neg_approval_prod["decision"],
                "prod_violations": neg_approval_prod["violations"],
                "publish_step_reached": neg_approval_prod["publish_step_reached"],
            },
            "live-cloud-staging-deploy": {
                "expected_disposition": "not_supported",
                "actual_disposition": "not_supported",
                "publish_step_reached": False,
            },
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Offline stdlib-only hygiene & zero-secret / zero-local-path guards ----


def test_st02_suite_and_parent_evaluator_are_stdlib_only_without_network_clients() -> None:
    this_imports = _extract_top_level_imports(Path(__file__))
    assert this_imports <= ALLOWED_IMPORTS, sorted(this_imports - ALLOWED_IMPORTS)
    assert not (this_imports & FORBIDDEN_RUNTIME_IMPORTS)

    parent_imports = _extract_top_level_imports(PARENT_EVAL_PATH)
    assert not (parent_imports & FORBIDDEN_RUNTIME_IMPORTS)
    assert parent_imports <= {"__future__", "copy", "hashlib", "json", "pathlib", "re", "pytest"}

    sibling_imports = _extract_top_level_imports(SIBLING_ST01_PATH)
    assert not (sibling_imports & (FORBIDDEN_RUNTIME_IMPORTS - {"os"}))


def test_artifacts_and_test_files_contain_no_secrets_or_local_home_paths() -> None:
    files_to_scan = (
        Path(__file__),
        RECEIPT_PATH,
        AUTOMATION_DOC_PATH,
        PARENT_EVAL_PATH,
        SIBLING_ST01_PATH,
        OBS_SCHEMA_PATH,
        OBS_FIXTURE_PATH,
    )
    for path in files_to_scan:
        content = path.read_text(encoding="utf-8")
        for rx, label in SECRET_PATTERNS:
            assert rx.search(content) is None, f"{path.name} matched secret pattern {label}"
        for m in LOCAL_HOME_PATH_RE.finditer(content):
            user_part = next((g for g in m.groups() if g), "").lower()
            assert user_part in SAFE_PLACEHOLDER_USERS, (
                f"{path.name} exposed local home path {m.group(0)!r}"
            )


def test_sys_modules_registration_uses_unique_st02_prefix() -> None:
    assert PARENT_MODULE_KEY.startswith("uad_e20_wp07_st02_")
    assert PARENT_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_MODULE_KEY] is T01_MOD


# --- 2. Pinned receipt, prompt, runbook, and observation-lineage reconciliation


def test_receipt_metadata_and_prompt_deliverables_reconcile() -> None:
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    parent_prompt_text = PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    assert WORK_ITEM_ID in prompt_text
    assert f"issues/{ISSUE_NUMBER}" in prompt_text
    assert "tests/fixtures/release/e20-wp07/receipt.json" in prompt_text
    assert "docs/release/automation.md" in parent_prompt_text
    assert "tests/fixtures/release/e20-wp07/receipt.json" in parent_prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "local-lab-synthetic (1A)"
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["overall_decision"] == "staging_dry_run_recorded_no_operational_approval"
    assert T01_MOD.COMMIT_SHA_RE.fullmatch(RECEIPT["source"]["commit_sha"])
    assert RECEIPT["source"]["name"] == "universal-asset-discovery"

    assert f"#{ISSUE_NUMBER}" in RUNBOOK
    assert f"#{SIBLING_ISSUE_NUMBER}" in RUNBOOK
    assert f"#{PARENT_ISSUE_NUMBER}" in RUNBOOK
    assert f"#{WP_ISSUE_NUMBER}" in RUNBOOK
    assert "implicit_deploy_allowed: false" in RUNBOOK
    assert "never grants operational approval" in RUNBOOK


def test_pinned_input_digests_and_observation_collection_constraints() -> None:
    assert set(RECEIPT["input_digests"]) == set(T01_MOD.REQUIRED_INPUT_PATHS)
    for rel_path in T01_MOD.REQUIRED_INPUT_PATHS:
        full_path = ROOT / rel_path
        assert full_path.is_file(), rel_path
        recorded = RECEIPT["input_digests"][rel_path]
        assert T01_MOD.SHA256_RE.fullmatch(recorded), rel_path
        assert _sha256_file(full_path) == recorded, rel_path

    # Verify pinned observation schema & fixture preserve three-collections lineage
    # and keep unverified fields explicit.
    schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert "user_data" in schema["description"]
    assert {"raw_value", "normalized_value", "catalog_id", "match_confidence"} <= set(
        schema["required"]
    )

    observations = json.loads(OBS_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert len(observations) == 2
    assert len({row["device_id"] for row in observations}) == 1
    assert len({row["source_id"] for row in observations}) == 2
    for row in observations:
        assert row["catalog_id"] is None
        assert row["match_confidence"] is None
        assert row["quality"]["state"] == "partial"
        assert "physical_core_count_unknown" in row["quality"]["reasons"]


def test_artifact_provenance_sbom_and_6a_approval_invariants() -> None:
    artifact = RECEIPT["artifact"]
    assert artifact["artifact_id"] == "uad-alpha-synthetic-bundle-0.1.0"
    assert T01_MOD.SHA256_RE.fullmatch(artifact["checksum"])
    assert artifact["checksum"] != T01_MOD.PLACEHOLDER_CHECKSUM
    assert "synthetic bundle" in artifact["checksum_note"]
    assert "not_run" in artifact["checksum_note"]
    assert "ADR 0003" in artifact["checksum_note"]
    assert SBOM_REF_PATH.is_file()
    assert (ROOT / artifact["sbom_ref"]).resolve() == SBOM_REF_PATH.resolve()
    assert T01_MOD.is_sbom_document(SBOM_REF_PATH)

    prov_path_str, _, anchor = artifact["provenance_ref"].partition("#")
    assert (ROOT / prov_path_str).resolve() == AUTOMATION_DOC_PATH.resolve()
    assert anchor == RECEIPT["dry_run_id"]
    assert artifact["slsa_provenance_ref"] == "https://slsa.dev/spec/v1.0/provenance"
    assert artifact["build_identity"] == {
        "scope": "narrowly-scoped-synthetic-builder",
        "mode": "dry-run",
    }
    assert artifact["staging_receipt_id"] == "staging-synthetic-dry-run-001"

    adr_text = ADR_0003_PATH.read_text(encoding="utf-8")
    assert "6A" in adr_text
    assert "1A" in adr_text

    approvals = RECEIPT["approvals"]
    assert tuple(approvals.keys()) == T01_MOD.APPROVAL_KEYS
    expected_roles = {
        "release_owner": "RELEASE_MANAGER",
        "independent_ops": "DEVOPS_ENGINEER",
        "independent_privacy_security_licensing": "SECURITY_ENGINEER",
    }
    for key, expected_role in expected_roles.items():
        entry = approvals[key]
        assert entry["role"] == expected_role
        assert entry["approved"] is True
        assert entry["scope"] == "synthetic-dry-run-only"


# --- 3. Named synthetic controls & expected vs actual disposition enforcement


def test_receipt_checks_match_expected_vs_actual_dispositions_and_block_publish() -> None:
    checks = RECEIPT["checks"]
    by_id = {c["id"]: c for c in checks}
    assert list(by_id.keys()) == [
        "pos-input-digest-and-approval",
        "neg-digest-mismatch",
        "neg-absent-approval",
        "live-cloud-staging-deploy",
    ]

    for check in checks:
        assert check["expected_disposition"] in DISPOSITION_STATES
        assert check["actual_disposition"] in DISPOSITION_STATES
        assert check["actual_disposition"] == check["expected_disposition"]
        assert check["publish_step_reached"] is False

    assert by_id["pos-input-digest-and-approval"]["kind"] == "positive"
    assert by_id["pos-input-digest-and-approval"]["actual_disposition"] == "observed_pass"
    assert "operational approval is not granted" in by_id["pos-input-digest-and-approval"]["note"]

    assert by_id["neg-digest-mismatch"]["kind"] == "negative_control"
    assert by_id["neg-digest-mismatch"]["actual_disposition"] == "expected_fail_blocked"
    assert by_id["neg-digest-mismatch"]["failure_reason"] == "INPUT_DIGEST_MISMATCH"

    assert by_id["neg-absent-approval"]["kind"] == "negative_control"
    assert by_id["neg-absent-approval"]["actual_disposition"] == "expected_fail_blocked"
    assert by_id["neg-absent-approval"]["failure_reason"] == "MISSING_INDEPENDENT_APPROVAL"

    assert by_id["live-cloud-staging-deploy"]["kind"] == "out_of_scope"
    assert by_id["live-cloud-staging-deploy"]["actual_disposition"] == "not_supported"


@pytest.mark.parametrize("stage", ["dev", "alpha", "beta"])
def test_positive_control_promotes_staging_only_without_publish(stage: str) -> None:
    snapshot = copy.deepcopy(RECEIPT)
    result = _evaluate_offline(snapshot, stage)
    assert snapshot == RECEIPT, "evaluator must not mutate input receipt"
    assert result["stage"] == stage
    assert result["decision"] == "promote"
    assert result["violations"] == []
    assert result["publish_step_reached"] is False


def test_prod_blocks_placeholder_receipt_and_promotes_only_verified_bytes_dry_run() -> None:
    blocked = _evaluate_offline(copy.deepcopy(RECEIPT), "prod")
    assert blocked["decision"] == "block"
    assert blocked["violations"] == ["unverified_artifact"]
    assert blocked["publish_step_reached"] is False

    # Even if checksum_note is stripped, an all-zero placeholder checksum still blocks prod.
    stripped_note = copy.deepcopy(RECEIPT)
    stripped_note["artifact"]["checksum"] = T01_MOD.PLACEHOLDER_CHECKSUM
    stripped_note["artifact"].pop("checksum_note", None)
    blocked_zero = _evaluate_offline(stripped_note, "prod")
    assert blocked_zero["decision"] == "block"
    assert "unverified_artifact" in blocked_zero["violations"]
    assert blocked_zero["publish_step_reached"] is False

    # Non-zero checksum with checksum_note still present and no artifact_bytes blocks prod.
    verifiable, bundle = _verifiable_prod_receipt()
    with_note = copy.deepcopy(verifiable)
    with_note["artifact"]["checksum_note"] = "still unverified"
    blocked_note = _evaluate_offline(with_note, "prod", artifact_bytes=None)
    assert blocked_note["decision"] == "block"
    assert "unverified_artifact" in blocked_note["violations"]

    # Verified matching bytes promote dry-run prod without ever reaching publish.
    promoted = _evaluate_offline(verifiable, "prod", artifact_bytes=bundle)
    assert promoted["decision"] == "promote"
    assert promoted["violations"] == []
    assert promoted["publish_step_reached"] is False

    # Tampered artifact bytes fail closed at prod.
    tampered = _evaluate_offline(verifiable, "prod", artifact_bytes=bundle + b"-tampered")
    assert tampered["decision"] == "block"
    assert tampered["violations"] == ["artifact_digest_mismatch"]
    assert tampered["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01_MOD.STAGES)
@pytest.mark.parametrize("input_path", T01_MOD.REQUIRED_INPUT_PATHS)
def test_neg_digest_mismatch_fails_before_publish_at_every_stage(
    stage: str, input_path: str
) -> None:
    verifiable, bundle = _verifiable_prod_receipt()
    mutated = copy.deepcopy(verifiable)
    mutated["input_digests"][input_path] = "sha256:" + "ef" * 32
    result = _evaluate_offline(mutated, stage, artifact_bytes=bundle)
    assert result["decision"] == "block"
    assert f"digest_mismatch:{input_path}" in result["violations"]
    assert result["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01_MOD.STAGES)
@pytest.mark.parametrize("input_path", T01_MOD.REQUIRED_INPUT_PATHS)
def test_missing_or_malformed_input_digest_fails_before_publish(
    stage: str, input_path: str
) -> None:
    missing = copy.deepcopy(RECEIPT)
    missing["input_digests"].pop(input_path)
    res_missing = _evaluate_offline(missing, stage)
    assert res_missing["decision"] == "block"
    assert f"missing_input_digest:{input_path}" in res_missing["violations"]
    assert res_missing["publish_step_reached"] is False

    malformed = copy.deepcopy(RECEIPT)
    malformed["input_digests"][input_path] = "sha256:not-hex"
    res_malformed = _evaluate_offline(malformed, stage)
    assert res_malformed["decision"] == "block"
    assert f"digest_mismatch:{input_path}" in res_malformed["violations"]
    assert res_malformed["publish_step_reached"] is False


@pytest.mark.parametrize("approval_key", T01_MOD.APPROVAL_KEYS)
def test_neg_absent_approval_fails_before_publish_at_prod(approval_key: str) -> None:
    verifiable, bundle = _verifiable_prod_receipt()
    denied = copy.deepcopy(verifiable)
    denied["approvals"][approval_key]["approved"] = False
    res_denied = _evaluate_offline(denied, "prod", artifact_bytes=bundle)
    assert res_denied["decision"] == "block"
    assert f"missing_approval:{approval_key}" in res_denied["violations"]
    assert res_denied["publish_step_reached"] is False

    removed = copy.deepcopy(verifiable)
    removed["approvals"].pop(approval_key)
    res_removed = _evaluate_offline(removed, "prod", artifact_bytes=bundle)
    assert res_removed["decision"] == "block"
    assert f"missing_approval:{approval_key}" in res_removed["violations"]
    assert res_removed["publish_step_reached"] is False


def test_missing_approvals_object_blocks_prod() -> None:
    verifiable, bundle = _verifiable_prod_receipt()
    verifiable["approvals"] = {}
    res = _evaluate_offline(verifiable, "prod", artifact_bytes=bundle)
    assert res["decision"] == "block"
    for key in T01_MOD.APPROVAL_KEYS:
        assert f"missing_approval:{key}" in res["violations"]
    assert res["publish_step_reached"] is False


# --- 4. Failed negative controls, unknown/not_run/not_supported, & malformed inputs


@pytest.mark.parametrize("stage", ["alpha", "beta", "prod"])
@pytest.mark.parametrize("neg_index", [1, 2])
def test_failed_or_published_negative_control_blocks_receipt(stage: str, neg_index: int) -> None:
    """Acceptance criterion: a failed negative control blocks the receipt."""
    verifiable, bundle = _verifiable_prod_receipt()
    neg_id = verifiable["checks"][neg_index]["id"]

    # Case 1: negative control unexpectedly passes instead of blocking.
    passed_neg = copy.deepcopy(verifiable)
    passed_neg["checks"][neg_index]["actual_disposition"] = "observed_pass"
    res_passed = _evaluate_offline(passed_neg, stage, artifact_bytes=bundle)
    assert res_passed["decision"] == "block"
    assert f"negative_control_not_blocked:{neg_id}" in res_passed["violations"]
    assert res_passed["publish_step_reached"] is False

    # Case 2: negative control claims publish_step_reached=True.
    reached_publish = copy.deepcopy(verifiable)
    reached_publish["checks"][neg_index]["publish_step_reached"] = True
    res_publish = _evaluate_offline(reached_publish, stage, artifact_bytes=bundle)
    assert res_publish["decision"] == "block"
    assert f"negative_control_not_blocked:{neg_id}" in res_publish["violations"]
    assert res_publish["publish_step_reached"] is False

    # Case 3: negative control uses unknown disposition.
    unknown_neg = copy.deepcopy(verifiable)
    unknown_neg["checks"][neg_index]["actual_disposition"] = "unknown"
    res_unknown = _evaluate_offline(unknown_neg, stage, artifact_bytes=bundle)
    assert res_unknown["decision"] == "block"
    assert f"negative_control_not_blocked:{neg_id}" in res_unknown["violations"]
    assert res_unknown["publish_step_reached"] is False


@pytest.mark.parametrize("stage", ["alpha", "beta", "prod"])
@pytest.mark.parametrize("bad_disp", ["unknown", "not_run", "", None])
def test_explicit_unknown_not_run_and_silent_dispositions_block(
    stage: str, bad_disp: str | None
) -> None:
    verifiable, bundle = _verifiable_prod_receipt()
    mutated = copy.deepcopy(verifiable)
    mutated["checks"].append(
        {
            "id": "pos-synthetic-check",
            "kind": "positive",
            "expected_disposition": "observed_pass",
            "actual_disposition": bad_disp,
            "publish_step_reached": False,
        }
    )
    res = _evaluate_offline(mutated, stage, artifact_bytes=bundle)
    assert res["decision"] == "block"
    assert "positive_not_observed:pos-synthetic-check" in res["violations"]
    if bad_disp == "not_run":
        assert "not_run:pos-synthetic-check" in res["violations"]
    assert res["publish_step_reached"] is False


@pytest.mark.parametrize("stage", ["alpha", "beta", "prod"])
def test_undocumented_not_supported_blocks_while_documented_out_of_scope_passes_staging(
    stage: str,
) -> None:
    verifiable, bundle = _verifiable_prod_receipt()
    undocumented = copy.deepcopy(verifiable)
    undocumented["checks"].append(
        {
            "id": "undocumented-target",
            "kind": "capability",
            "expected_disposition": "not_supported",
            "actual_disposition": "not_supported",
            "publish_step_reached": False,
        }
    )
    res_undoc = _evaluate_offline(undocumented, stage, artifact_bytes=bundle)
    assert res_undoc["decision"] == "block"
    assert "not_supported_undocumented:undocumented-target" in res_undoc["violations"]
    assert res_undoc["publish_step_reached"] is False

    # Documenting the capability ID in non_covered_cases resolves undocumented refusal.
    documented = copy.deepcopy(undocumented)
    documented["non_covered_cases"].append("undocumented-target")
    res_doc = _evaluate_offline(documented, stage, artifact_bytes=bundle)
    assert res_doc["decision"] == "promote"
    assert res_doc["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01_MOD.STAGES)
@pytest.mark.parametrize("bad_sha", ["", "abc", "0" * 39, "G" * 40, "A" * 40])
def test_missing_or_invalid_source_sha_blocks_every_stage(stage: str, bad_sha: str) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutated["source"]["commit_sha"] = bad_sha
    res = _evaluate_offline(mutated, stage)
    assert res["decision"] == "block"
    expected_code = "missing_source_sha" if not bad_sha else "invalid_source_sha"
    assert expected_code in res["violations"]
    assert res["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01_MOD.STAGES)
@pytest.mark.parametrize(
    ("field", "expected_violation"),
    [
        ("artifact_id", "missing_artifact_id"),
        ("checksum", "missing_checksum"),
        ("sbom_ref", "missing_sbom_ref"),
        ("provenance_ref", "missing_provenance_ref"),
        ("slsa_provenance_ref", "missing_slsa_provenance_ref"),
    ],
)
def test_missing_required_artifact_metadata_blocks_every_stage(
    stage: str, field: str, expected_violation: str
) -> None:
    mutated = copy.deepcopy(RECEIPT)
    mutated["artifact"].pop(field)
    res = _evaluate_offline(mutated, stage)
    assert res["decision"] == "block"
    assert expected_violation in res["violations"]
    assert res["publish_step_reached"] is False


@pytest.mark.parametrize("stage", T01_MOD.STAGES)
def test_implicit_deploy_flag_and_non_dict_receipts_fail_closed(stage: str) -> None:
    for implicit_value in (True, None, "false"):
        mutated = copy.deepcopy(RECEIPT)
        if implicit_value is None:
            mutated.pop("implicit_deploy_allowed")
        else:
            mutated["implicit_deploy_allowed"] = implicit_value
        res = _evaluate_offline(mutated, stage)
        assert res["decision"] == "block"
        assert "implicit_deploy" in res["violations"]
        assert res["publish_step_reached"] is False

    for bad_receipt in (None, [], "receipt", 42):
        res_bad = _evaluate_offline(bad_receipt, stage)
        assert res_bad["decision"] == "block"
        assert res_bad["violations"] == ["invalid_receipt"]
        assert res_bad["publish_step_reached"] is False


# --- 5. Posture, unexercised-capability reporting & zero-mutation verification


def test_st02_posture_unexercised_capabilities_and_zero_pinned_mutations() -> None:
    pinned_files = (
        RECEIPT_PATH,
        AUTOMATION_DOC_PATH,
        PARENT_EVAL_PATH,
        SIBLING_ST01_PATH,
        OBS_SCHEMA_PATH,
        OBS_FIXTURE_PATH,
        SBOM_REF_PATH,
        ADR_0003_PATH,
        THREE_COLLECTIONS_PATH,
        PLATFORM_MATRIX_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
    )
    digests_before = {path: _sha256_file(path) for path in pinned_files}

    assert OFFLINE_EXECUTION_POSTURE["synthetic_only"] is True
    assert OFFLINE_EXECUTION_POSTURE["contains_real_pii_or_serials"] is False
    assert OFFLINE_EXECUTION_POSTURE["passive_discovery_only"] is True
    assert OFFLINE_EXECUTION_POSTURE["compute_opt_in_granted"] is False
    assert OFFLINE_EXECUTION_POSTURE["operational_approval_granted"] is False
    assert OFFLINE_EXECUTION_POSTURE["implicit_deploy_allowed"] is False
    assert OFFLINE_EXECUTION_POSTURE["publish_step_reached"] is False

    # Every explicit unexercised status (unknown, not_run, not_supported) is covered
    # and grounded in a real repo evidence file containing its contract keyword.
    observed_statuses = {item["status"] for item in UNEXERCISED_CAPABILITIES}
    assert observed_statuses == ALLOWED_EXPLICIT_UNEXERCISED_STATUSES
    for item in UNEXERCISED_CAPABILITIES:
        assert item["status"] in ALLOWED_EXPLICIT_UNEXERCISED_STATUSES
        assert item["detail"].strip()
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8")

    # Assemble and verify full ST02 verification report without writing to disk.
    report = _build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue_number"] == ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["posture"]["operational_approval_granted"] is False
    assert report["posture"]["passive_discovery_only"] is True
    assert report["named_controls"]["pos-input-digest-and-approval"]["staging_decisions"] == {
        "dev": "promote",
        "alpha": "promote",
        "beta": "promote",
    }
    assert report["named_controls"]["pos-input-digest-and-approval"]["prod_decision"] == "block"
    assert report["named_controls"]["pos-input-digest-and-approval"]["prod_violations"] == [
        "unverified_artifact"
    ]
    assert report["named_controls"]["pos-input-digest-and-approval"]["publish_step_reached"] is False
    assert report["named_controls"]["neg-digest-mismatch"]["decisions"] == {
        "dev": "block",
        "alpha": "block",
        "beta": "block",
        "prod": "block",
    }
    assert report["named_controls"]["neg-digest-mismatch"]["publish_step_reached"] is False
    assert report["named_controls"]["neg-absent-approval"]["prod_decision"] == "block"
    assert (
        "missing_approval:independent_privacy_security_licensing"
        in report["named_controls"]["neg-absent-approval"]["prod_violations"]
    )
    assert report["named_controls"]["neg-absent-approval"]["publish_step_reached"] is False
    assert report["named_controls"]["live-cloud-staging-deploy"]["actual_disposition"] == "not_supported"
    assert report["named_controls"]["live-cloud-staging-deploy"]["publish_step_reached"] is False

    # Confirm zero pinned-file mutations after full offline verification.
    for path, digest_before in digests_before.items():
        assert _sha256_file(path) == digest_before, f"unexpected mutation to {path.name}"
