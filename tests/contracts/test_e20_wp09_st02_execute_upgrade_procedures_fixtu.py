"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP09-T01-ST02 (#1502).

Executes the named synthetic upgrade procedure controls and verifies expected vs
actual dispositions, pinned artifact hashes, disposable N-1 -> expand -> partial
rollout -> N transitions, rollback checkpoint safety, bounded retry exhaustion,
and stale-client window enforcement across:
  - ``tests/fixtures/release/e20-wp09/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/upgrade.md`` (staged upgrade runbook contract)
  - ``database/migrate/releases/migrate.py`` & ``database/migrate/releases/synthetic/``
  - ``services/api/versions/compat/versions_compat.py``
  - ``schemas/observations/v1.json``
  - ``tests/contracts/test_e20_wp09_and_verify_staged_upgrade_runbook.py`` (parent T01)
  - ``tests/contracts/test_e20_wp09_st01_staged_upgrade_runbook.py`` (sibling ST01)

Package-specific invariants verified:
  - Stale clients (N-1 ``1.0.0``) remain supported only within the declared
    expand/partial-rollout window (``0002_display_name_expand``, readers ``[1, 2]``),
    are blocked once contract ``0003_drop_label_contract`` closes the window,
    and sunset (``0.9.0``) / unknown versions fail closed across all stages.
  - A failed negative control, missing digest/checksum match, or non-false
    operational approval blocks the receipt without mutating state.
  - Three-collection PostgreSQL separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), source payload lineage with explicit unverified
    fields (``catalog_id: null``, ``match_confidence: null``), role separation
    (``uad_migrator`` vs ``uad_app_reader``), and passive-first discovery
    (``passive_discovery_only: true``, ``operational_approval_granted: false``)
    remain intact.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Reports explicit unexercised
capabilities (``not_run``, ``unknown``, ``not_supported``) without mutating
receipts, fixtures, or docs.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP09-T01-ST02"
ISSUE_NUMBER = 1502
PARENT_WORK_ITEM_ID = "UAD-E20-WP09-T01"
PARENT_ISSUE_NUMBER = 1476
SIBLING_WORK_ITEM_ID = "UAD-E20-WP09-T01-ST01"
SIBLING_ISSUE_NUMBER = 1501
WP_ID = "UAD-E20-WP09"
WP_ISSUE_NUMBER = 1459

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp09" / "receipt.json"
RUNBOOK_PATH = ROOT / "docs" / "release" / "upgrade.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP09-T01-ST02.md"
MIGRATE_PATH = ROOT / "database" / "migrate" / "releases" / "migrate.py"
SYNTHETIC_RELEASES_PATH = ROOT / "database" / "migrate" / "releases" / "synthetic"
VERSIONS_COMPAT_PATH = ROOT / "services" / "api" / "versions" / "compat" / "versions_compat.py"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PARENT_T01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp09_and_verify_staged_upgrade_runbook.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp09_st01_staged_upgrade_runbook.py"
)

MOD_KEY_MIGRATE = "uad_e20_wp09_st02_migrate"
MOD_KEY_COMPAT = "uad_e20_wp09_st02_versions_compat"
MOD_KEY_PARENT_T01 = "uad_e20_wp09_st02_parent_t01"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp09_st02_sibling_st01"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-n-minus-1-to-n-ordered-upgrade",
    "pos-partial-rollout-window",
    "pos-rollback-to-safe-point",
)

REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-stale-client-outside-window",
    "neg-unknown-version-rejected",
    "neg-contract-during-partial-rollout",
    "neg-digest-mismatch",
    "neg-retry-budget-exhausted",
)

REQUIRED_SMOKE_IDS: tuple[str, ...] = (
    "smoke-schema-readers",
    "smoke-api-compat",
    "smoke-envelope-lineage",
    "smoke-passive-only",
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
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-UPGRADE-SQL",
        "area": "live_postgresql_16_upgrade_execution",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Live PostgreSQL 16 container execution of bootstrap, 0001..0003 SQL, "
            "and public.uad_migration_ledger persistence does not run in the "
            "offline contract lane without UAD_TEST_PG_CONTAINER or UAD_TEST_PG_DSN."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp09/receipt.json",
        "contract_keyword": "live-postgres-execution",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-CLUSTER-ROLLOUT",
        "area": "production_cluster_and_enrolled_fleet_upgrade",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Production cluster and live multi-node database or BYOD collector "
            "fleet upgrades remain out of scope until M6 with verified operational "
            "approvals."
        ),
        "evidence_ref": "docs/release/upgrade.md",
        "contract_keyword": "deferred until M6",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_execution_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Compute workload participation (BOINC / Folding@home) requires a "
            "separate explicit opt-in and is never triggered by passive discovery "
            "upgrade procedures."
        ),
        "evidence_ref": "docs/release/upgrade.md",
        "contract_keyword": "BOINC / Folding@home",
    },
    {
        "capability_id": "UNEXERCISED-DIRECT-N-MINUS-2-SKIP-UPGRADE",
        "area": "direct_sunset_or_skipped_version_upgrade",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Direct N-2 (0.9.0) or skipped-version upgrades bypassing N-1 (1.0.0) "
            "expand-contract staging are explicitly unsupported."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp09/receipt.json",
        "contract_keyword": "0.9.0",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-ROLLOUT-LOCK-WAIT-METRICS",
        "area": "production_lock_wait_and_client_drain_latency",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Measured production lock-wait duration and live client drain latency "
            "distributions remain explicitly unknown in disposable synthetic checks."
        ),
        "evidence_ref": "docs/release/upgrade.md",
        "contract_keyword": "disposable and synthetic only",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module using a unique sys.modules key registered before exec_module."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MIGRATE = _load_unique_module(MOD_KEY_MIGRATE, MIGRATE_PATH)
COMPAT = _load_unique_module(MOD_KEY_COMPAT, VERSIONS_COMPAT_PATH)
PARENT_T01 = _load_unique_module(MOD_KEY_PARENT_T01, PARENT_T01_PATH)
SIBLING_ST01 = _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = RUNBOOK_PATH.read_text(encoding="utf-8")
OBS_SCHEMA: dict[str, Any] = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))


def _sha256_prefixed(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _evaluate_receipt_offline(receipt: Any, runbook_text: str) -> dict[str, Any]:
    """Run parent T01 evaluator with socket and subprocess blocked."""
    with (
        unittest.mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("offline contract test: no network"),
        ),
        unittest.mock.patch(
            "subprocess.run",
            side_effect=AssertionError("offline contract test: no subprocess"),
        ),
    ):
        return PARENT_T01.evaluate_upgrade_receipt(receipt, runbook_text)


def _execute_named_control(check_id: str) -> dict[str, Any]:
    """Execute one named synthetic control from receipt.json offline and return facts."""
    releases, readers = MIGRATE.load(SYNTHETIC_RELEASES_PATH)
    r1, r2, r3 = releases
    applied_0001 = [(r1.id, r1.checksum)]
    applied_0002 = [(r1.id, r1.checksum), (r2.id, r2.checksum)]
    applied_0003 = [(r1.id, r1.checksum), (r2.id, r2.checksum), (r3.id, r3.checksum)]
    contract_token = MIGRATE.Step(r3, "up").token

    if check_id == "pos-n-minus-1-to-n-ordered-upgrade":
        expand_steps = MIGRATE.plan_upgrade(
            releases, applied_0001, active_readers={1}, target="0002"
        )
        dry_run_sql = MIGRATE.render_dry_run(expand_steps, readers, releases)
        contract_steps = MIGRATE.plan_upgrade(
            releases,
            applied_0002,
            active_readers={2},
            target="0003",
            approvals=[contract_token],
        )
        contract_sql = MIGRATE.render_step(contract_steps[0], readers, releases, approved=True)
        return {
            "disposition": "observed_pass",
            "outcome": "ordered_plan_verified",
            "state_mutated": False,
            "expand_step": (expand_steps[0].action, expand_steps[0].release.id),
            "contract_step": (contract_steps[0].action, contract_steps[0].release.id),
            "dry_run_rolled_back": (
                dry_run_sql.startswith("BEGIN;\n") and dry_run_sql.endswith("ROLLBACK;\n")
            ),
            "contract_token": contract_token,
            "has_archive_in_contract_sql": "user_data.archive_0003_device_labels_label" in contract_sql,
        }

    if check_id == "pos-partial-rollout-window":
        n_minus_1 = PARENT_T01.evaluate_client_support("1.0.0", "partial_rollout")
        n_current = PARENT_T01.evaluate_client_support("1.1.0", "partial_rollout")
        additive = COMPAT.validate_payload(
            {"device_id": "synthetic-dev-1", "device_name": "synthetic-host", "device_label": "lab"},
            "1.0.0",
        )
        retry_res = PARENT_T01.execute_bounded_retry(
            ["transient_error", "transient_error", "ok"], RECEIPT["bounded_retry"]
        )
        ok = (
            n_minus_1["supported"] is True
            and n_current["supported"] is True
            and additive == {"status": "ok", "ignored_additive_fields": ["device_label"]}
            and retry_res == {"status": "ok", "reason": None, "attempts": 3, "total_wait_seconds": 6}
        )
        return {
            "disposition": "observed_pass" if ok else "failed",
            "outcome": "mixed_window_supported" if ok else "failed",
            "state_mutated": False,
            "supported_versions": ["1.0.0", "1.1.0"],
            "retry_attempts": retry_res["attempts"],
        }

    if check_id == "pos-rollback-to-safe-point":
        rb_steps = MIGRATE.plan_rollback(
            releases, applied_0003, active_readers={2}, target="0002"
        )
        rb_sql = MIGRATE.render_step(rb_steps[0], readers, releases, approved=False)
        past_checkpoint_blocked = False
        try:
            MIGRATE.plan_rollback(releases, applied_0002, active_readers={2}, target="0001")
        except MIGRATE.GateError:
            past_checkpoint_blocked = True
        return {
            "disposition": "observed_pass" if past_checkpoint_blocked else "failed",
            "outcome": "rollback_checkpoint_verified" if past_checkpoint_blocked else "failed",
            "state_mutated": False,
            "rollback_step": (rb_steps[0].action, rb_steps[0].release.id),
            "restores_from_archive": "archive_0003_device_labels_label" in rb_sql,
            "past_checkpoint_blocked_for_reader_2": past_checkpoint_blocked,
        }

    if check_id == "neg-stale-client-outside-window":
        sunset = PARENT_T01.evaluate_client_support("0.9.0", "partial_rollout")
        post_contract_n_minus_1 = PARENT_T01.evaluate_client_support("1.0.0", "post_contract")
        blocked = (
            sunset["supported"] is False
            and sunset["reason"] == "STALE_CLIENT_OUTSIDE_WINDOW"
            and post_contract_n_minus_1["supported"] is False
            and post_contract_n_minus_1["reason"] == "STALE_CLIENT_OUTSIDE_WINDOW"
        )
        return {
            "disposition": "expected_fail_blocked" if blocked else "observed_pass",
            "outcome": "blocked_stale_client" if blocked else "unexpected_pass",
            "failure_reason": "STALE_CLIENT_OUTSIDE_WINDOW",
            "state_mutated": False,
        }

    if check_id == "neg-unknown-version-rejected":
        unknown_partial = PARENT_T01.evaluate_client_support("9.9.9", "partial_rollout")
        unknown_post = PARENT_T01.evaluate_client_support("0.8.0", "post_contract")
        blocked = (
            unknown_partial["supported"] is False
            and unknown_partial["reason"] == "UNKNOWN_VERSION_REJECTED"
            and unknown_post["supported"] is False
            and unknown_post["reason"] == "UNKNOWN_VERSION_REJECTED"
        )
        return {
            "disposition": "expected_fail_blocked" if blocked else "observed_pass",
            "outcome": "blocked_unknown_version" if blocked else "unexpected_pass",
            "failure_reason": "UNKNOWN_VERSION_REJECTED",
            "state_mutated": False,
        }

    if check_id == "neg-contract-during-partial-rollout":
        blocked_reason = ""
        try:
            MIGRATE.plan_upgrade(
                releases,
                applied_0002,
                active_readers={1, 2},
                target="0003",
                approvals=[contract_token],
            )
        except MIGRATE.GateError as exc:
            blocked_reason = str(exc)
        blocked = "breaks deployed readers [1]" in blocked_reason
        return {
            "disposition": "expected_fail_blocked" if blocked else "observed_pass",
            "outcome": "blocked_reader_window" if blocked else "unexpected_pass",
            "failure_reason": "READER_WINDOW_VIOLATION",
            "state_mutated": False,
            "gate_error": blocked_reason,
        }

    if check_id == "neg-digest-mismatch":
        tampered = copy.deepcopy(RECEIPT)
        tampered["input_digests"]["schemas/observations/v1.json"] = "sha256:" + ("00" * 32)
        eval_res = _evaluate_receipt_offline(tampered, RUNBOOK)
        drift_blocked = False
        try:
            MIGRATE.plan_upgrade(releases, [(r1.id, "0" * 64)], active_readers={1})
        except MIGRATE.DriftError:
            drift_blocked = True
        blocked = (
            eval_res["decision"] == "rejected"
            and "digest_mismatch:schemas/observations/v1.json" in eval_res["violations"]
            and drift_blocked
        )
        return {
            "disposition": "expected_fail_blocked" if blocked else "observed_pass",
            "outcome": "blocked_digest_mismatch" if blocked else "unexpected_pass",
            "failure_reason": "INPUT_DIGEST_MISMATCH",
            "state_mutated": False,
        }

    if check_id == "neg-retry-budget-exhausted":
        exhausted = PARENT_T01.execute_bounded_retry(
            ["transient_error", "transient_error", "transient_error", "ok"],
            RECEIPT["bounded_retry"],
        )
        blocked = (
            exhausted["status"] == "aborted_and_rolled_back"
            and exhausted["reason"] == "RETRY_BUDGET_EXHAUSTED"
            and exhausted["attempts"] == 3
        )
        return {
            "disposition": "expected_fail_blocked" if blocked else "observed_pass",
            "outcome": "aborted_and_rolled_back" if blocked else "unexpected_pass",
            "failure_reason": "RETRY_BUDGET_EXHAUSTED",
            "state_mutated": False,
        }

    if check_id == "live-prod-cluster-upgrade":
        return {
            "disposition": "not_supported",
            "outcome": "out_of_scope_deferred",
            "state_mutated": False,
        }

    if check_id == "live-postgres-execution":
        with unittest.mock.patch.dict("os.environ", {}, clear=True):
            psql_client = MIGRATE.Psql.from_env()
        assert psql_client is None
        return {
            "disposition": "not_run",
            "outcome": "deferred_to_postgres_lane",
            "state_mutated": False,
        }

    raise AssertionError(f"Unhandled check_id: {check_id}")


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(imports & FORBIDDEN_RUNTIME_IMPORTS)

    for unique_key in (
        MOD_KEY_MIGRATE,
        MOD_KEY_COMPAT,
        MOD_KEY_PARENT_T01,
        MOD_KEY_SIBLING_ST01,
    ):
        assert unique_key in sys.modules

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    combined = "\n".join(
        [
            self_path.read_text(encoding="utf-8"),
            RECEIPT_PATH.read_text(encoding="utf-8"),
            RUNBOOK,
        ]
    )
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(combined), pattern.pattern


def test_st02_deliverable_metadata_and_pinned_hashes_match_repo() -> None:
    for path in (
        RECEIPT_PATH,
        RUNBOOK_PATH,
        ST02_PROMPT_PATH,
        MIGRATE_PATH,
        VERSIONS_COMPAT_PATH,
        OBSERVATION_SCHEMA_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1502" in prompt_text or "issues/1502" in prompt_text
    assert "tests/fixtures/release/e20-wp09/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["evidence_mode"] == "disposable_synthetic_only"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert (
        RECEIPT["overall_decision"]
        == "disposable_synthetic_runbook_verified_no_operational_approval"
    )

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    releases, _ = MIGRATE.load(SYNTHETIC_RELEASES_PATH)
    for rel in releases:
        assert RECEIPT["artifact_hashes"][f"release_{rel.name}"] == f"sha256:{rel.checksum}"

    vt = RECEIPT["version_transition"]
    assert vt["before"]["schema_checksum"] == RECEIPT["artifact_hashes"]["release_0001_device_labels"]
    assert (
        vt["intermediate_expand"]["schema_checksum"]
        == RECEIPT["artifact_hashes"]["release_0002_display_name_expand"]
    )
    assert vt["after"]["schema_checksum"] == RECEIPT["artifact_hashes"]["release_0003_drop_label_contract"]

    assert SIBLING_ST01.compare_runbook_with_receipt(RUNBOOK, RECEIPT, root=ROOT) == []


# --- 2. Execute every named synthetic control & smoke check ------------------


@pytest.mark.parametrize(
    "recorded",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_named_synthetic_control_execution_matches_receipt(recorded: dict[str, Any]) -> None:
    cid = recorded["id"]
    assert recorded["expected_disposition"] in VALID_DISPOSITIONS
    assert recorded["actual_disposition"] in VALID_DISPOSITIONS
    assert recorded["expected_disposition"] == recorded["actual_disposition"]
    assert recorded["expected_outcome"] == recorded["actual_outcome"]
    assert recorded["state_mutated"] is False

    observed = _execute_named_control(cid)
    assert observed["disposition"] == recorded["expected_disposition"], cid
    assert observed["disposition"] == recorded["actual_disposition"], cid
    assert observed["outcome"] == recorded["expected_outcome"], cid
    assert observed["outcome"] == recorded["actual_outcome"], cid
    assert observed["state_mutated"] is False, cid
    if recorded["kind"] == "negative_control":
        assert observed["failure_reason"] == recorded["failure_reason"], cid


def test_all_required_positive_negative_and_smoke_controls_are_present() -> None:
    check_ids = {c["id"] for c in RECEIPT["checks"]}
    assert set(REQUIRED_POSITIVE_IDS) <= check_ids
    assert set(REQUIRED_NEGATIVE_CONTROLS) <= check_ids
    smoke_ids = {s["id"] for s in RECEIPT["smoke_checks"]}
    assert smoke_ids == set(REQUIRED_SMOKE_IDS)


def test_disposable_n_minus_1_to_n_and_partial_rollout_fixtures_end_to_end() -> None:
    releases, readers = MIGRATE.load(SYNTHETIC_RELEASES_PATH)
    r1, r2, r3 = releases
    assert [r.id for r in releases] == ["0001", "0002", "0003"]
    assert [r.phase for r in releases] == ["expand", "expand", "contract"]
    assert [sorted(r.readers) for r in releases] == [[1], [1, 2], [2]]

    # N-1 (0001) -> expand (0002) keeps reader 1 and opens reader 2.
    expand_plan = MIGRATE.plan_upgrade(
        releases, [(r1.id, r1.checksum)], active_readers={1}, target="0002"
    )
    assert [(s.action, s.release.id) for s in expand_plan] == [("up", "0002")]
    expand_dry_run = MIGRATE.render_dry_run(expand_plan, readers, releases)
    assert "reader_1_ok" in expand_dry_run and "reader_2_ok" in expand_dry_run

    # Partial rollout: both 1.0.0 (reader 1) and 1.1.0 (reader 2) operate concurrently.
    assert COMPAT.negotiate("1.0.0") == {"status": "ok", "negotiated_version": "1.0.0"}
    assert COMPAT.negotiate("1.1.0") == {"status": "ok", "negotiated_version": "1.1.0"}
    assert COMPAT.validate_payload(
        {"device_id": "d1", "device_name": "n1", "device_label": "lbl"},
        "1.1.0",
    ) == {"status": "ok", "ignored_additive_fields": []}
    assert COMPAT.validate_payload(
        {"device_id": "d1", "device_name": "n1", "status": "deleted", "device_label": "lbl"},
        "1.1.0",
    )["status"] == "ok"
    assert COMPAT.validate_payload(
        {"device_id": "d1", "device_name": "n1", "status": "deleted"},
        "1.0.0",
    )["reason"] == "unknown_enum"

    # Contract (0003) requires active_readers={2} AND exact content-bound approval token.
    token = MIGRATE.Step(r3, "up").token
    assert token == RECEIPT["rollback_point"]["contract_approval_ref_example"]
    with pytest.raises(MIGRATE.GateError, match="approve with up:0003:"):
        MIGRATE.plan_upgrade(
            releases, [(r1.id, r1.checksum), (r2.id, r2.checksum)], active_readers={2}
        )
    with pytest.raises(MIGRATE.GateError, match="approve with up:0003:"):
        MIGRATE.plan_upgrade(
            releases,
            [(r1.id, r1.checksum), (r2.id, r2.checksum)],
            active_readers={2},
            approvals=["up:0003:0000000000000000"],
        )
    contract_plan = MIGRATE.plan_upgrade(
        releases,
        [(r1.id, r1.checksum), (r2.id, r2.checksum)],
        active_readers={2},
        approvals=[token],
    )
    assert [(s.action, s.release.id) for s in contract_plan] == [("up", "0003")]


@pytest.mark.parametrize(
    ("client_version", "stage", "expected_supported", "expected_reason"),
    [
        ("1.0.0", "partial_rollout", True, "WITHIN_EXPAND_WINDOW"),
        ("1.1.0", "partial_rollout", True, "WITHIN_EXPAND_WINDOW"),
        ("0.9.0", "partial_rollout", False, "STALE_CLIENT_OUTSIDE_WINDOW"),
        ("0.8.0", "partial_rollout", False, "UNKNOWN_VERSION_REJECTED"),
        ("1.2.0", "partial_rollout", False, "UNKNOWN_VERSION_REJECTED"),
        ("9.9.9", "partial_rollout", False, "UNKNOWN_VERSION_REJECTED"),
        ("1.1.0", "post_contract", True, "CURRENT_N_SUPPORTED"),
        ("1.0.0", "post_contract", False, "STALE_CLIENT_OUTSIDE_WINDOW"),
        ("0.9.0", "post_contract", False, "STALE_CLIENT_OUTSIDE_WINDOW"),
        ("9.9.9", "post_contract", False, "UNKNOWN_VERSION_REJECTED"),
    ],
)
def test_stale_client_supported_only_within_declared_window(
    client_version: str,
    stage: str,
    expected_supported: bool,
    expected_reason: str,
) -> None:
    res = PARENT_T01.evaluate_client_support(client_version, stage)
    assert res["supported"] is expected_supported
    assert res["reason"] == expected_reason


def test_sunset_migration_is_explicit_and_unknown_has_no_migration() -> None:
    sunset_neg = COMPAT.negotiate("0.9.0")
    assert sunset_neg["status"] == "sunset"
    assert sunset_neg["migration"] == {
        "from": "0.9.0",
        "to": "1.0.0",
        "field_map": {"name": "device_name"},
    }
    migrated = COMPAT.migrate_payload({"device_id": "d1", "name": "host-1"}, "0.9.0")
    assert migrated == {
        "status": "ok",
        "migrated_to": "1.0.0",
        "payload": {"device_id": "d1", "device_name": "host-1"},
    }
    assert COMPAT.migrate_payload({"name": "host-1"}, "9.9.9") == {
        "status": "incompatible",
        "reason": "no_migration_defined",
    }


def test_bounded_retry_schedule_and_total_wait_cap() -> None:
    policy = RECEIPT["bounded_retry"]
    assert policy == {
        "max_attempts": 3,
        "initial_delay_seconds": 2,
        "backoff_factor": 2,
        "max_delay_seconds": 8,
        "max_total_wait_seconds": 14,
        "on_exhaustion": "abort_and_rollback_to_checkpoint",
    }
    # Attempt 1 ok: zero wait.
    assert PARENT_T01.execute_bounded_retry(["ok"], policy) == {
        "status": "ok",
        "reason": None,
        "attempts": 1,
        "total_wait_seconds": 0,
    }
    # Attempt 2 ok: 2s wait.
    assert PARENT_T01.execute_bounded_retry(["transient_error", "ok"], policy) == {
        "status": "ok",
        "reason": None,
        "attempts": 2,
        "total_wait_seconds": 2,
    }
    # Attempt 3 ok: 2s + 4s = 6s wait.
    assert PARENT_T01.execute_bounded_retry(
        ["transient_error", "transient_error", "ok"], policy
    ) == {
        "status": "ok",
        "reason": None,
        "attempts": 3,
        "total_wait_seconds": 6,
    }
    # Attempt 3 fails -> aborts with RETRY_BUDGET_EXHAUSTED.
    assert PARENT_T01.execute_bounded_retry(
        ["transient_error", "transient_error", "transient_error"], policy
    ) == {
        "status": "aborted_and_rolled_back",
        "reason": "RETRY_BUDGET_EXHAUSTED",
        "attempts": 3,
        "total_wait_seconds": 6,
    }


# --- 3. Acceptance criterion: failed negative control blocks receipt -----------


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_every_failed_or_mutated_negative_control_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == neg_id)

    # 1) Negative control unexpectedly passing blocks the receipt.
    passed_neg = copy.deepcopy(RECEIPT)
    passed_neg["checks"][idx]["actual_disposition"] = "observed_pass"
    res_pass = _evaluate_receipt_offline(passed_neg, RUNBOOK)
    assert res_pass["decision"] == "rejected"
    assert res_pass["operational_approval_granted"] is False
    assert f"negative_control_failed:{neg_id}" in res_pass["violations"]

    # 2) Negative control mutating state blocks the receipt.
    mutated_neg = copy.deepcopy(RECEIPT)
    mutated_neg["checks"][idx]["state_mutated"] = True
    res_mut = _evaluate_receipt_offline(mutated_neg, RUNBOOK)
    assert res_mut["decision"] == "rejected"
    assert f"unexpected_state_mutation:{neg_id}" in res_mut["violations"]

    # 3) Negative control missing failure_reason blocks the receipt.
    no_reason = copy.deepcopy(RECEIPT)
    no_reason["checks"][idx]["failure_reason"] = ""
    res_reason = _evaluate_receipt_offline(no_reason, RUNBOOK)
    assert res_reason["decision"] == "rejected"
    assert f"negative_control_failed:{neg_id}" in res_reason["violations"]

    # 4) Omitting a required negative control blocks the receipt.
    omitted = copy.deepcopy(RECEIPT)
    omitted["checks"] = [c for c in omitted["checks"] if c["id"] != neg_id]
    res_omit = _evaluate_receipt_offline(omitted, RUNBOOK)
    assert res_omit["decision"] == "rejected"
    assert f"missing_negative_control:{neg_id}" in res_omit["violations"]


# --- 4. Architectural & package-specific invariants --------------------------


def test_three_collections_role_separation_lineage_and_passive_invariants() -> None:
    sr = RECEIPT["schema_readiness"]
    assert sr["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert tuple(MIGRATE.SCHEMAS) == ("user_data", "hardware_catalog", "software_catalog")
    assert sr["unit_records_schema"] == "user_data"
    assert sr["preserve_source_lineage"] is True
    assert sr["unverified_fields_explicit"] is True
    assert sr["passive_discovery_only"] is True
    assert sr["compute_requires_separate_opt_in"] is True
    assert sr["migrator_role"] == "uad_migrator"
    assert sr["app_reader_role"] == "uad_app_reader"
    assert sr["lock_timeout"] == "5s"

    # Every reader query and release SQL keeps unit-specific records in user_data.
    releases, readers = MIGRATE.load(SYNTHETIC_RELEASES_PATH)
    for reader_id, sql in readers.items():
        assert "user_data." in sql, reader_id
        assert "hardware_catalog." not in sql and "software_catalog." not in sql
    assert "ENABLE ROW LEVEL SECURITY" in releases[0].files["up.sql"]
    assert "FORCE ROW LEVEL SECURITY" in releases[0].files["up.sql"]

    # Observation schema keeps source lineage and explicit null for unverified catalog match.
    required_obs_fields = set(OBS_SCHEMA["required"])
    assert {
        "source_id",
        "source_record_id",
        "device_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "catalog_id",
        "match_confidence",
    } <= required_obs_fields
    assert OBS_SCHEMA["if"] == {"properties": {"catalog_id": {"type": "null"}}}
    assert OBS_SCHEMA["then"] == {"properties": {"match_confidence": {"type": "null"}}}


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths = {
        "receipt": RECEIPT_PATH,
        "runbook": RUNBOOK_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "migrate_py": MIGRATE_PATH,
        "versions_compat_py": VERSIONS_COMPAT_PATH,
        "observation_schema": OBSERVATION_SCHEMA_PATH,
        "readers_json": SYNTHETIC_RELEASES_PATH / "readers.json",
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
    }
    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    eval_result = _evaluate_receipt_offline(copy.deepcopy(RECEIPT), RUNBOOK)
    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded["id"])
        matched = (
            observed["disposition"] == recorded["expected_disposition"]
            and observed["disposition"] == recorded["actual_disposition"]
            and observed["outcome"] == recorded["expected_outcome"]
            and observed["outcome"] == recorded["actual_outcome"]
            and observed["state_mutated"] is False
        )
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition"],
                "matched": matched,
                "state_mutated": observed["state_mutated"],
            }
        )

    post_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": RECEIPT["schema_readiness"]["passive_discovery_only"],
        "operational_approval_granted": eval_result["operational_approval_granted"],
        "implicit_deploy_allowed": RECEIPT["implicit_deploy_allowed"],
        "receipt_decision": eval_result["decision"],
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": (
            eval_result["violations"] == []
            and all(item["matched"] for item in control_results)
        ),
        "exercised": {
            "total_checks": len(control_results),
            "positive_checks": sum(1 for c in control_results if c["kind"] == "positive"),
            "negative_controls": sum(
                1 for c in control_results if c["kind"] == "negative_control"
            ),
            "out_of_scope_checks": sum(
                1 for c in control_results if c["kind"] == "out_of_scope"
            ),
            "deferred_infra_checks": sum(
                1 for c in control_results if c["kind"] == "deferred_infra"
            ),
            "smoke_checks": len(RECEIPT["smoke_checks"]),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_verification_report_and_unexercised_capabilities() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["implicit_deploy_allowed"] is False
    assert (
        report["receipt_decision"]
        == "disposable_synthetic_runbook_verified_no_operational_approval"
    )
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 10,
        "positive_checks": 3,
        "negative_controls": 5,
        "out_of_scope_checks": 1,
        "deferred_infra_checks": 1,
        "smoke_checks": 4,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["operational_approval_granted"] is False
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
