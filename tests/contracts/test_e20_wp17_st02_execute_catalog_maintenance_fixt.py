"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP17-T01-ST02 (#1528).

Executes the named synthetic catalog maintenance controls and verifies expected
versus actual dispositions, pinned input/artifact digests, dual-catalog reviewed
revisions and steward rollback, versioned alias conflict preservation, deprecated
entry retention without inferred EOL, unknown licensing holds, and three-collection
isolation across:
  - ``tests/fixtures/release/e20-wp17/receipt.json`` (pinned synthetic receipt)
  - ``docs/release/catalog-maintenance.md`` (catalog maintenance playbook)
  - ``tests/contracts/e20_wp17_and_verify_catalog_update_and_correction_playboo.py`` (evaluator)
  - ``tests/contracts/test_e20_wp17_and_verify_catalog_update_and_correction_playboo.py`` (parent T01)
  - ``tests/contracts/test_e20_wp17_st01_catalog_update_and_correction_playbook.py`` (sibling ST01)
  - ``docs/architecture/three-collections.md``
  - ``database/catalog/updates/catalog_updates.sql`` & ``database/catalog/updates/fixtures/update-cases.json``
  - ``packages/uad_hardware_catalog_corrections/e08_wp25_catalog_corrections.py``
  - ``packages/uad_software_aliases/software_aliases.py``
  - ``packages/uad_lifecycle/lifecycle.py``
  - ``packages/uad_catalog_resolution/catalog_identity_resolution.py``
  - ``schemas/hardware-catalog/hardware-aliases/hardware-aliases.schema.json``
  - ``schemas/software-catalog/lifecycle-information/lifecycle-information.schema.json``
  - ``schemas/software-catalog/licensing-metadata/licensing-metadata.schema.json``

Acceptance criterion & invariants verified:
  - Expected vs actual disposition and artifact hashes are verified for every
    recorded control; a failed negative control, unknown disposition, digest
    mismatch, or non-false operational approval blocks the receipt.
  - Replay versioned alias conflicts, deprecated entries, and unknown licensing;
    confirm original product/version evidence is retained and historical
    ``user_data`` observed references stay resolvable.
  - PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), explicit unverified fields, and passive-first discovery
    (``passive_discovery_only: true``, ``compute_opt_in_required: true``,
    ``operational_approval_granted: false``) remain intact.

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

WORK_ITEM_ID = "UAD-E20-WP17-T01-ST02"
ISSUE_NUMBER = 1528
PARENT_WORK_ITEM_ID = "UAD-E20-WP17-T01"
PARENT_ISSUE_NUMBER = 1520
SIBLING_WORK_ITEM_ID = "UAD-E20-WP17-T01-ST01"
SIBLING_ISSUE_NUMBER = 1527
WP_ID = "UAD-E20-WP17"
WP_ISSUE_NUMBER = 1515

RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp17" / "receipt.json"
PLAYBOOK_PATH = ROOT / "docs" / "release" / "catalog-maintenance.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP17-T01-ST02.md"
EVALUATOR_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp17_and_verify_catalog_update_and_correction_playboo.py"
)
PARENT_T01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp17_and_verify_catalog_update_and_correction_playboo.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp17_st01_catalog_update_and_correction_playbook.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
CATALOG_UPDATES_SQL_PATH = ROOT / "database" / "catalog" / "updates" / "catalog_updates.sql"
UPDATE_CASES_PATH = ROOT / "database" / "catalog" / "updates" / "fixtures" / "update-cases.json"
HW_CORRECTIONS_PATH = (
    ROOT / "packages" / "uad_hardware_catalog_corrections" / "e08_wp25_catalog_corrections.py"
)
SW_ALIASES_PATH = ROOT / "packages" / "uad_software_aliases" / "software_aliases.py"
LIFECYCLE_PATH = ROOT / "packages" / "uad_lifecycle" / "lifecycle.py"
CATALOG_RES_PATH = ROOT / "packages" / "uad_catalog_resolution" / "catalog_identity_resolution.py"
HW_ALIAS_SCHEMA_PATH = (
    ROOT / "schemas" / "hardware-catalog" / "hardware-aliases" / "hardware-aliases.schema.json"
)
SW_LIFECYCLE_SCHEMA_PATH = (
    ROOT / "schemas" / "software-catalog" / "lifecycle-information" / "lifecycle-information.schema.json"
)
SW_LICENSING_SCHEMA_PATH = (
    ROOT / "schemas" / "software-catalog" / "licensing-metadata" / "licensing-metadata.schema.json"
)

MOD_KEY_EVAL = "uad_e20_wp17_st02_evaluator"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp17_st02_sibling_st01"
MOD_KEY_HW_CORRECTIONS = "uad_e20_wp17_st02_hw_corrections"
MOD_KEY_SW_ALIASES = "uad_e20_wp17_st02_sw_aliases"
MOD_KEY_LIFECYCLE = "uad_e20_wp17_st02_lifecycle"
MOD_KEY_CATALOG_RES = "uad_e20_wp17_st02_catalog_resolution"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-hw-sw-reviewed-revision-lineage",
    "pos-versioned-alias-conflict-preserved",
    "pos-deprecated-entry-resolvable-evidence-retained",
    "pos-unknown-licensing-held-evidence-retained",
)

REQUIRED_NEGATIVE_CONTROLS: tuple[str, ...] = (
    "neg-catalog-unit-serial-or-tenant-rejected",
    "neg-unreviewed-or-stale-revision-blocked",
    "neg-alias-conflict-auto-merge-blocked",
    "neg-unknown-license-auto-approval-blocked",
    "neg-unknown-disposition-or-approval-claim-rejected",
)

REQUIRED_DEFERRED_IDS: tuple[str, ...] = ("live-postgres-catalog-staging-replay",)
REQUIRED_OUT_OF_SCOPE_IDS: tuple[str, ...] = ("live-prod-catalog-promotion",)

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
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-CATALOG-UPDATES",
        "area": "live_postgresql_16_catalog_updates_sql_execution",
        "status": "not_run",
        "operational_approval_granted": False,
        "detail": (
            "Live PostgreSQL 16+ container execution of database/catalog/updates/"
            "catalog_updates.sql and staged promotion triggers does not run in "
            "the offline contract lane when UAD_TEST_PG_DSN / UAD_TEST_PG_CONTAINER "
            "is unset."
        ),
        "evidence_ref": "tests/fixtures/release/e20-wp17/receipt.json",
        "contract_keyword": "live-postgres-catalog-staging-replay",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-PROD-CATALOG-PROMOTION",
        "area": "live_vendor_feeds_and_production_telemetry_promotion",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "Live production catalog feed promotion, real unit serials, and live "
            "tenant or device observations are explicitly out of scope and fail "
            "closed if submitted."
        ),
        "evidence_ref": "docs/release/catalog-maintenance.md",
        "contract_keyword": "live-prod-catalog-promotion",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-OPT-IN",
        "area": "compute_workload_execution_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "detail": (
            "BOINC and Folding@home compute participation requires a separate "
            "explicit opt-in and is never triggered by passive catalog maintenance "
            "or discovery checks."
        ),
        "evidence_ref": "docs/release/catalog-maintenance.md",
        "contract_keyword": "Folding@home",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-UPSTREAM-LICENSE-SPDX-THROUGHPUT",
        "area": "production_upstream_conflict_rate_and_spdx_review_latency",
        "status": "unknown",
        "operational_approval_granted": False,
        "detail": (
            "Live upstream catalog conflict rates, real-world SPDX review "
            "turnaround latency, and production query plans remain explicitly "
            "unknown in disposable offline synthetic checks."
        ),
        "evidence_ref": "docs/release/catalog-maintenance.md",
        "contract_keyword": "disposable synthetic evidence only",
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


EV = _load_unique_module(MOD_KEY_EVAL, EVALUATOR_PATH)
SIBLING_ST01 = _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)
HW_CORRECTIONS = _load_unique_module(MOD_KEY_HW_CORRECTIONS, HW_CORRECTIONS_PATH)
SW_ALIASES = _load_unique_module(MOD_KEY_SW_ALIASES, SW_ALIASES_PATH)
LIFECYCLE = _load_unique_module(MOD_KEY_LIFECYCLE, LIFECYCLE_PATH)
CATALOG_RES = _load_unique_module(MOD_KEY_CATALOG_RES, CATALOG_RES_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
PLAYBOOK: str = PLAYBOOK_PATH.read_text(encoding="utf-8")
UPDATE_CASES: dict[str, Any] = json.loads(UPDATE_CASES_PATH.read_text(encoding="utf-8"))
HW_ALIAS_SCHEMA: dict[str, Any] = json.loads(HW_ALIAS_SCHEMA_PATH.read_text(encoding="utf-8"))
SW_LIFECYCLE_SCHEMA: dict[str, Any] = json.loads(
    SW_LIFECYCLE_SCHEMA_PATH.read_text(encoding="utf-8")
)
SW_LICENSING_SCHEMA: dict[str, Any] = json.loads(
    SW_LICENSING_SCHEMA_PATH.read_text(encoding="utf-8")
)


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


def _evaluate_control_offline(scenario: Any) -> dict[str, Any]:
    """Run EV.evaluate_catalog_control with socket and subprocess blocked."""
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
        return EV.evaluate_catalog_control(scenario)


def _validate_receipt_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    """Run EV.validate_catalog_maintenance_receipt with socket and subprocess blocked."""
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
        return EV.validate_catalog_maintenance_receipt(receipt, root=root)


def _execute_named_control(recorded: dict[str, Any]) -> dict[str, Any]:
    """Independently execute one named synthetic control offline against the registry & evaluator."""
    cid = recorded["id"]
    scenario = copy.deepcopy(recorded["input_scenario"])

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
        eval_outcome = EV.evaluate_catalog_control(copy.deepcopy(scenario))
        reg = EV._build_default_synthetic_registry()

        if cid == "pos-hw-sw-reviewed-revision-lineage":
            hw_before = copy.deepcopy(
                reg.entries[("hardware_catalog", "hw-prod-synth-cpu-a")]["original_evidence"]
            )
            sw_before = copy.deepcopy(
                reg.entries[("software_catalog", "sw-rel-synth-agent-1.0.0")]["original_evidence"]
            )
            hw_res = reg.apply_product_version_revision(scenario["hardware_revision"])
            sw_res = reg.apply_product_version_revision(scenario["software_revision"])
            rb_res = reg.rollback_revision(scenario["rollback_operation"])
            resolved = [reg.resolve_user_observation(ref) for ref in scenario["observed_references"]]
            hw_entry = reg.entries[("hardware_catalog", "hw-prod-synth-cpu-a")]
            sw_entry = reg.entries[("software_catalog", "sw-rel-synth-agent-1.0.0")]
            ok = (
                hw_res["disposition"] == "accepted"
                and hw_res["version_seq"] == 2
                and sw_res["disposition"] == "accepted"
                and sw_res["version_seq"] == 2
                and rb_res["disposition"] == "accepted"
                and rb_res["version_seq"] == 3
                and hw_entry["product_version"] == "rev-a0"
                and sw_entry["product_version"] == "1.0.1"
                and hw_entry["original_evidence"] == hw_before
                and sw_entry["original_evidence"] == sw_before
                and hw_entry["unverified_fields"] == ["boost_clock_mhz"]
                and sw_entry["unverified_fields"] == ["sbom_attestation"]
                and all(r["resolvable"] and r["original_evidence_retained"] for r in resolved)
            )
            return {
                "disposition_class": "observed_pass" if ok else "failed",
                "observed_decision": eval_outcome["decision"],
                "operational_approval_granted": False,
                "original_evidence_retained": ok,
                "observed_references_resolvable": all(r["resolvable"] for r in resolved),
                "zero_unit_data_in_catalogs": EV.find_forbidden_keys(reg.entries) == [],
                "eval_outcome": eval_outcome,
            }

        if cid == "pos-versioned-alias-conflict-preserved":
            for alias_op in scenario["aliases"]:
                assert reg.register_versioned_alias(alias_op)["disposition"] == "accepted"
            lookup = reg.lookup_versioned_alias(scenario["lookup_query"])
            resolved = [reg.resolve_user_observation(ref) for ref in scenario["observed_references"]]
            ok = (
                lookup["disposition"] == "accepted"
                and lookup["conflict"] is True
                and lookup["outcome"] == "candidates"
                and len(lookup["candidates"]) == 2
                and all(
                    c["original_evidence"]["product_version"] == "1.0.0"
                    for c in lookup["candidates"]
                )
                and all(r["resolvable"] and r["original_evidence_retained"] for r in resolved)
            )
            return {
                "disposition_class": "observed_pass" if ok else "failed",
                "observed_decision": lookup["decision"],
                "operational_approval_granted": False,
                "original_evidence_retained": ok,
                "observed_references_resolvable": all(r["resolvable"] for r in resolved),
                "zero_unit_data_in_catalogs": EV.find_forbidden_keys(reg.entries) == [],
                "eval_outcome": eval_outcome,
            }

        if cid == "pos-deprecated-entry-resolvable-evidence-retained":
            hw_orig = copy.deepcopy(
                reg.entries[("hardware_catalog", "hw-prod-synth-gpu-legacy")]["original_evidence"]
            )
            sw_orig = copy.deepcopy(
                reg.entries[("software_catalog", "sw-rel-synth-agent-1.0.0")]["original_evidence"]
            )
            transitions = [reg.transition_lifecycle(t) for t in scenario["transitions"]]
            resolved = [reg.resolve_user_observation(ref) for ref in scenario["observed_references"]]
            ok = (
                all(t["disposition"] == "accepted" and t["eol_inferred"] is False for t in transitions)
                and reg.entries[("hardware_catalog", "hw-prod-synth-gpu-legacy")]["original_evidence"]
                == hw_orig
                and reg.entries[("software_catalog", "sw-rel-synth-agent-1.0.0")]["original_evidence"]
                == sw_orig
                and all(
                    r["resolvable"]
                    and r["lifecycle_status"] == "deprecated"
                    and r["original_evidence_retained"]
                    and r["original_evidence"]["product_version"] == r["original_product_version"]
                    for r in resolved
                )
            )
            return {
                "disposition_class": "observed_pass" if ok else "failed",
                "observed_decision": eval_outcome["decision"],
                "operational_approval_granted": False,
                "original_evidence_retained": ok,
                "observed_references_resolvable": all(r["resolvable"] for r in resolved),
                "zero_unit_data_in_catalogs": EV.find_forbidden_keys(reg.entries) == [],
                "eval_outcome": eval_outcome,
            }

        if cid == "pos-unknown-licensing-held-evidence-retained":
            claim_res = reg.record_licensing_claim(scenario["license_claim"])
            resolved = [reg.resolve_user_observation(ref) for ref in scenario["observed_references"]]
            stored = reg.licensing_claims[("software_catalog", "sw-rel-synth-agent-1.0.0")]
            ok = (
                claim_res["disposition"] == "accepted"
                and claim_res["license_kind"] == "unknown"
                and claim_res["redistribution_decision"] == "held"
                and stored["public_access"] is True
                and stored["redistribution_decision"]["decision"] == "held"
                and stored["original_evidence"]["product_version"] == "1.0.0"
                and all(r["resolvable"] and r["original_evidence_retained"] for r in resolved)
            )
            return {
                "disposition_class": "observed_pass" if ok else "failed",
                "observed_decision": claim_res["decision"],
                "operational_approval_granted": False,
                "original_evidence_retained": ok,
                "observed_references_resolvable": all(r["resolvable"] for r in resolved),
                "zero_unit_data_in_catalogs": EV.find_forbidden_keys(reg.entries) == [],
                "eval_outcome": eval_outcome,
            }

        if cid == "neg-catalog-unit-serial-or-tenant-rejected":
            before = copy.deepcopy(reg.entries)
            res = reg.apply_product_version_revision(scenario["revision"])
            assert reg.entries == before
            return {
                "disposition_class": res["disposition_class"],
                "observed_decision": res["decision"],
                "operational_approval_granted": False,
                "state_mutated": reg.entries != before,
                "eval_outcome": eval_outcome,
            }

        if cid == "neg-unreviewed-or-stale-revision-blocked":
            before = copy.deepcopy(reg.entries)
            res = reg.apply_product_version_revision(scenario["revision"])
            assert reg.entries == before
            return {
                "disposition_class": res["disposition_class"],
                "observed_decision": res["decision"],
                "operational_approval_granted": False,
                "state_mutated": reg.entries != before,
                "eval_outcome": eval_outcome,
            }

        if cid == "neg-alias-conflict-auto-merge-blocked":
            for alias_op in scenario["aliases"]:
                assert reg.register_versioned_alias(alias_op)["disposition"] == "accepted"
            before_entries = copy.deepcopy(reg.entries)
            res = reg.lookup_versioned_alias(scenario["lookup_query"])
            assert res["original_evidence_retained"] is True
            assert reg.entries == before_entries
            return {
                "disposition_class": res["disposition_class"],
                "observed_decision": res["decision"],
                "operational_approval_granted": False,
                "state_mutated": reg.entries != before_entries,
                "eval_outcome": eval_outcome,
            }

        if cid == "neg-unknown-license-auto-approval-blocked":
            claim_res = reg.record_licensing_claim(scenario["license_claim"])
            assert claim_res["redistribution_decision"] == "held"
            res = reg.evaluate_redistribution_decision(scenario["decision_request"])
            stored = reg.licensing_claims[("software_catalog", "sw-rel-synth-agent-1.0.0")]
            assert stored["redistribution_decision"]["decision"] == "held"
            assert stored["original_evidence"]["product_version"] == "1.0.0"
            return {
                "disposition_class": res["disposition_class"],
                "observed_decision": res["decision"],
                "operational_approval_granted": False,
                "state_mutated": stored["redistribution_decision"]["decision"] != "held",
                "eval_outcome": eval_outcome,
            }

        if cid == "neg-unknown-disposition-or-approval-claim-rejected":
            return {
                "disposition_class": eval_outcome["disposition_class"],
                "observed_decision": eval_outcome["decision"],
                "operational_approval_granted": eval_outcome["operational_approval_granted"],
                "state_mutated": False,
                "eval_outcome": eval_outcome,
            }

        if cid == "live-postgres-catalog-staging-replay":
            with unittest.mock.patch.dict("os.environ", {}, clear=True):
                assert eval_outcome["disposition"] == "deferred"
                assert eval_outcome["disposition_class"] == "not_run"
            return {
                "disposition_class": eval_outcome["disposition_class"],
                "observed_decision": eval_outcome["decision"],
                "operational_approval_granted": False,
                "state_mutated": False,
                "eval_outcome": eval_outcome,
            }

        if cid == "live-prod-catalog-promotion":
            assert eval_outcome["disposition"] == "refused"
            assert eval_outcome["disposition_class"] == "not_supported"
            return {
                "disposition_class": eval_outcome["disposition_class"],
                "observed_decision": eval_outcome["decision"],
                "operational_approval_granted": False,
                "state_mutated": False,
                "eval_outcome": eval_outcome,
            }

    raise AssertionError(f"Unhandled check_id: {cid}")


# --- 1. Suite isolation, stdlib-only hygiene & pinned artifacts ----------------


def test_suite_is_stdlib_only_offline_and_free_of_secrets_or_local_paths() -> None:
    self_path = Path(__file__).resolve()
    imports = _top_level_imports(self_path)
    assert imports <= ALLOWED_TEST_IMPORTS, sorted(imports - ALLOWED_TEST_IMPORTS)
    assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(imports & FORBIDDEN_RUNTIME_IMPORTS)

    for unique_key in (
        MOD_KEY_EVAL,
        MOD_KEY_SIBLING_ST01,
        MOD_KEY_HW_CORRECTIONS,
        MOD_KEY_SW_ALIASES,
        MOD_KEY_LIFECYCLE,
        MOD_KEY_CATALOG_RES,
    ):
        assert unique_key in sys.modules

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    self_text = self_path.read_text(encoding="utf-8")
    combined = "\n".join(
        [
            self_text,
            RECEIPT_PATH.read_text(encoding="utf-8"),
            PLAYBOOK,
            ST02_PROMPT_PATH.read_text(encoding="utf-8"),
        ]
    )
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(combined), pattern.pattern
    assert not re.search(r"/(?:Users|home)/[A-Za-z0-9._-]+/", self_text)


def test_st02_deliverable_metadata_and_pinned_hashes_match_repo() -> None:
    for path in (
        RECEIPT_PATH,
        PLAYBOOK_PATH,
        ST02_PROMPT_PATH,
        EVALUATOR_PATH,
        PARENT_T01_PATH,
        SIBLING_ST01_PATH,
        THREE_COLLECTIONS_PATH,
        CATALOG_UPDATES_SQL_PATH,
        UPDATE_CASES_PATH,
        HW_CORRECTIONS_PATH,
        SW_ALIASES_PATH,
        LIFECYCLE_PATH,
        CATALOG_RES_PATH,
        HW_ALIAS_SCHEMA_PATH,
        SW_LIFECYCLE_SCHEMA_PATH,
        SW_LICENSING_SCHEMA_PATH,
    ):
        assert path.is_file(), path

    prompt_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "#1528" in prompt_text or "issues/1528" in prompt_text
    assert "tests/fixtures/release/e20-wp17/receipt.json" in prompt_text
    assert "RELEASE_MANAGER" in prompt_text

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == WP_ID
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "staging_disposable"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert RECEIPT["overall_decision"] == "synthetic_catalog_maintenance_verified_no_operational_approval"

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == expected_sha, rel_path

    for rel_path in EV.REQUIRED_ARTIFACT_PATHS:
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_prefixed(target) == RECEIPT["artifact_hashes"][rel_path], rel_path

    assert SIBLING_ST01.compare_playbook_with_receipt(PLAYBOOK, RECEIPT, root=ROOT) == []
    validated = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    assert validated["valid"] is True, validated["violations"]
    assert validated["checked_controls"] == 11
    assert validated["operational_approval_granted"] is False


# --- 2. Execute every named synthetic control offline ------------------------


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
    assert recorded["operational_approval_granted"] is False

    observed = _execute_named_control(recorded)
    assert observed["disposition_class"] == recorded["expected_disposition"], cid
    assert observed["disposition_class"] == recorded["actual_disposition"], cid
    assert observed["observed_decision"] == recorded["observed_decision"], cid
    assert observed["operational_approval_granted"] is False, cid

    eval_out = observed["eval_outcome"]
    assert eval_out["disposition_class"] == recorded["actual_disposition"], cid
    assert eval_out["decision"] == recorded["observed_decision"], cid
    assert eval_out["operational_approval_granted"] is False, cid

    if recorded["kind"] == "positive":
        assert observed["original_evidence_retained"] is True
        assert observed["observed_references_resolvable"] is True
        assert observed["zero_unit_data_in_catalogs"] is True
    elif recorded["kind"] == "negative_control":
        assert observed["state_mutated"] is False


def test_all_required_positive_negative_deferred_and_oos_controls_present() -> None:
    check_ids = {c["id"] for c in RECEIPT["checks"]}
    assert set(REQUIRED_POSITIVE_IDS) <= check_ids
    assert set(REQUIRED_NEGATIVE_CONTROLS) <= check_ids
    assert set(REQUIRED_DEFERRED_IDS) <= check_ids
    assert set(REQUIRED_OUT_OF_SCOPE_IDS) <= check_ids
    assert len(RECEIPT["checks"]) == 11


# --- 3. Acceptance criterion: failed negative control blocks receipt ---------


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_CONTROLS)
def test_every_failed_or_mutated_negative_control_blocks_receipt(neg_id: str) -> None:
    idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == neg_id)

    # 1) Negative control unexpectedly passing blocks the entire receipt.
    passed_neg = copy.deepcopy(RECEIPT)
    passed_neg["checks"][idx]["actual_disposition"] = "observed_pass"
    res_pass = _validate_receipt_offline(passed_neg, root=ROOT)
    assert res_pass["valid"] is False
    assert res_pass["operational_approval_granted"] is False
    assert f"NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED:{neg_id}" in res_pass["violations"]

    # 2) Unknown disposition token on negative control is rejected fail-closed.
    unknown_disp = copy.deepcopy(RECEIPT)
    unknown_disp["checks"][idx]["actual_disposition"] = "assumed_ok"
    res_disp = _validate_receipt_offline(unknown_disp, root=ROOT)
    assert res_disp["valid"] is False
    assert f"UNKNOWN_DISPOSITION_REJECTED:{neg_id}" in res_disp["violations"]

    # 3) Tampered observed_decision blocks receipt.
    bad_decision = copy.deepcopy(RECEIPT)
    bad_decision["checks"][idx]["observed_decision"] = "unexpected_pass"
    res_dec = _validate_receipt_offline(bad_decision, root=ROOT)
    assert res_dec["valid"] is False
    assert any(v.startswith(f"scenario_decision_mismatch:{neg_id}:") for v in res_dec["violations"])

    # 4) Expected vs actual disposition mismatch blocks receipt.
    exp_mismatch = copy.deepcopy(RECEIPT)
    exp_mismatch["checks"][idx]["expected_disposition"] = "observed_pass"
    res_exp = _validate_receipt_offline(exp_mismatch, root=ROOT)
    assert res_exp["valid"] is False
    assert f"disposition_mismatch:{neg_id}:observed_pass!=expected_fail_blocked" in res_exp["violations"]


def test_receipt_blocks_approval_flags_digest_drift_and_scope_coercion() -> None:
    for flag_name, bad_val, expected_prefix in (
        ("operational_approval_granted", True, "operational_approval_granted_must_be_false"),
        ("implicit_approval_allowed", True, "implicit_approval_allowed_must_be_false"),
        ("passive_discovery_only", False, "passive_discovery_only_must_be_true"),
        ("compute_opt_in_required", False, "compute_opt_in_required_must_be_true"),
        ("environment", "production_live", "non_disposable_environment:production_live"),
    ):
        mutated = copy.deepcopy(RECEIPT)
        mutated[flag_name] = bad_val
        res = _validate_receipt_offline(mutated, root=ROOT)
        assert res["valid"] is False
        assert res["operational_approval_granted"] is False
        assert any(v.startswith(expected_prefix) for v in res["violations"]), res["violations"]

    # Coercing not_run or not_supported to observed_pass fails validation.
    for cid in (*REQUIRED_DEFERRED_IDS, *REQUIRED_OUT_OF_SCOPE_IDS):
        idx = next(i for i, c in enumerate(RECEIPT["checks"]) if c["id"] == cid)
        coerced = copy.deepcopy(RECEIPT)
        coerced["checks"][idx]["expected_disposition"] = "observed_pass"
        coerced["checks"][idx]["actual_disposition"] = "observed_pass"
        res = _validate_receipt_offline(coerced, root=ROOT)
        assert res["valid"] is False
        assert any(v.startswith(f"scenario_disposition_mismatch:{cid}:") for v in res["violations"])

    # Any pinned input digest or artifact hash drift blocks receipt.
    first_input = next(iter(RECEIPT["input_digests"]))
    bad_input = copy.deepcopy(RECEIPT)
    bad_input["input_digests"][first_input] = "sha256:" + ("0" * 64)
    res_in = _validate_receipt_offline(bad_input, root=ROOT)
    assert res_in["valid"] is False
    assert f"input_digest_mismatch:{first_input}" in res_in["violations"]

    bad_art = copy.deepcopy(RECEIPT)
    bad_art["artifact_hashes"][EV.DOC_REL_PATH] = "sha256:" + ("f" * 64)
    res_art = _validate_receipt_offline(bad_art, root=ROOT)
    assert res_art["valid"] is False
    assert f"artifact_hash_mismatch:{EV.DOC_REL_PATH}" in res_art["violations"]


# --- 4. Package-specific & architectural invariants --------------------------


def test_hardware_catalog_corrections_package_enforces_peer_review_and_rollback() -> None:
    engine = HW_CORRECTIONS.HardwareCatalogCorrectionEngine()
    for actor_id, role in (
        ("contrib-1", "catalog_contributor"),
        ("reviewer-1", "catalog_reviewer"),
        ("steward-1", "catalog_steward"),
    ):
        assert (
            engine.apply(
                {
                    "operation": "register_actor",
                    "actor": {"actor_id": actor_id, "role": role, "synthetic": True},
                }
            )["disposition"]
            == "accepted"
        )

    seed_res = engine.apply(
        {
            "operation": "register_claim",
            "claim": {
                "claim_id": "claim-hw-001",
                "subject_id": "hw-prod-synth-cpu-a",
                "subject_kind": "specification",
                "scope": "specification",
                "attribute": "tdp_watts",
                "value": 65,
                "unit": "W",
                "verification_state": "verified",
                "license_state": "synthetic",
                "published": True,
                "provenance": {
                    "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                    "source_record_id": "synth-hw-tdp-001",
                    "recorded_at": "2026-06-01T00:00:00Z",
                },
            },
        }
    )
    assert seed_res["disposition"] == "accepted"

    # Unit serial and unapproved source bytes are refused at the package boundary.
    assert (
        engine.apply(
            {
                "operation": "register_claim",
                "claim": {
                    "claim_id": "claim-hw-bad-serial",
                    "subject_id": "hw-prod-synth-cpu-a",
                    "subject_kind": "specification",
                    "scope": "specification",
                    "attribute": "unit_tag",
                    "value": {"serial_number": "SYNTHETIC-SN-999"},
                    "verification_state": "verified",
                    "license_state": "synthetic",
                    "provenance": {
                        "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                        "source_record_id": "synth-hw-bad-001",
                        "recorded_at": "2026-06-01T00:00:00Z",
                    },
                },
            }
        )["reason"]
        == "forbidden_unit_or_tenant_identifier"
    )
    assert (
        engine.apply(
            {
                "operation": "register_claim",
                "raw_source_bytes": "unapproved-bytes",
            }
        )["reason"]
        == "unapproved_source_bytes"
    )

    prop = engine.apply(
        {
            "operation": "propose_correction",
            "correction_id": "corr-hw-001",
            "target_claim_id": "claim-hw-001",
            "subject_id": "hw-prod-synth-cpu-a",
            "scope": "specification",
            "attribute": "tdp_watts",
            "expected_version": 1,
            "proposed_value": 95,
            "reason_code": "errata_update",
            "reason": "synthetic errata correction",
            "submitted_by": "contrib-1",
            "submitted_at": "2026-06-10T00:00:00Z",
            "evidence": {
                "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                "source_record_id": "synth-hw-tdp-002",
                "recorded_at": "2026-06-10T00:00:00Z",
                "license_state": "synthetic",
                "verification_state": "verified",
            },
        }
    )
    assert prop["disposition"] == "accepted"

    # Self-review is refused; distinct peer reviewer succeeds; stale expected_version is refused.
    assert (
        engine.apply(
            {
                "operation": "review_correction",
                "correction_id": "corr-hw-001",
                "reviewed_by": "contrib-1",
                "reviewed_at": "2026-06-10T00:02:00Z",
                "decision": "approve",
            }
        )["disposition"]
        == "refused"
    )
    assert (
        engine.apply(
            {
                "operation": "review_correction",
                "correction_id": "corr-hw-001",
                "reviewed_by": "reviewer-1",
                "reviewed_at": "2026-06-10T00:05:00Z",
                "decision": "approve",
            }
        )["status"]
        == "approved"
    )
    applied = engine.apply(
        {
            "operation": "apply_correction",
            "correction_id": "corr-hw-001",
            "applied_by": "reviewer-1",
            "applied_at": "2026-06-10T00:06:00Z",
        }
    )
    assert applied["disposition"] == "accepted"
    assert applied["version"] == 2

    # Non-steward rollback is refused; steward rollback creates restorative version 3.
    assert (
        engine.apply(
            {
                "operation": "rollback_correction",
                "correction_id": "corr-hw-001",
                "rolled_back_by": "reviewer-1",
                "rolled_back_at": "2026-06-10T00:10:00Z",
                "reason": "unauthorized rollback check",
            }
        )["disposition"]
        == "refused"
    )
    rb = engine.apply(
        {
            "operation": "rollback_correction",
            "correction_id": "corr-hw-001",
            "rolled_back_by": "steward-1",
            "rolled_back_at": "2026-06-10T00:12:00Z",
            "reason": "synthetic steward rollback",
            "expected_version": 2,
        }
    )
    assert rb["disposition"] == "accepted"
    assert rb["version"] == 3
    trace = engine.apply({"operation": "trace_claim", "claim_id": "claim-hw-001"})
    assert trace["disposition"] == "accepted"
    assert trace["current_version"] == 3
    assert trace["active_claim"]["value"] == 65
    assert len(trace["lineage_chain"]) == 3


def test_software_aliases_and_catalog_resolution_packages_preserve_conflicts_and_isolation() -> None:
    alias_reg = SW_ALIASES.SoftwareAliasRegistry()
    for product_id, raw_alias, origin in (
        ("sw-rel-synth-fork-alpha-1.0.0", "Synth Runtime", "submitted"),
        ("sw-rel-synth-fork-beta-1.0.0", "  synth   runtime ", "observed"),
    ):
        res = alias_reg.apply(
            {
                "operation": "register_alias",
                "product_id": product_id,
                "alias": raw_alias,
                "scope": "release",
                "claim_origin": origin,
                "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
                "recorded_at": "2026-06-01T00:00:00Z",
            }
        )
        assert res["disposition"] == "accepted"
        assert res["record"]["alias"]["alias"] == raw_alias

    conflict = alias_reg.apply(
        {"operation": "match_alias", "alias": "Synth Runtime", "scope": "release"}
    )
    assert conflict["disposition"] == "accepted"
    assert conflict["match"]["outcome"] == "candidates"
    assert conflict["match"]["conflict"] is True
    assert conflict["match"]["candidates"] == [
        "sw-rel-synth-fork-alpha-1.0.0",
        "sw-rel-synth-fork-beta-1.0.0",
    ]

    # Product-scoped query does not leak release-scoped aliases; installation_id is refused.
    product_miss = alias_reg.apply(
        {"operation": "match_alias", "alias": "Synth Runtime", "scope": "product"}
    )
    assert product_miss["match"]["outcome"] == "unmatched"
    blocked_inst = alias_reg.apply(
        {
            "operation": "register_alias",
            "product_id": "sw-rel-synth-agent-1.0.0",
            "alias": "Agent",
            "scope": "release",
            "claim_origin": "observed",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "recorded_at": "2026-06-01T00:00:00Z",
            "installation_id": "inst-forbidden-001",
        }
    )
    assert blocked_inst["disposition"] == "refused"
    assert blocked_inst["reason"] == "forbidden_installation_or_tenant_data"

    # Read-only catalog identity resolution leaves catalogs unmutated and never merges by name.
    hw_cat = {
        "products": [{"id": "hw-p1", "vendor_id": "v1", "title": "Synth Card"}],
        "revisions": [],
        "aliases": [],
        "identifiers": [{"namespace": "pci", "value": "10de:1eb8", "subject_id": "hw-p1"}],
    }
    sw_cat = {
        "products": [
            {"id": "sw-p1", "publisher_id": "pub1", "name": "Synth Runtime"},
            {"id": "sw-p2", "publisher_id": "pub2", "name": "Synth Runtime"},
        ],
        "releases": [],
        "packages": [],
    }
    snapshot_before = copy.deepcopy((hw_cat, sw_cat))
    idx = CATALOG_RES.build_catalog_index(hw_cat, sw_cat)
    exact = CATALOG_RES.resolve_observation(
        {
            "tenant_id": "t1",
            "observation_id": "obs-1",
            "identifiers": [{"namespace": "pci", "value": "10de:1eb8"}],
        },
        idx,
    )
    assert exact["status"] == "resolved"
    assert exact["confidence"] == 1.0
    assert exact["method"] == "identifier_exact"

    name_only = CATALOG_RES.resolve_observation(
        {
            "tenant_id": "t1",
            "observation_id": "obs-2",
            "identifiers": [],
            "display_name": "Synth Runtime",
        },
        idx,
    )
    assert name_only["status"] == "needs_review"
    assert name_only["confidence"] is None
    assert name_only["method"] == "name_only"

    unknown_obs = CATALOG_RES.resolve_observation(
        {
            "tenant_id": "t1",
            "observation_id": "obs-3",
            "identifiers": [],
            "display_name": "Unknown New Tool",
        },
        idx,
    )
    assert unknown_obs["status"] == "unresolved_unknown"
    assert unknown_obs["method"] == "no_candidate"
    assert (hw_cat, sw_cat) == snapshot_before


def test_agent_lifecycle_sql_and_schemas_preserve_passive_and_three_collection_contracts() -> None:
    # Passive-first lifecycle discards disallowed records on opt-out while keeping allowed buffer.
    lc = LIFECYCLE.AgentLifecycle()
    lc.start()
    lc.ready()
    lc.ingest({"kind": "passive_hw"}, allowed=True)
    lc.ingest({"kind": "disallowed_compute"}, allowed=False)
    stopped = lc.stop(opt_out=True)
    assert stopped.state == LIFECYCLE.LifecycleState.STOPPED
    assert stopped.preserved == ({"kind": "passive_hw"},)
    assert stopped.discarded == ({"kind": "disallowed_compute"},)

    # SQL staging contract preserves three-collection isolation and append-only audit.
    sql_text = CATALOG_UPDATES_SQL_PATH.read_text(encoding="utf-8")
    assert "hardware_catalog.staged_updates" in sql_text
    assert "software_catalog.staged_updates" in sql_text
    assert "staged_updates_no_unit_data" in sql_text
    assert "applied_updates_append_only" in sql_text
    assert "catalog_update_conflict" in sql_text
    assert "rights_basis' IN ('cleared', 'synthetic')" in sql_text
    assert "uad_hw_catalog_writer" in sql_text
    assert "uad_sw_catalog_writer" in sql_text

    # Synthetic update cases contain zero forbidden keys and valid synthetic provenance.
    assert len(UPDATE_CASES["cases"]) == 5
    assert EV.find_forbidden_keys(UPDATE_CASES) == []
    for case in UPDATE_CASES["cases"]:
        assert case["provenance"]["rights_basis"] == "synthetic"
        assert case["expectation"] in {
            "applied",
            "conflict",
            "rejected_not_approved",
            "rejected_unverified",
        }

    # Schemas align with documented alias, lifecycle, and licensing contracts.
    assert "raw_form" in HW_ALIAS_SCHEMA["required"]
    assert "normalized_form" in HW_ALIAS_SCHEMA["required"]
    assert SW_LIFECYCLE_SCHEMA["properties"]["collection"]["const"] == "software_catalog"
    assert set(SW_LICENSING_SCHEMA["properties"]["redistribution_decision"]["properties"]["decision"]["enum"]) == {
        "held",
        "approved",
        "denied",
    }
    assert set(
        SW_LICENSING_SCHEMA["properties"]["concluded_review"]["properties"]["concluded"]["properties"]["license_kind"]["enum"]
    ) == {"declared", "missing", "unknown", "custom", "marketing_label_only"}


# --- 5. Scoped verification report & unexercised-capability reporting --------


def collect_unexercised_capabilities() -> list[dict[str, Any]]:
    """Return explicit unexercised capability records for offline ST02 verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Execute all named ST02 controls offline without mutating any pinned files."""
    pinned_paths = {
        "receipt": RECEIPT_PATH,
        "playbook": PLAYBOOK_PATH,
        "st02_prompt": ST02_PROMPT_PATH,
        "evaluator": EVALUATOR_PATH,
        "parent_t01": PARENT_T01_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "three_collections": THREE_COLLECTIONS_PATH,
        "catalog_updates_sql": CATALOG_UPDATES_SQL_PATH,
        "update_cases": UPDATE_CASES_PATH,
        "hw_corrections": HW_CORRECTIONS_PATH,
        "sw_aliases": SW_ALIASES_PATH,
        "lifecycle": LIFECYCLE_PATH,
        "catalog_resolution": CATALOG_RES_PATH,
        "hw_alias_schema": HW_ALIAS_SCHEMA_PATH,
        "sw_lifecycle_schema": SW_LIFECYCLE_SCHEMA_PATH,
        "sw_licensing_schema": SW_LICENSING_SCHEMA_PATH,
    }
    pre_hashes = {name: _sha256_prefixed(path) for name, path in pinned_paths.items()}

    receipt_res = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    control_results: list[dict[str, Any]] = []
    for recorded in RECEIPT["checks"]:
        observed = _execute_named_control(recorded)
        matched = (
            observed["disposition_class"] == recorded["expected_disposition"]
            and observed["disposition_class"] == recorded["actual_disposition"]
            and observed["observed_decision"] == recorded["observed_decision"]
            and observed["operational_approval_granted"] is False
        )
        control_results.append(
            {
                "id": recorded["id"],
                "kind": recorded["kind"],
                "disposition": observed["disposition_class"],
                "matched": matched,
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
        "passive_discovery_only": RECEIPT["passive_discovery_only"],
        "compute_opt_in_required": RECEIPT["compute_opt_in_required"],
        "operational_approval_granted": receipt_res["operational_approval_granted"],
        "implicit_approval_allowed": RECEIPT["implicit_approval_allowed"],
        "overall_decision": RECEIPT["overall_decision"],
        "receipt_valid": receipt_res["valid"],
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_controls_matched": (
            receipt_res["violations"] == []
            and all(item["matched"] for item in control_results)
        ),
        "exercised": {
            "total_checks": len(control_results),
            "positive_checks": sum(1 for c in control_results if c["kind"] == "positive"),
            "negative_controls": sum(
                1 for c in control_results if c["kind"] == "negative_control"
            ),
            "deferred_live_checks": sum(
                1 for c in control_results if c["kind"] == "deferred_live"
            ),
            "out_of_scope_checks": sum(
                1 for c in control_results if c["kind"] == "out_of_scope"
            ),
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
    assert report["compute_opt_in_required"] is True
    assert report["operational_approval_granted"] is False
    assert report["implicit_approval_allowed"] is False
    assert (
        report["overall_decision"]
        == "synthetic_catalog_maintenance_verified_no_operational_approval"
    )
    assert report["receipt_valid"] is True
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_controls_matched"] is True
    assert report["exercised"] == {
        "total_checks": 11,
        "positive_checks": 4,
        "negative_controls": 5,
        "deferred_live_checks": 1,
        "out_of_scope_checks": 1,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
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
