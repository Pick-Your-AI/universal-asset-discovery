"""Offline contract tests for UAD-E02-WP18-T02 (#289) and UAD-E02-WP18-T02-ST01 (#326).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/lifecycle.json` against the data lifecycle
architecture contract (`docs/data-model/data-lifecycle-architecture/data_lifecycle.py`,
`docs/planning/e02/lifecycle.md`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`fixture_id`, `contract_version`,
  `synthetic_only`, `contains_real_pii_or_serials`, `cases`) and all 21 T01
  cases (`LC-001` through `LC-021`) unchanged
- Replays all 26 synthetic cases (`LC-001` through `LC-026`) cleanly through
  `DataLifecycleStore` via `run_fixture`
- Exercises sealed ingest, linear state machine (`ingest -> active -> archived
  -> tombstoned -> reconciled`), legal hold overlay precedence, deletion
  tombstones/receipts, restore-time reconciliation (`gate_m6_restore_deletion_drill`),
  and all negative/boundary refusal codes (`unsealed_record`,
  `invalid_state_transition`, `legal_hold_precedence`, `hold_after_deletion_refused`,
  `hold_not_present`, `missing_deletion_receipt`, `deletion_receipt_mismatch`,
  `legal_hold_violation`, `deletion_drill_violation`, `duplicate_record_id`,
  `unknown_collection`, `missing_tenant`, `invalid_deletion_reason`,
  `invalid_record_shape`, `missing_record_id`, `unknown_record`, `unknown_operation`)
- Verifies tenant-scoped deletion removes one tenant's non-held traces, keeps
  held records and unrelated tenants' records active, keeps `hardware_catalog`
  and `software_catalog` product records untouched, and exports a scoped receipt
- Enforces PostgreSQL three-collection separation, domain owners, source payload
  lineage with explicit `unverified_fields`, separate compute opt-in gating, and
  ST01 separated `preconditions`/`input`/`expected`/`failure_state`/`observed_outcome`
  with `live_pass=False` and zero credentials or real telemetry.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "lifecycle.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "lifecycle.md"
PARENT_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "data-lifecycle-architecture" / "data_lifecycle.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "docs"
    / "data-model"
    / "data-lifecycle-architecture"
    / "test_data_lifecycle_architecture.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_CASES = (
    "LC-001-SEALED-INGEST-THEN-ACTIVE",
    "LC-002-UNSEALED-CANNOT-ACTIVATE",
    "LC-003-ACTIVE-ARCHIVED-RESTORE",
    "LC-004-INGEST-CANNOT-SKIP-TO-ARCHIVE",
    "LC-005-ACTIVE-TOMBSTONE-CONSENT-ERASURE",
    "LC-006-ARCHIVED-TOMBSTONE-RETENTION-EXPIRY",
    "LC-007-HELD-SUPPRESSES-DELETION",
    "LC-008-RELEASE-HOLD-THEN-DELETE",
    "LC-009-TOMBSTONE-RECONCILED",
    "LC-010-RECONCILE-WITH-RECORD-STILL-PRESENT",
    "LC-011-RECONCILE-WITHOUT-RECEIPT",
    "LC-012-HOLD-AFTER-TOMBSTONE-REFUSED",
    "LC-013-RECONCILED-IS-TERMINAL",
    "LC-014-DELETE-ONE-TENANT-TRACES-KEEP-CATALOGS",
    "LC-015-RESTORE-DRILL-PASS",
    "LC-016-RESTORE-DRILL-HELD-RECORD-MISSING",
    "LC-017-RESTORE-DRILL-TOMBSTONE-PRESENT",
    "LC-018-DUPLICATE-RECORD-ID-REFUSED",
    "LC-019-UNKNOWN-COLLECTION-REFUSED",
    "LC-020-USERDATA-WITHOUT-TENANT-REFUSED",
    "LC-021-INVALID-DELETION-REASON",
)

EXPECTED_T02_CASES = (
    "LC-022-DELETE-TENANT-TRACES-PRESERVES-HELD-AND-EXPORTS-SCOPED-RECEIPT",
    "LC-023-RELEASE-HOLD-WITHOUT-HOLD-REFUSED",
    "LC-024-INVALID-RECORD-SHAPE-AND-MISSING-ID-REFUSED",
    "LC-025-DELETE-TENANT-TRACES-MISSING-TENANT-REFUSED",
    "LC-026-UNKNOWN-OPERATION-REFUSED",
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
    """Load the parent T01 lifecycle module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp18_t01_data_lifecycle"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dl = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


def _acceptance_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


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


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]]]:
    store = dl.DataLifecycleStore()
    results: list[dict[str, Any]] = []
    for op in case["ops"]:
        results.append(store.apply(op))
    return store, results


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "data-lifecycle-architecture",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    assert fixture["fixture_id"] == "uad.data-lifecycle-architecture.v1"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["work_item"] == "UAD-E02-WP18-T02"
    assert fixture["issue"] == 289
    assert fixture["parent"] == {"id": "UAD-E02-WP18", "issue": 93}
    assert fixture["subtask"] == {"id": "UAD-E02-WP18-T02-ST01", "issue": 326}
    assert fixture["synthetic"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    lower_keys = {k.lower() for k in keys}
    assert not (lower_keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]


# ------------------------------------------------------------------ T01 preservation & full replay


def test_t01_cases_preserved_and_full_fixture_replays_cleanly() -> None:
    fixture = _load_fixture()
    case_names = [case["name"] for case in fixture["cases"]]
    assert tuple(case_names[: len(EXPECTED_T01_CASES)]) == EXPECTED_T01_CASES
    for expected_name in EXPECTED_T02_CASES:
        assert expected_name in case_names

    failures = dl.run_fixture(FIXTURE_PATH)
    assert failures == [], "\n".join(failures)


# ------------------------------------------------------------------ core lifecycle invariants


def test_sealed_ingest_and_unsealed_activation_refusal() -> None:
    cases = _case_map(_load_fixture())
    store, results = _replay_case(cases["LC-001-SEALED-INGEST-THEN-ACTIVE"])
    assert results[0]["disposition"] == "accepted"
    assert results[0]["record"]["state"] == "ingest"
    assert results[0]["record"]["seal_verified"] is True
    assert results[0]["record"]["payload_digest"].startswith("sha256:")
    assert len(results[0]["record"]["auth_tag"]) == 64
    assert results[1]["disposition"] == "accepted"
    assert results[1]["record"]["state"] == "active"

    # Tampering seal_verified=False must refuse activation with unsealed_record.
    unsealed_store = dl.DataLifecycleStore()
    ingested = unsealed_store.ingest_record(
        {
            "record": {
                "record_id": "ud-obs-syn-unsealed",
                "collection": "user_data",
                "tenant_id": "tenant-syn-1",
                "payload": "synthetic unsealed observation",
            }
        }
    )
    assert ingested["disposition"] == "accepted"
    unsealed_store.records["ud-obs-syn-unsealed"]["seal_verified"] = False
    refused = unsealed_store.activate({"record_id": "ud-obs-syn-unsealed"})
    assert refused == {"disposition": "refused", "reason": "unsealed_record"}
    assert unsealed_store.records["ud-obs-syn-unsealed"]["state"] == "ingest"

    # Missing record activation is refused as unknown_record.
    _, missing_results = _replay_case(cases["LC-002-UNSEALED-CANNOT-ACTIVATE"])
    assert missing_results == [{"disposition": "refused", "reason": "unknown_record"}]


def test_linear_state_machine_and_terminal_reconciled() -> None:
    cases = _case_map(_load_fixture())

    # Active -> archived -> restored active
    _, roundtrip = _replay_case(cases["LC-003-ACTIVE-ARCHIVED-RESTORE"])
    assert [r["record"]["state"] for r in roundtrip] == [
        "ingest",
        "active",
        "archived",
        "active",
    ]

    # Ingest cannot skip to archived
    _, skip = _replay_case(cases["LC-004-INGEST-CANNOT-SKIP-TO-ARCHIVE"])
    assert skip[0]["record"]["state"] == "ingest"
    assert skip[1] == {"disposition": "refused", "reason": "invalid_state_transition"}

    # Reconciled is terminal
    store, terminal = _replay_case(cases["LC-013-RECONCILED-IS-TERMINAL"])
    assert terminal[3]["record"]["state"] == "reconciled"
    assert terminal[3]["record"]["reconciled_status"] == dl.RECONCILED_DELETED
    assert terminal[4] == {"disposition": "refused", "reason": "invalid_state_transition"}
    assert store.records["ud-obs-syn-12"]["state"] == "reconciled"


def test_legal_hold_overlay_precedence_and_refusals() -> None:
    cases = _case_map(_load_fixture())

    # Active + held suppresses deletion
    held_store, held_results = _replay_case(cases["LC-007-HELD-SUPPRESSES-DELETION"])
    assert held_results[3] == {"disposition": "refused", "reason": "legal_hold_precedence"}
    assert held_store.records["ud-obs-syn-6"]["state"] == "active"
    assert held_store.records["ud-obs-syn-6"]["held"] is True

    # Releasing hold allows erasure
    rel_store, rel_results = _replay_case(cases["LC-008-RELEASE-HOLD-THEN-DELETE"])
    assert rel_results[4]["disposition"] == "accepted"
    assert rel_results[4]["record"]["state"] == "tombstoned"
    assert rel_store.records["ud-obs-syn-7"]["held"] is False

    # Placing hold after tombstone is refused
    _, post_tomb = _replay_case(cases["LC-012-HOLD-AFTER-TOMBSTONE-REFUSED"])
    assert post_tomb[3] == {"disposition": "refused", "reason": "hold_after_deletion_refused"}

    # Releasing absent hold is refused
    _, no_hold = _replay_case(cases["LC-023-RELEASE-HOLD-WITHOUT-HOLD-REFUSED"])
    assert no_hold[2] == {"disposition": "refused", "reason": "hold_not_present"}


def test_deletion_emits_tombstone_and_reconciliation_gate() -> None:
    cases = _case_map(_load_fixture())

    # Active erasure + archived retention_expiry both tombstone with LineageTombstone + receipt
    for case_name, rid, expected_reason in (
        ("LC-005-ACTIVE-TOMBSTONE-CONSENT-ERASURE", "ud-obs-syn-4", "erasure"),
        ("LC-006-ARCHIVED-TOMBSTONE-RETENTION-EXPIRY", "ud-obs-syn-5", "retention_expiry"),
    ):
        store, results = _replay_case(cases[case_name])
        assert results[-1]["record"]["state"] == "tombstoned"
        assert results[-1]["record"]["value_purged"] is True
        tombstone = store.tombstones[rid]
        assert tombstone["reason"] == expected_reason
        assert tombstone["payload_digest"].startswith("sha256:")
        assert store.receipts[-1]["status"] == "DELETED"
        assert store.receipts[-1]["record_id"] == rid

    # Reconcile succeeds when absent, fails when present, fails without tombstone
    _, ok_rec = _replay_case(cases["LC-009-TOMBSTONE-RECONCILED"])
    assert ok_rec[3]["record"]["state"] == "reconciled"
    assert ok_rec[3]["record"]["reconciled_status"] == dl.RECONCILED_DELETED

    _, present_rec = _replay_case(cases["LC-010-RECONCILE-WITH-RECORD-STILL-PRESENT"])
    assert present_rec[3] == {"disposition": "refused", "reason": "deletion_receipt_mismatch"}

    _, no_rcpt = _replay_case(cases["LC-011-RECONCILE-WITHOUT-RECEIPT"])
    assert no_rcpt[2] == {"disposition": "refused", "reason": "missing_deletion_receipt"}


def test_restore_drill_gate_pass_and_failure_states() -> None:
    cases = _case_map(_load_fixture())

    _, drill_pass = _replay_case(cases["LC-015-RESTORE-DRILL-PASS"])
    assert drill_pass[-1] == {
        "disposition": "accepted",
        "reason": "ok",
        "gate": dl.RESTORE_DRILL_GATE,
        "status": "PASS",
    }

    _, missing_held = _replay_case(cases["LC-016-RESTORE-DRILL-HELD-RECORD-MISSING"])
    assert missing_held[-1]["disposition"] == "refused"
    assert missing_held[-1]["reason"] == "legal_hold_violation"
    assert missing_held[-1]["violations"][0]["code"] == "legal_hold_violation"

    _, tomb_present = _replay_case(cases["LC-017-RESTORE-DRILL-TOMBSTONE-PRESENT"])
    assert tomb_present[-1]["disposition"] == "refused"
    assert tomb_present[-1]["reason"] == "deletion_drill_violation"
    assert tomb_present[-1]["violations"][0]["code"] == "deletion_drill_violation"

    # Tombstoned record lacking a tombstone receipt entry fails with missing_deletion_receipt
    broken_store = dl.DataLifecycleStore()
    broken_store.ingest_record(
        {"record": {"record_id": "ud-missing-rcpt-1", "collection": "user_data", "tenant_id": "tenant-syn-1", "payload": "x"}}
    )
    broken_store.activate({"record_id": "ud-missing-rcpt-1"})
    broken_store.records["ud-missing-rcpt-1"]["state"] = "tombstoned"
    missing_rcpt_drill = broken_store.validate_restore_drill({"restored_dataset_ids": []})
    assert missing_rcpt_drill["disposition"] == "refused"
    assert missing_rcpt_drill["reason"] == "missing_deletion_receipt"


def test_tenant_scoped_deletion_keeps_unrelated_and_exports_scoped_receipt() -> None:
    cases = _case_map(_load_fixture())

    # LC-014: removes tenant-syn-a traces, keeps tenant-syn-b + hardware_catalog + software_catalog, exports scoped receipt
    store14, res14 = _replay_case(cases["LC-014-DELETE-ONE-TENANT-TRACES-KEEP-CATALOGS"])
    receipt14 = res14[-1]["receipt"]
    assert receipt14["scope"] == "tenant"
    assert receipt14["tenant_id"] == "tenant-syn-a"
    assert receipt14["record_ids"] == ["ud-dev-a-1", "ud-obs-a-1"]
    assert receipt14["status"] == "DELETED"
    assert store14.records["ud-dev-a-1"]["state"] == "tombstoned"
    assert store14.records["ud-obs-a-1"]["state"] == "tombstoned"
    assert store14.records["ud-obs-b-1"]["state"] == "active"
    assert store14.records["hw-prod-syn-1"]["state"] == "active"
    assert store14.records["sw-rel-syn-1"]["state"] == "active"

    # LC-022: removes tenant-syn-a non-held traces, keeps tenant-syn-a held trace + tenant-syn-b + catalogs, exports scoped receipt
    store22, res22 = _replay_case(
        cases["LC-022-DELETE-TENANT-TRACES-PRESERVES-HELD-AND-EXPORTS-SCOPED-RECEIPT"]
    )
    receipt22 = res22[-1]["receipt"]
    assert receipt22["scope"] == "tenant"
    assert receipt22["tenant_id"] == "tenant-syn-a"
    assert receipt22["record_ids"] == ["ud-obs-a-free-1"]
    assert store22.records["ud-obs-a-free-1"]["state"] == "tombstoned"
    assert store22.records["ud-obs-a-held-1"]["state"] == "active"
    assert store22.records["ud-obs-b-keep-1"]["state"] == "active"
    assert store22.records["hw-prod-syn-2"]["state"] == "active"
    assert store22.records["sw-rel-syn-2"]["state"] == "active"


def test_negative_validation_guards_and_closed_enums() -> None:
    cases = _case_map(_load_fixture())

    _, dup = _replay_case(cases["LC-018-DUPLICATE-RECORD-ID-REFUSED"])
    assert dup[1] == {"disposition": "refused", "reason": "duplicate_record_id"}

    _, unknown_col = _replay_case(cases["LC-019-UNKNOWN-COLLECTION-REFUSED"])
    assert unknown_col[0] == {"disposition": "refused", "reason": "unknown_collection"}

    _, missing_tenant = _replay_case(cases["LC-020-USERDATA-WITHOUT-TENANT-REFUSED"])
    assert missing_tenant[0] == {"disposition": "refused", "reason": "missing_tenant"}

    _, bad_reason = _replay_case(cases["LC-021-INVALID-DELETION-REASON"])
    assert bad_reason[2] == {"disposition": "refused", "reason": "invalid_deletion_reason"}

    _, bad_shape = _replay_case(cases["LC-024-INVALID-RECORD-SHAPE-AND-MISSING-ID-REFUSED"])
    assert bad_shape[0] == {"disposition": "refused", "reason": "invalid_record_shape"}
    assert bad_shape[1] == {"disposition": "refused", "reason": "missing_record_id"}

    _, del_missing_tenant = _replay_case(cases["LC-025-DELETE-TENANT-TRACES-MISSING-TENANT-REFUSED"])
    assert del_missing_tenant[0] == {"disposition": "refused", "reason": "missing_tenant"}

    _, unknown_op = _replay_case(cases["LC-026-UNKNOWN-OPERATION-REFUSED"])
    assert unknown_op[0] == {"disposition": "refused", "reason": "unknown_operation"}


# ------------------------------------------------------------------ architectural & ST01 evidence


def test_three_collections_owners_lineage_and_compute_opt_in_boundaries() -> None:
    fixture = _load_fixture()
    boundaries = fixture["preconditions"]["collection_boundaries"]

    assert boundaries["independent_schemas"] == list(dl.COLLECTIONS)
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["collection_owners"] == dl.COLLECTION_OWNERS
    assert boundaries["user_data_class_owners"] == dl.CLASS_OWNERS
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False
    assert boundaries["numeric_ttl_targets_set"] is False

    samples = fixture["canonical_lineage_samples"]
    schemas_covered = {sample["target_schema"] for sample in samples}
    assert schemas_covered == {"user_data", "hardware_catalog", "software_catalog"}

    for sample in samples:
        for req_key in (
            "source_id",
            "source_record_id",
            "observed_at",
            "ingested_at",
            "collector_version",
            "schema_version",
            "raw_value",
            "normalized_value",
            "unverified_fields",
            "catalog_id",
            "match_confidence",
        ):
            assert req_key in sample
        assert isinstance(sample["unverified_fields"], list) and sample["unverified_fields"]
        if sample["target_schema"] == "user_data":
            assert sample["device_id"]
            assert sample["tenant_id"]
            assert sample["passive_discovery"] is True
            assert sample["compute_opt_in_granted"] is False
        else:
            assert sample["contains_tenant_or_unit_identifiers"] is False
            assert "tenant_id" not in sample
            assert "device_id" not in sample


def test_st01_acceptance_cases_record_separated_evidence_and_match_replay() -> None:
    fixture = _load_fixture()
    cases_by_name = _case_map(fixture)
    acceptance = fixture["acceptance_cases"]
    assert len(acceptance) >= 8

    kinds_seen: set[str] = set()
    for entry in acceptance:
        assert set(
            (
                "case_id",
                "kind",
                "case_ref",
                "description",
                "preconditions",
                "input",
                "expected",
                "failure_state",
                "observed_outcome",
            )
        ).issubset(entry)
        assert entry["kind"] in ALLOWED_KINDS
        kinds_seen.add(entry["kind"])
        assert entry["preconditions"]["offline_replay_only"] is True
        assert entry["preconditions"]["live_operations_allowed"] is False
        assert entry["observed_outcome"]["live_pass"] is False
        assert entry["observed_outcome"]["observed_via"] == "offline_contract_replay"
        if entry["case_ref"] is not None:
            assert entry["case_ref"] in cases_by_name

    assert kinds_seen == ALLOWED_KINDS

    # Cross-check key acceptance cases directly against live DataLifecycleStore replay
    acc = _acceptance_map(fixture)

    # E02-WP18-LC-005: tenant-scoped erasure with catalogs preserved
    store5, res5 = _replay_case(cases_by_name[acc["E02-WP18-LC-005-TENANT-DELETION-KEEPS-UNRELATED-AND-EXPORTS-RECEIPT"]["case_ref"]])
    obs5 = acc["E02-WP18-LC-005-TENANT-DELETION-KEEPS-UNRELATED-AND-EXPORTS-RECEIPT"]["observed_outcome"]
    assert res5[-1]["receipt"]["scope"] == obs5["receipt_scope"]
    assert res5[-1]["receipt"]["tenant_id"] == obs5["receipt_tenant_id"]
    assert res5[-1]["receipt"]["record_ids"] == obs5["receipt_record_ids"]
    for cid in obs5["catalogs_untouched"]:
        assert store5.records[cid]["state"] == "active"

    # E02-WP18-LC-006: tenant-scoped erasure preserving held record
    store6, res6 = _replay_case(cases_by_name[acc["E02-WP18-LC-006-TENANT-DELETION-WITH-HELD-RECORD"]["case_ref"]])
    obs6 = acc["E02-WP18-LC-006-TENANT-DELETION-WITH-HELD-RECORD"]["observed_outcome"]
    assert res6[-1]["receipt"]["tenant_id"] == obs6["receipt_tenant_id"]
    assert res6[-1]["receipt"]["record_ids"] == obs6["receipt_record_ids"]
    assert store6.records["ud-obs-a-held-1"]["state"] == "active"
