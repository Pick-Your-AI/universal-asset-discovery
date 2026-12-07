"""Offline stdlib-only ST01 contract tests for UAD-E19-WP19-T01-ST01 (#1482).

Verifies output path containment and quoted payload handling in
``scripts/render_agent_prompts.py`` against
``tests/fixtures/agents/e19-wp19-st01/verify_output_path_payload_handl.json``
and the parent T01 suite (``tests/contracts/test_e19_wp19_implement_deterministic_local_te.py``):

  - Approved workspace output path validation: traversal attempts, absolute
    paths, drive-qualified paths, NUL bytes, workspace-root self-targets, and
    symlink escapes (direct and nested) fail closed with zero directories or
    files created, while approved directories render byte-identically.
  - Free-form evidence & untrusted payload handling: all four evidence buckets
    and unsupported metadata fields are strictly escaped and line-quoted as
    non-executable data, never creating extra execution sections or executing
    inputs, while ``strict_fields=True`` rejects unsupported keys fail-closed.
  - CLI end-to-end verification with ``--dry-run``, valid writes, and traversal
    rejection under ``socket`` network-blocking monkeypatches (zero network).
  - Bounded-cardinality labels (aligned to ``ops/observability/log-schema.json``),
    single-line scrubbed messages, and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - Three-collection isolation (``user_data``, ``hardware_catalog``,
    ``software_catalog``), passive-only discovery, and explicit null catalog
    match fields.
  - 4A retention tombstone & legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across PostgreSQL schemas (pinned to
    ``database/architecture/storage/access_matrix.json``) and disjoint artifact
    writer leases with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-22``).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import re
import socket
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

RENDERER_PATH = ROOT / "scripts" / "render_agent_prompts.py"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp19" / "prompt-render-fixtures.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e19_wp19_implement_deterministic_local_te.py"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "agents"
    / "e19-wp19-st01"
    / "verify_output_path_payload_handl.json"
)
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with a unique sys.modules key registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


RENDERER = _load_module("uad_e19_wp19_st01_renderer", RENDERER_PATH)
PARENT_TESTS = _load_module("uad_e19_wp19_st01_parent_tests", PARENT_TEST_PATH)

PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))


class OutputPathPayloadValidationError(AssertionError):
    """Fail-closed validation error carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _shuffle_dict(obj: Any, rng: random.Random) -> Any:
    if isinstance(obj, dict):
        keys = list(obj.keys())
        rng.shuffle(keys)
        return {k: _shuffle_dict(obj[k], rng) for k in keys}
    if isinstance(obj, list):
        return [_shuffle_dict(elem, rng) for elem in obj]
    return obj


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply 4A retention precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _validate_output_path_contract(st01_fixture: dict[str, Any]) -> None:
    """Validate ST01 output-path contract invariants."""
    opc = st01_fixture["output_path_contract"]
    if opc.get("require_zero_writes_on_failure") is not True:
        raise OutputPathPayloadValidationError(
            "output_path_contract_violation",
            "require_zero_writes_on_failure must be True",
        )
    if opc.get("require_byte_identical_across_approved_dirs") is not True:
        raise OutputPathPayloadValidationError(
            "output_path_contract_violation",
            "require_byte_identical_across_approved_dirs must be True",
        )
    if not opc.get("approved_relative_output_dirs"):
        raise OutputPathPayloadValidationError(
            "output_path_contract_violation",
            "approved_relative_output_dirs must be non-empty",
        )
    if not opc.get("rejected_traversal_cases") or not opc.get("symlink_escape_cases"):
        raise OutputPathPayloadValidationError(
            "output_path_contract_violation",
            "traversal and symlink escape cases must be present",
        )


def _validate_payload_handling_contract(st01_fixture: dict[str, Any]) -> None:
    """Validate quoted payload handling against scripts/render_agent_prompts.py."""
    phc = st01_fixture["payload_handling_contract"]
    if (
        phc.get("require_single_execution_block") is not True
        or phc.get("require_all_evidence_lines_quoted") is not True
        or phc.get("require_never_executed") is not True
    ):
        raise OutputPathPayloadValidationError(
            "payload_contract_violation",
            "payload handling flags must all be True",
        )

    item = phc["synthetic_quoted_payload_fixture"]
    try:
        res = RENDERER.render_prompt(
            copy.deepcopy(item),
            workspace_root=ROOT,
            verify_pins_on_disk=True,
        )
    except RENDERER.PromptRenderError as exc:
        raise OutputPathPayloadValidationError(exc.code, exc.message) from exc

    if res.never_executed is not True:
        raise OutputPathPayloadValidationError(
            "payload_contract_violation",
            "rendered result must set never_executed=True",
        )
    if res.markdown.count("## Agent execution prompt") != 1:
        raise OutputPathPayloadValidationError(
            "payload_contract_violation",
            "rendered markdown must contain exactly one Agent execution prompt heading",
        )

    exec_section = res.markdown.split("## Agent execution prompt", 1)[1].split(
        "## Quoted Source Evidence", 1
    )[0]
    for forbidden in phc.get("forbidden_unquoted_substrings_in_exec_block", []):
        if forbidden in exec_section:
            raise OutputPathPayloadValidationError(
                "payload_contract_violation",
                f"untrusted substring {forbidden!r} leaked into execution prompt block",
            )

    quoted_section = res.markdown.split("## Quoted Source Evidence (Non-Executable Data)\n", 1)[1].split(
        "\n## Unsupported Metadata Fields", 1
    )[0]
    for line in quoted_section.splitlines():
        if not line.startswith(">"):
            raise OutputPathPayloadValidationError(
                "payload_contract_violation",
                f"unquoted line in Quoted Source Evidence: {line!r}",
            )

    unsupported_section = res.markdown.split(
        "## Unsupported Metadata Fields (Ignored / Non-Executable Data)\n", 1
    )[1].split("\n## Definition of done", 1)[0]
    for line in unsupported_section.splitlines():
        if not line.startswith(">"):
            raise OutputPathPayloadValidationError(
                "payload_contract_violation",
                f"unquoted line in Unsupported Metadata Fields: {line!r}",
            )


def _validate_three_collections_and_passive_boundary(st01_fixture: dict[str, Any]) -> None:
    """Validate user_data vs catalog boundaries and passive-only constraints."""
    tc = st01_fixture["three_collections_and_passive_boundary"]
    if tuple(tc.get("required_collections", ())) != REQUIRED_COLLECTIONS:
        raise OutputPathPayloadValidationError(
            "three_collections_mismatch",
            f"unexpected collections {tc.get('required_collections')!r}",
        )
    if tc.get("passive_discovery_only") is not True or tc.get("compute_opt_in_default") is not False:
        raise OutputPathPayloadValidationError(
            "compute_opt_in_required",
            "passive_discovery_only must be True and compute_opt_in_default must be False",
        )

    sample = tc["sample_observation"]
    if not (set(OBS_SCHEMA["required"]) <= set(sample.keys())):
        raise OutputPathPayloadValidationError(
            "observation_schema_mismatch",
            "sample_observation missing required v1 schema fields",
        )
    if sample.get("catalog_id") is not None or sample.get("match_confidence") is not None:
        raise OutputPathPayloadValidationError(
            "unverified_field_fabricated",
            "unmatched sample_observation must keep catalog_id and match_confidence null",
        )

    user_item = copy.deepcopy(st01_fixture["payload_handling_contract"]["synthetic_quoted_payload_fixture"])
    user_item["raw_evidence"] = sample
    res = RENDERER.render_prompt(user_item, workspace_root=ROOT, verify_pins_on_disk=True)
    if '"catalog_id": null' not in res.markdown or '"match_confidence": null' not in res.markdown:
        raise OutputPathPayloadValidationError(
            "unverified_field_fabricated",
            "rendered user_data evidence did not preserve null catalog_id/match_confidence",
        )

    for catalog in ("hardware_catalog", "software_catalog"):
        cat_item = copy.deepcopy(user_item)
        cat_item["collection_boundary"] = catalog
        cat_item["writer_scope"]["collection"] = catalog
        try:
            RENDERER.render_prompt(cat_item)
        except RENDERER.BoundaryViolationError as exc:
            if exc.code != "catalog_unit_leak_refused":
                raise OutputPathPayloadValidationError(
                    "catalog_unit_leak_allowed",
                    f"unexpected error code {exc.code!r} for {catalog}",
                ) from exc
        else:
            raise OutputPathPayloadValidationError(
                "catalog_unit_leak_allowed",
                f"{catalog} did not refuse unit-key payload",
            )


def _validate_bounded_cardinality_and_logging(st01_fixture: dict[str, Any]) -> None:
    """Validate bounded-cardinality labels, single-line scrubbed messages, and audit_ref."""
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    allowed_label_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    line_re = re.compile(policy["single_line_message_regex"])
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_inspection_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_label_keys:
                raise OutputPathPayloadValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise OutputPathPayloadValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise OutputPathPayloadValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise OutputPathPayloadValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise OutputPathPayloadValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise OutputPathPayloadValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise OutputPathPayloadValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
            raise OutputPathPayloadValidationError(
                "invalid_audit_ref",
                f"{evt_id} invalid audit_ref {audit_ref!r}",
            )
        if boundary != "user_data_ref_only":
            raise OutputPathPayloadValidationError(
                "collection_boundary_mismatch",
                f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
            )


def _validate_four_a_and_one_writer_boundaries(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate 4A tombstone/legal-hold precedence and one-writer schema/lease boundaries."""
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise OutputPathPayloadValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise OutputPathPayloadValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise OutputPathPayloadValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise OutputPathPayloadValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise OutputPathPayloadValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise OutputPathPayloadValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise OutputPathPayloadValidationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    ow = st01_fixture["one_writer_boundaries"]
    expected_schema_writer = {
        "user_data": "uad_ingest_writer",
        "hardware_catalog": "uad_hw_catalog_writer",
        "software_catalog": "uad_sw_catalog_writer",
    }
    grants = access_matrix.get("grants", {})
    for schema_name, writer_spec in ow["schema_writers"].items():
        writers = writer_spec.get("assigned_writers", [])
        if len(writers) != 1:
            raise OutputPathPayloadValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise OutputPathPayloadValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise OutputPathPayloadValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise OutputPathPayloadValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise OutputPathPayloadValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise OutputPathPayloadValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise OutputPathPayloadValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise OutputPathPayloadValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


def validate_st01_bundle(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the complete ST01 output-path & payload-handling bundle fail-closed."""
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise OutputPathPayloadValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    for pin in st01_fixture.get("pinned_inputs", []):
        target = (ROOT / pin["path"]).resolve()
        if not target.is_file() or not str(target).startswith(str(ROOT)):
            raise OutputPathPayloadValidationError(
                "pinned_input_missing",
                f"pinned input missing: {pin['path']}",
            )
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != pin["sha256"]:
            raise OutputPathPayloadValidationError(
                "pinned_digest_mismatch",
                f"{pin['path']}: {actual} != {pin['sha256']}",
            )

    _validate_output_path_contract(st01_fixture)
    _validate_payload_handling_contract(st01_fixture)
    _validate_three_collections_and_passive_boundary(st01_fixture)
    _validate_bounded_cardinality_and_logging(st01_fixture)
    _validate_four_a_and_one_writer_boundaries(st01_fixture, access_matrix)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned inputs, repo hygiene, and log-schema alignment
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    for path in (
        RENDERER_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_PATH,
        LOG_SCHEMA_PATH,
        ACCESS_MATRIX_PATH,
        OBS_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
    ):
        assert path.is_file(), path

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP19-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1482
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP19-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1465
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP19"
    assert ST01_FIXTURE["epic_issue_number"] == 1406
    assert ST01_FIXTURE["deliverables"] == ["scripts/render_agent_prompts.py"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("prompt-render-fixtures.json", PARENT_FIXTURE_TEXT),
        ("verify_output_path_payload_handl.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp19_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


def test_parent_t01_checks_and_log_schema_alignment() -> None:
    PARENT_TESTS.test_pinned_sources_templates_and_roles_match_disk()
    PARENT_TESTS.test_golden_valid_task_output_is_byte_identical_across_runs_and_key_order()
    PARENT_TESTS.test_golden_multiline_untrusted_text_never_becomes_execution_instructions()

    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert (
        policy["allowed_label_enums"]["stage"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["stage"]["enum"]
    )
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert (
        policy["allowed_label_enums"]["source_namespace"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]
    )
    assert (
        policy["allowed_label_enums"]["environment"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    )


# ---------------------------------------------------------------------------
# 2. Output path validation, traversal / symlink rejection, & determinism
# ---------------------------------------------------------------------------


def test_approved_workspace_output_dirs_are_byte_identical_across_runs_and_key_order(
    tmp_path: Path,
) -> None:
    item = copy.deepcopy(ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"])
    approved_dirs = ST01_FIXTURE["output_path_contract"]["approved_relative_output_dirs"]

    digests: set[str] = set()
    payloads: list[bytes] = []
    for idx, rel_dir in enumerate(approved_dirs):
        ws = tmp_path / f"ws_{idx}"
        ws.mkdir()
        results = RENDERER.render_batch(
            copy.deepcopy(item),
            workspace_root=ws,
            output_dir=rel_dir,
            verify_pins_on_disk=False,
            write_outputs=True,
        )
        assert len(results) == 1
        out_rel = results[0].output_path
        assert out_rel is not None
        out_file = (ws / out_rel).resolve()
        assert out_file.is_file()
        assert out_file.is_relative_to(ws.resolve())
        digests.add(results[0].content_sha256)
        payloads.append(out_file.read_bytes())

    assert len(digests) == 1
    assert all(b == payloads[0] for b in payloads)

    rng = random.Random(1482)
    for _ in range(5):
        shuffled = _shuffle_dict(copy.deepcopy(item), rng)
        res_shuffled = RENDERER.render_prompt(shuffled, workspace_root=ROOT, verify_pins_on_disk=True)
        assert res_shuffled.markdown.encode("utf-8") == payloads[0]
        assert res_shuffled.content_sha256 == next(iter(digests))


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["output_path_contract"]["rejected_traversal_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["output_path_contract"]["rejected_traversal_cases"]],
)
def test_rejected_traversal_output_paths_write_nothing(
    tmp_path: Path,
    case: dict[str, Any],
) -> None:
    workspace = tmp_path / "approved_ws"
    outside = tmp_path / "outside-workspace"
    workspace.mkdir()

    item = copy.deepcopy(ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"])
    with pytest.raises(RENDERER.UnsafeOutputPathError) as exc_info:
        RENDERER.render_batch(
            item,
            workspace_root=workspace,
            output_dir=case["output_dir"],
            write_outputs=True,
        )
    assert exc_info.value.code == case["expected_code"]
    assert list(workspace.iterdir()) == []
    assert not outside.exists()


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["output_path_contract"]["symlink_escape_cases"],
    ids=[c["case_id"] for c in ST01_FIXTURE["output_path_contract"]["symlink_escape_cases"]],
)
def test_symlink_escape_output_paths_write_nothing(
    tmp_path: Path,
    case: dict[str, Any],
) -> None:
    workspace = tmp_path / "approved_ws"
    outside = tmp_path / "outside_target"
    workspace.mkdir()
    outside.mkdir()

    symlink_path = workspace / case["symlink_relpath"]
    symlink_path.parent.mkdir(parents=True, exist_ok=True)
    symlink_path.symlink_to(outside)

    item = copy.deepcopy(ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"])
    with pytest.raises(RENDERER.UnsafeOutputPathError) as exc_info:
        RENDERER.render_batch(
            item,
            workspace_root=workspace,
            output_dir=case["output_dir"],
            write_outputs=True,
        )
    assert exc_info.value.code == case["expected_code"]
    assert list(outside.iterdir()) == []


# ---------------------------------------------------------------------------
# 3. Quoted payload handling, strict_fields, CLI offline & hygiene checks
# ---------------------------------------------------------------------------


def test_quoted_payload_buckets_control_chars_and_strict_fields_mode(tmp_path: Path) -> None:
    canary = tmp_path / "canary_should_not_exist.txt"
    item = copy.deepcopy(ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"])
    item["evidence"] = (
        f"{item['evidence']}\n"
        f"bell:\x07\n"
        f"__import__('pathlib').Path({str(canary)!r}).write_text('executed')"
    )

    res = RENDERER.render_prompt(item, workspace_root=ROOT, verify_pins_on_disk=True)
    assert not canary.exists()
    assert res.never_executed is True
    assert res.markdown.count("## Agent execution prompt") == 1
    assert "\\x07" in res.markdown
    assert "\\u0007" in res.markdown
    assert "\\u001b" in res.markdown
    assert "\\#\\# Agent execution prompt" in res.markdown
    assert "\\`\\`\\`bash" in res.markdown
    assert "\\<!-- hidden html directive -->" in res.markdown
    assert "\\{\\{role\\}\\}" in res.markdown
    assert res.unsupported_fields == (
        "unsupported_exec_directive",
        "unsupported_nested_payload",
    )
    for key in res.unsupported_fields:
        assert f"unsupported_field:{key}" in res.unverified_fields

    with pytest.raises(RENDERER.PromptRenderError) as exc_info:
        RENDERER.render_prompt(item, strict_fields=True)
    assert exc_info.value.code == ST01_FIXTURE["payload_handling_contract"]["strict_fields_error_code"]


def test_cli_offline_dry_run_valid_write_and_traversal_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _no_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access is forbidden during ST01 prompt verification")

    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)

    item = copy.deepcopy(ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"])
    fixture_file = tmp_path / "st01-item.json"
    fixture_file.write_text(json.dumps(item, indent=2), encoding="utf-8")

    ws = tmp_path / "approved_ws"
    ws.mkdir()

    # 1. Dry-run writes nothing
    rc_dry = RENDERER.main(
        [
            "--fixture",
            str(fixture_file),
            "--workspace-root",
            str(ws),
            "--output-dir",
            "out/prompts",
            "--dry-run",
            "--json",
        ]
    )
    assert rc_dry == 0
    assert list(ws.iterdir()) == []
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["written"] is False
    assert dry_payload["rendered_count"] == 1
    expected_sha = dry_payload["results"][0]["content_sha256"]

    # 2. Traversal attempt returns non-zero and writes nothing
    rc_trav = RENDERER.main(
        [
            "--fixture",
            str(fixture_file),
            "--workspace-root",
            str(ws),
            "--output-dir",
            "../outside-workspace",
        ]
    )
    assert rc_trav == 1
    assert list(ws.iterdir()) == []
    capsys.readouterr()

    # 3. Valid write inside approved workspace succeeds deterministically
    rc_ok = RENDERER.main(
        [
            "--fixture",
            str(fixture_file),
            "--workspace-root",
            str(ws),
            "--output-dir",
            "out/prompts",
            "--expected-writer-id",
            "writer-docs-st01-synthetic",
            "--expected-template-revision",
            "1.0.0",
            "--json",
        ]
    )
    assert rc_ok == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["written"] is True
    written_file = ws / "out" / "prompts" / f"{item['key']}.md"
    assert written_file.is_file()
    assert ok_payload["results"][0]["content_sha256"] == expected_sha


def test_local_home_path_and_secret_hygiene_fail_closed() -> None:
    base_item = copy.deepcopy(
        ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"]
    )
    leaked_home = "/".join(["", "Users", "nonplaceholder_demo", "private", "inventory.json"])
    home_item = copy.deepcopy(base_item)
    home_item["evidence"] = f"Log path: {leaked_home}"
    with pytest.raises(RENDERER.BoundaryViolationError) as exc_info:
        RENDERER.render_prompt(home_item)
    assert exc_info.value.code == "local_home_path_exposed"

    secret_item = copy.deepcopy(base_item)
    secret_item["evidence"] = "token=" + "AKIA" + "1234567890ABCDEF"
    with pytest.raises(RENDERER.BoundaryViolationError) as exc_info:
        RENDERER.render_prompt(secret_item)
    assert exc_info.value.code == "secret_material_detected"


# ---------------------------------------------------------------------------
# 4. Positive bundle & fail-closed negative controls (NC-01..NC-22)
# ---------------------------------------------------------------------------


def test_st01_positive_bundle_passes() -> None:
    validate_st01_bundle(
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"] and case["description"]
    validate_st01_bundle(
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
    )


def _apply_negative_mutation(
    st01_fixture: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "st01_top_level":
        st01_fixture.update(mutation["patch"])
    elif target == "pinned_input_digest":
        for pin in st01_fixture["pinned_inputs"]:
            if pin["path"] == mutation["path"]:
                pin["sha256"] = mutation["sha256"]
    elif target == "output_path_contract":
        st01_fixture["output_path_contract"].update(mutation["patch"])
    elif target == "payload_handling_contract":
        st01_fixture["payload_handling_contract"].update(mutation["patch"])
    elif target == "payload_fixture":
        st01_fixture["payload_handling_contract"]["synthetic_quoted_payload_fixture"].update(
            mutation["patch"]
        )
    elif target == "three_collections":
        st01_fixture["three_collections_and_passive_boundary"].update(mutation["patch"])
    elif target == "event_labels":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                if "add_label" in mutation:
                    evt["labels"].update(mutation["add_label"])
                if "patch_labels" in mutation:
                    evt["labels"].update(mutation["patch_labels"])
    elif target == "event_message":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                evt["message"] = mutation["message"]
    elif target == "event_field":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                evt.update(mutation["patch"])
    elif target == "four_a_field":
        st01_fixture["four_a_retention_tombstone_precedence"].update(mutation["patch"])
    elif target == "reconciliation_record":
        rec_id = mutation["record_id"]
        for rec in st01_fixture["four_a_retention_tombstone_precedence"]["reconciliation_records"]:
            if rec["record_id"] == rec_id:
                rec.update(mutation["patch"])
    elif target == "schema_writer":
        schema = mutation["schema"]
        st01_fixture["one_writer_boundaries"]["schema_writers"][schema].update(mutation["patch"])
    elif target == "access_matrix_grant":
        role = mutation["role"]
        table = mutation["table"]
        access_matrix["grants"][role][table] = list(mutation["operations"])
    elif target == "artifact_lease":
        lease_id = mutation["lease_id"]
        for lease in st01_fixture["one_writer_boundaries"]["artifact_writer_leases"]:
            if lease["lease_id"] == lease_id:
                lease.update(mutation["patch"])
    else:
        raise AssertionError(f"Unsupported mutation target: {target}")
    return st01_fixture, access_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    st01_fix, matrix = _apply_negative_mutation(
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(OutputPathPayloadValidationError) as exc_info:
        validate_st01_bundle(st01_fix, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )


def test_disjoint_writer_leases_match_batch_one_writer_enforcement(tmp_path: Path) -> None:
    item_a = copy.deepcopy(PARENT_FIXTURE["valid_task_fixture"])
    item_b = copy.deepcopy(
        ST01_FIXTURE["payload_handling_contract"]["synthetic_quoted_payload_fixture"]
    )
    # Disjoint writer_id and allowed_paths fail closed when overlapping, succeed when disjoint.
    with pytest.raises(RENDERER.WriterScopeMismatchError) as exc_info:
        RENDERER.render_batch(
            {"items": [item_a, item_b]},
            workspace_root=tmp_path,
            output_dir="rendered",
            write_outputs=True,
        )
    assert exc_info.value.code == "overlapping_writer_scope"
    assert list(tmp_path.iterdir()) == []

    item_b["writer_scope"]["allowed_paths"] = ["tests/fixtures/agents/e19-wp19-st01/*"]
    item_b["deliverables"] = [
        "tests/fixtures/agents/e19-wp19-st01/verify_output_path_payload_handl.json"
    ]
    results = RENDERER.render_batch(
        {"items": [item_a, item_b]},
        workspace_root=tmp_path,
        output_dir="rendered",
        write_outputs=True,
    )
    assert len(results) == 2
    assert (tmp_path / "rendered" / f"{item_a['key']}.md").is_file()
    assert (tmp_path / "rendered" / f"{item_b['key']}.md").is_file()
