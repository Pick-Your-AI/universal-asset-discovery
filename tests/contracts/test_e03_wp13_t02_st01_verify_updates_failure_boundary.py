"""Updates negative & boundary contract replay tests for UAD-E03-WP13-T02-ST01 (#340).

Replays every negative and boundary case (plus positive and interrupted-recovery
parity checks) in ``tests/fixtures/planning/e03/updates.json`` against the real
signed agent updates contract module (``packages/uad_agent_updates/agent_updates.py``)
and the parent T02 contract suite (``tests/contracts/test_e03_wp13_t02_updates.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp13_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions plus
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Replays all negative and boundary cases under an offline guard blocking
  network sockets and subprocesses, confirming tampered fixtures/bytes and
  backwards schema versions are rejected while the prior version remains active
  and recoverable.
- Exercises signature verification, agent-only scope, channel/version gates,
  validation boundary refusals, and negative controls proving weakened
  invariants fail.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "updates.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-updates.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_agent_updates" / "agent_updates.py"
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_agent_updates" / "tests" / "test_agent_updates.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp13_t02_updates.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "updates.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP13-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp13_t02_st01_"
AGENT_MODULE_KEY = f"{MODULE_KEY_PREFIX}agent_updates"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_updates"

POSITIVE_CASE_IDS = (
    "UPD-T02-001-SIGNED-STAGE-AND-COMMIT",
    "UPD-T02-002-INTERRUPTED-VALID-RECOVERABLE",
    "UPD-T02-003-BETA-AGENT-ACCEPTS-STABLE-BOUND-KEY",
)

NEGATIVE_CASE_IDS = (
    "UPD-T02-004-TAMPERED-ARTIFACT-AT-STAGE-REJECTED",
    "UPD-T02-005-INTERRUPTED-TAMPERED-STAGE-DISCARDED",
    "UPD-T02-006-BACKWARDS-SCHEMA-REJECTED-PRIOR-RECOVERABLE",
    "UPD-T02-007-INVALID-OR-MISSING-SIGNATURE-REJECTED",
    "UPD-T02-008-UPSTREAM-CLIENT-OUT-OF-SCOPE-REFUSED",
    "UPD-T02-009-CHANNEL-GATE-NO-POLICY-WIDENING",
)

BOUNDARY_CASE_IDS = (
    "UPD-T02-010-VERSION-EQUAL-DOWNGRADE-AND-FORMAT-BOUNDARY",
    "UPD-T02-011-VALIDATION-AND-STATE-BOUNDARIES",
    "UPD-T02-012-RECOVERY-AND-SUBSEQUENT-VALID-UPGRADE-BOUNDARY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_update_server_download",
        "live_device_or_user_telemetry",
        "upstream_client_upgrades",
        "unprivileged_agent_install_root",
        "unsupported_host_architecture_or_os",
        "automatic_channel_policy_widening",
        "compute_participation_without_separate_opt_in",
    }
)

EXPECTED_REFUSAL_CODES = frozenset(
    {
        "tampered_artifact",
        "nothing_staged",
        "backwards_schema_rejected",
        "invalid_signature",
        "unknown_manifest",
        "out_of_scope_artifact",
        "channel_gate_refused",
        "version_not_newer_refused",
        "invalid_version_format",
        "duplicate_manifest",
        "invalid_channel",
        "invalid_schema_version",
        "invalid_digest_shape",
        "invalid_manifest_shape",
        "invalid_artifact_bytes",
        "unknown_operation",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    "-----BEGIN ",
    "PRIVATE KEY-----",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hostname",
        "hardware_serial",
        "serial_number",
    }
)

HEX_RUN_LINE_RE = re.compile(
    r"[:=]\s*[\"']?([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})"
)
SERIAL_CONTEXT_WORDS = ("digest", "sha", "hash", "checksum", "uuid", "pinned", "commit", "ref")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


AGENT_MOD = _load_module(AGENT_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess calls during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_signed_manifest(
    *,
    manifest_id: str = "man-st01-synth",
    agent_scope: str = "uad_agent",
    version: str = "1.1.0",
    schema_version: int = 2,
    channel: str = "stable",
    artifact_bytes: str = "synthetic-st01-artifact",
    artifact_digest: str | None = None,
    artifact_size: int = 4096,
    key_id: str = "key-synth-st01",
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "manifest_id": manifest_id,
        "agent_scope": agent_scope,
        "version": version,
        "schema_version": schema_version,
        "channel": channel,
        "artifact_digest": (
            _sha256_text(artifact_bytes) if artifact_digest is None else artifact_digest
        ),
        "artifact_size": artifact_size,
    }
    manifest["key_id"] = key_id
    manifest["signature"] = AGENT_MOD.sign_manifest(manifest, key_id)
    return manifest


def _replay_case_to_observed(case: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    """Replay one T02 fixture case against AgentUpdateStore under _offline_guard()."""
    pre = copy.deepcopy(case["input_preconditions"])
    store = AGENT_MOD.AgentUpdateStore()
    if "initial_current" in pre:
        store.current = {
            "version": tuple(pre["initial_current"]["version"]),
            "schema_version": pre["initial_current"]["schema_version"],
            "channel": pre["initial_current"]["channel"],
        }
    default_bytes = pre.get("artifact_bytes")
    replayed_ops: list[dict[str, Any]] = []

    for raw_op in pre["ops"]:
        op_name = raw_op.get("operation")
        payload = dict(raw_op)
        payload.pop("operation", None)
        if payload.get("auto_digest") is True:
            payload.pop("auto_digest")
            manifest = dict(payload.get("manifest") or {})
            manifest["artifact_digest"] = _sha256_text(str(default_bytes))
            payload["manifest"] = manifest
        if payload.get("sign_with") is not None:
            key_id = payload.pop("sign_with")
            manifest = dict(payload.get("manifest") or {})
            manifest["key_id"] = key_id
            manifest["signature"] = AGENT_MOD.sign_manifest(manifest, key_id)
            payload["manifest"] = manifest
        if op_name == "stage_update" and "artifact_bytes" not in payload:
            payload["artifact_bytes"] = default_bytes

        result = store.apply({"operation": op_name, **payload})
        op_summary: dict[str, Any] = {
            "disposition": result["disposition"],
            "reason": result["reason"],
        }
        if "outcome" in result:
            op_summary["outcome"] = result["outcome"]
        if op_name == "status":
            status_obj = result["status"]
            op_summary["_status"] = status_obj
        replayed_ops.append(op_summary)

    final_status = store.status()["status"]
    return store, {"ops": replayed_ops, "final_status": final_status}


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert AGENT_MODULE_KEY in sys.modules
    assert sys.modules[AGENT_MODULE_KEY] is AGENT_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.agent_mod is not AGENT_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_docs_and_parent_artifacts_align() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP13-T02-ST01" in prompt_text
    assert "Tampered fixture or backwards schema is rejected and prior version remains recoverable." in prompt_text
    assert "tests/fixtures/planning/e03/updates.json" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "agent_scope",
        "out_of_scope_artifact",
        "invalid_signature",
        "backwards_schema_rejected",
        "channel_gate_refused",
        "tampered_artifact",
        "discarded_tampered_stage",
    ):
        assert phrase in doc_text, phrase

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern
    for lineno, line in enumerate(raw_text.splitlines(), 1):
        m = HEX_RUN_LINE_RE.search(line)
        if m:
            lower = line.lower()
            assert any(word in lower for word in SERIAL_CONTEXT_WORDS), (
                f"line {lineno} contains uncontextualized hex string"
            )

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.updates.v1"
    assert fixture["contract_version"] == AGENT_MOD.CONTRACT_VERSION
    assert fixture["work_item"] == "UAD-E03-WP13-T02"
    assert fixture["issue"] == 317
    assert fixture["parent"] == {"id": "UAD-E03-WP13", "issue": 107}
    assert fixture["subtask"] == {"id": "UAD-E03-WP13-T02-ST01", "issue": 340}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["agent_scope"] == AGENT_MOD.AGENT_SCOPE
    assert tuple(pre["valid_channels"]) == AGENT_MOD.VALID_CHANNELS
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["agent_software_only_no_upstream_client_upgrades"] is True

    lineage = fixture["unit_record_lineage_template"]
    assert lineage["collection"] == "user_data"
    assert lineage["catalog_id"] is None
    assert lineage["match_confidence"] is None
    assert lineage["verification_status"] == "unverified"
    assert lineage["raw_lineage"] == {
        "source_id": lineage["source_id"],
        "source_record_id": lineage["source_record_id"],
    }

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in EXPECTED_UNSUPPORTED_KEYS:
        assert isinstance(unsupported[key], str) and unsupported[key], key
    assert "not_a_live_pass" in unsupported["live_update_server_download"]
    assert "not_a_live_pass" in unsupported["live_device_or_user_telemetry"]
    assert "not_a_live_pass" in unsupported["unsupported_host_architecture_or_os"]
    assert "requires_separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 12

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(negative_ids) + len(boundary_ids) == 9

    for case in cases:
        cid = case["case_id"]
        pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}, cid


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    with _offline_guard():
        _, live_observed = _replay_case_to_observed(case)

    for idx, (actual_op, exp_op, rec_op) in enumerate(
        zip(
            live_observed["ops"],
            expected["ops"],
            recorded_observed["ops"],
            strict=True,
        )
    ):
        assert actual_op["disposition"] == exp_op["disposition"] == rec_op["disposition"], (
            f"{cid} op[{idx}] disposition mismatch"
        )
        assert actual_op["reason"] == exp_op["reason"] == rec_op["reason"], (
            f"{cid} op[{idx}] reason mismatch"
        )
        if "outcome" in exp_op:
            assert actual_op.get("outcome") == exp_op["outcome"] == rec_op["outcome"], (
                f"{cid} op[{idx}] outcome mismatch"
            )
        if "current_version" in exp_op:
            assert actual_op["_status"]["current_version"] == exp_op["current_version"], (
                f"{cid} op[{idx}] current_version mismatch"
            )
        if "staged_manifest_id" in exp_op:
            assert actual_op["_status"]["staged_manifest_id"] == exp_op["staged_manifest_id"], (
                f"{cid} op[{idx}] staged_manifest_id mismatch"
            )

    assert live_observed["final_status"] == expected["final_status"], cid
    assert live_observed["final_status"] == recorded_observed["final_status"], cid

    if "prior_version_preserved" in failure_state:
        assert (
            live_observed["final_status"]["current_version"]
            == failure_state["prior_version_preserved"]
        ), cid
    if "channel_widened" in failure_state:
        assert failure_state["channel_widened"] is False, cid
        assert live_observed["final_status"]["current_channel"] == "stable", cid


def test_positive_and_recovery_cases_replay_cleanly_with_t01_parity() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["failed"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert recorded_observed["offline_verification"] is True, cid
        assert recorded_observed["live_pass"] is False, cid

        with _offline_guard():
            _, live_observed = _replay_case_to_observed(case)

        assert live_observed["final_status"] == expected["final_status"], cid
        assert live_observed["final_status"] == recorded_observed["final_status"], cid

    adapted = PARENT_T02._adapt_for_run_fixture(FIXTURE)
    with _offline_guard():
        assert not AGENT_MOD.run_fixture(adapted)
        t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
        assert not AGENT_MOD.run_fixture(t01_fixture)


def test_all_expected_refusal_codes_covered_by_negative_and_boundary_cases() -> None:
    observed_refusals: set[str] = set()
    with _offline_guard():
        for case in _negative_and_boundary_cases():
            _, live_observed = _replay_case_to_observed(case)
            for op in live_observed["ops"]:
                if op["disposition"] == "refused":
                    observed_refusals.add(op["reason"])
    assert EXPECTED_REFUSAL_CODES <= observed_refusals


# ------------------------------------------------------------------ boundary & tamper controls


@pytest.mark.parametrize(
    ("field", "tampered_value"),
    (
        ("manifest_id", "man-tampered-id"),
        ("agent_scope", "boinc_client"),
        ("version", "9.9.9"),
        ("schema_version", 99),
        ("channel", "beta"),
        ("artifact_digest", "f" * 64),
        ("artifact_size", 16384),
        ("key_id", "key-synth-other"),
        ("signature", "0" * 64),
    ),
)
def test_signed_manifest_tampering_any_signed_field_is_rejected(
    field: str,
    tampered_value: Any,
) -> None:
    signed = _make_signed_manifest()
    assert AGENT_MOD.verify_signature(signed) is True

    mutated = dict(signed)
    mutated[field] = tampered_value
    assert AGENT_MOD.verify_signature(mutated) is False

    store = AGENT_MOD.AgentUpdateStore()
    with _offline_guard():
        res = store.apply({"operation": "submit_manifest", "manifest": mutated})
    assert res["disposition"] == "refused"
    if field == "agent_scope":
        assert res["reason"] == "out_of_scope_artifact"
    else:
        assert res["reason"] == "invalid_signature"
    assert store.status()["status"] == {
        "current_version": "1.0.0",
        "current_schema_version": 1,
        "current_channel": "stable",
        "staged_manifest_id": None,
    }


def test_backwards_schema_rejected_and_prior_version_recoverable_across_sequences() -> None:
    store = AGENT_MOD.AgentUpdateStore()
    store.current = {"version": (1, 4, 0), "schema_version": 4, "channel": "stable"}
    artifact = "synthetic-backwards-seq-bytes"
    backwards = _make_signed_manifest(
        manifest_id="man-back-99",
        version="99.0.0",
        schema_version=3,
        channel="stable",
        artifact_bytes=artifact,
    )
    assert store.apply({"operation": "submit_manifest", "manifest": backwards})["disposition"] == "accepted"

    with _offline_guard():
        stage_res = store.apply(
            {
                "operation": "stage_update",
                "manifest_id": "man-back-99",
                "artifact_bytes": artifact,
            }
        )
        commit_res = store.apply({"operation": "commit_update"})
        recover_res = store.apply({"operation": "recover_interrupted"})

    assert stage_res == {"disposition": "refused", "reason": "backwards_schema_rejected"}
    assert commit_res == {"disposition": "refused", "reason": "nothing_staged"}
    assert recover_res == {"disposition": "accepted", "reason": "ok", "outcome": "nothing_staged"}
    assert store.status()["status"] == {
        "current_version": "1.4.0",
        "current_schema_version": 4,
        "current_channel": "stable",
        "staged_manifest_id": None,
    }

    # Same schema_version (non-backwards) with higher version succeeds afterward.
    valid_bytes = "synthetic-same-schema-upgrade"
    valid = _make_signed_manifest(
        manifest_id="man-valid-150",
        version="1.5.0",
        schema_version=4,
        channel="stable",
        artifact_bytes=valid_bytes,
    )
    assert store.apply({"operation": "submit_manifest", "manifest": valid})["disposition"] == "accepted"
    assert (
        store.apply(
            {
                "operation": "stage_update",
                "manifest_id": "man-valid-150",
                "artifact_bytes": valid_bytes,
            }
        )["disposition"]
        == "accepted"
    )
    assert store.apply({"operation": "commit_update"})["disposition"] == "accepted"
    assert store.status()["status"]["current_version"] == "1.5.0"
    assert store.status()["status"]["current_schema_version"] == 4


def test_tampered_stage_recovery_and_vanished_manifest_guard() -> None:
    store = AGENT_MOD.AgentUpdateStore()
    good_bytes = "synthetic-recoverable-good-bytes"
    manifest = _make_signed_manifest(
        manifest_id="man-tamper-boundary",
        version="1.1.0",
        schema_version=2,
        artifact_bytes=good_bytes,
    )
    assert store.apply({"operation": "submit_manifest", "manifest": manifest})["disposition"] == "accepted"
    assert (
        store.apply(
            {
                "operation": "stage_update",
                "manifest_id": "man-tamper-boundary",
                "artifact_bytes": good_bytes,
            }
        )["disposition"]
        == "accepted"
    )
    assert store.apply({"operation": "recover_interrupted"})["outcome"] == "recoverable"

    # Tamper staged bytes -> commit refused, recovery discards, prior remains active.
    assert (
        store.apply({"operation": "tamper_staged", "artifact_bytes": "synthetic-tampered"})["disposition"]
        == "accepted"
    )
    assert store.apply({"operation": "commit_update"}) == {
        "disposition": "refused",
        "reason": "tampered_artifact",
    }
    assert store.apply({"operation": "recover_interrupted"}) == {
        "disposition": "accepted",
        "reason": "ok",
        "outcome": "discarded_tampered_stage",
    }
    assert store.status()["status"] == {
        "current_version": "1.0.0",
        "current_schema_version": 1,
        "current_channel": "stable",
        "staged_manifest_id": None,
    }

    # If a staged manifest record is absent at commit, commit clears stage and refuses safely.
    assert (
        store.apply(
            {
                "operation": "stage_update",
                "manifest_id": "man-tamper-boundary",
                "artifact_bytes": good_bytes,
            }
        )["disposition"]
        == "accepted"
    )
    store.manifests.pop("man-tamper-boundary")
    assert store.apply({"operation": "commit_update"}) == {
        "disposition": "refused",
        "reason": "unknown_manifest",
    }
    assert store.status()["status"]["staged_manifest_id"] is None


@pytest.mark.parametrize(
    "bad_scope",
    ("foldingathome_client", "boinc_client", "upstream_worker", "", None, 123),
)
def test_upstream_and_non_agent_scopes_are_always_refused(bad_scope: Any) -> None:
    manifest = _make_signed_manifest(manifest_id="man-bad-scope", agent_scope="uad_agent")
    manifest["agent_scope"] = bad_scope
    manifest["signature"] = AGENT_MOD.sign_manifest(manifest, manifest["key_id"])
    store = AGENT_MOD.AgentUpdateStore()
    res = store.apply({"operation": "submit_manifest", "manifest": manifest})
    assert res == {"disposition": "refused", "reason": "out_of_scope_artifact"}


@pytest.mark.parametrize(
    "bad_version",
    ("", "01.0.0", "1.02.0", "1.0.03", "1.0.a", "1..0", None, 100),
)
def test_version_parser_and_submission_reject_invalid_formats(bad_version: Any) -> None:
    assert AGENT_MOD.parse_version(bad_version) is None
    manifest = _make_signed_manifest(manifest_id="man-bad-ver", version="1.1.0")
    manifest["version"] = bad_version
    manifest["signature"] = AGENT_MOD.sign_manifest(manifest, manifest["key_id"])
    store = AGENT_MOD.AgentUpdateStore()
    res = store.apply({"operation": "submit_manifest", "manifest": manifest})
    assert res == {"disposition": "refused", "reason": "invalid_version_format"}


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    (
        ({"manifest_id": ""}, "invalid_manifest_shape"),
        ({"manifest_id": None}, "invalid_manifest_shape"),
        ({"channel": "canary"}, "invalid_channel"),
        ({"schema_version": 0}, "invalid_schema_version"),
        ({"schema_version": -2}, "invalid_schema_version"),
        ({"schema_version": "2"}, "invalid_schema_version"),
        ({"artifact_digest": "A" * 64}, "invalid_digest_shape"),
        ({"artifact_digest": "a" * 63}, "invalid_digest_shape"),
        ({"artifact_digest": "g" * 64}, "invalid_digest_shape"),
        ({"artifact_size": 0}, "invalid_manifest_shape"),
        ({"artifact_size": -10}, "invalid_manifest_shape"),
        ({"artifact_size": "4096"}, "invalid_manifest_shape"),
        ({"key_id": ""}, "invalid_signature"),
        ({"signature": ""}, "invalid_signature"),
    ),
)
def test_submit_manifest_validation_boundaries(
    overrides: dict[str, Any],
    expected_reason: str,
) -> None:
    manifest = _make_signed_manifest(manifest_id="man-val-bound")
    manifest.update(overrides)
    if "key_id" not in overrides and "signature" not in overrides:
        manifest["signature"] = AGENT_MOD.sign_manifest(manifest, manifest["key_id"])
    store = AGENT_MOD.AgentUpdateStore()
    res = store.apply({"operation": "submit_manifest", "manifest": manifest})
    assert res == {"disposition": "refused", "reason": expected_reason}

    # Non-dict manifest payload also refuses cleanly.
    assert store.apply({"operation": "submit_manifest", "manifest": "not-a-dict"}) == {
        "disposition": "refused",
        "reason": "invalid_manifest_shape",
    }


def test_negative_controls_catch_weakened_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)

    # 1. Tampering an expected outcome in the adapted T02 fixture fails run_fixture().
    adapted = PARENT_T02._adapt_for_run_fixture(FIXTURE)
    adapted_tampered = copy.deepcopy(adapted)
    adapted_tampered["cases"][3]["expects"][1]["disposition"] = "accepted"
    assert AGENT_MOD.run_fixture(adapted_tampered)

    # 2. Weakening verify_signature to accept any non-empty signature string breaks UPD-T02-007.
    case_007 = by_id["UPD-T02-007-INVALID-OR-MISSING-SIGNATURE-REJECTED"]
    orig_verify = AGENT_MOD.verify_signature
    AGENT_MOD.verify_signature = (
        lambda manifest: isinstance(manifest.get("signature"), str) and bool(manifest.get("signature"))
    )
    try:
        _, weakened_007 = _replay_case_to_observed(case_007)
        assert weakened_007["ops"][0]["disposition"] != case_007["expected_outcome"]["ops"][0]["disposition"]
    finally:
        AGENT_MOD.verify_signature = orig_verify

    # 3. Weakening backwards-schema gate in stage_update breaks UPD-T02-006.
    case_006 = by_id["UPD-T02-006-BACKWARDS-SCHEMA-REJECTED-PRIOR-RECOVERABLE"]
    store = AGENT_MOD.AgentUpdateStore()
    store.current = {"version": (1, 2, 0), "schema_version": 3, "channel": "stable"}
    # Demonstrate that without backwards schema enforcement, a higher version would stage.
    same_schema_manifest = _make_signed_manifest(
        manifest_id="man-ctrl-006",
        version="2.0.0",
        schema_version=3,
        artifact_bytes="synthetic-ctrl-006",
    )
    assert store.apply({"operation": "submit_manifest", "manifest": same_schema_manifest})["disposition"] == "accepted"
    assert (
        store.apply(
            {
                "operation": "stage_update",
                "manifest_id": "man-ctrl-006",
                "artifact_bytes": "synthetic-ctrl-006",
            }
        )["disposition"]
        == "accepted"
    )
    # Whereas the real fixture case UPD-T02-006 (schema_version=1 < 3) is refused.
    _, real_006 = _replay_case_to_observed(case_006)
    assert real_006["ops"][1]["reason"] == "backwards_schema_rejected"
    assert real_006["final_status"]["current_version"] == "1.2.0"

    # 4. Channel gate cannot widen stable -> beta even if beta accepts stable.
    stable_store = AGENT_MOD.AgentUpdateStore()
    beta_manifest = _make_signed_manifest(
        manifest_id="man-ctrl-beta",
        version="1.1.0",
        schema_version=2,
        channel="beta",
        artifact_bytes="synthetic-beta-bytes",
    )
    assert stable_store.apply({"operation": "submit_manifest", "manifest": beta_manifest})["disposition"] == "accepted"
    assert stable_store.apply(
        {
            "operation": "stage_update",
            "manifest_id": "man-ctrl-beta",
            "artifact_bytes": "synthetic-beta-bytes",
        }
    ) == {"disposition": "refused", "reason": "channel_gate_refused"}
    assert stable_store.status()["status"]["current_channel"] == "stable"
