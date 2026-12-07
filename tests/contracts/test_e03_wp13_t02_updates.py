"""Agent updates contract tests for UAD-E03-WP13-T02 (#317) and ST01 (#340).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/updates.json` against the signed agent update
contract (`packages/uad_agent_updates/agent_updates.py`,
`docs/planning/e03/updates.md`, and `docs/architecture/three-collections.md`):
- Synthetic-only metadata, zero credentials or device/user telemetry, explicit
  `live_pass=False` and `not_a_live_pass=True`, and architectural constraints
  (`user_data`, `hardware_catalog`, `software_catalog`, raw payload lineage,
  explicit unverified fields, separate compute opt-in)
- Signed artifact verification (HMAC-SHA256 bound to synthetic key id) and
  agent-software-only scoping (upstream client upgrades refused)
- Staged installation and atomic commit; tampered staged bytes or tampered
  fixtures are rejected and the prior version remains active and recoverable
- Backwards schema version is rejected even when the version number increases,
  and the prior version remains recoverable
- Channel gates without automatic policy widening (stable never accepts beta;
  beta accepts stable)
- Positive, negative, and boundary cases with separate `input_preconditions`,
  `expected_outcome`, `failure_state`, and `observed_outcome`, plus negative
  controls proving tampered fixtures are caught

Standard library only (Python >= 3.12); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "updates.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-updates.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_agent_updates" / "agent_updates.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_agent_updates" / "tests" / "test_agent_updates.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "updates.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "UPD-T02-001-SIGNED-STAGE-AND-COMMIT",
    "UPD-T02-002-INTERRUPTED-VALID-RECOVERABLE",
    "UPD-T02-003-BETA-AGENT-ACCEPTS-STABLE-BOUND-KEY",
    "UPD-T02-004-TAMPERED-ARTIFACT-AT-STAGE-REJECTED",
    "UPD-T02-005-INTERRUPTED-TAMPERED-STAGE-DISCARDED",
    "UPD-T02-006-BACKWARDS-SCHEMA-REJECTED-PRIOR-RECOVERABLE",
    "UPD-T02-007-INVALID-OR-MISSING-SIGNATURE-REJECTED",
    "UPD-T02-008-UPSTREAM-CLIENT-OUT-OF-SCOPE-REFUSED",
    "UPD-T02-009-CHANNEL-GATE-NO-POLICY-WIDENING",
    "UPD-T02-010-VERSION-EQUAL-DOWNGRADE-AND-FORMAT-BOUNDARY",
    "UPD-T02-011-VALIDATION-AND-STATE-BOUNDARIES",
    "UPD-T02-012-RECOVERY-AND-SUBSEQUENT-VALID-UPGRADE-BOUNDARY",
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

HEX_RUN_LINE_RE = re.compile(r"[:=]\s*[\"']?([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
SERIAL_CONTEXT_WORDS = ("digest", "sha", "hash", "checksum", "uuid", "pinned", "commit", "ref")


def _load_parent_module() -> Any:
    """Load packages/uad_agent_updates/agent_updates.py with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp13_t01_agent_updates"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


agent_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[dict[str, Any]], dict[str, Any]]:
    """Replay a T02 case through AgentUpdateStore and return (store, op_results, final_status)."""
    pre = case["input_preconditions"]
    store = agent_mod.AgentUpdateStore()
    if "initial_current" in pre:
        store.current = {
            "version": tuple(pre["initial_current"]["version"]),
            "schema_version": pre["initial_current"]["schema_version"],
            "channel": pre["initial_current"]["channel"],
        }
    default_bytes = pre.get("artifact_bytes")
    results: list[dict[str, Any]] = []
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
            manifest["signature"] = agent_mod.sign_manifest(manifest, key_id)
            payload["manifest"] = manifest
        if op_name == "stage_update" and "artifact_bytes" not in payload:
            payload["artifact_bytes"] = default_bytes
        results.append(store.apply({"operation": op_name, **payload}))
    final_status = store.status()["status"]
    return store, results, final_status


def _adapt_for_run_fixture(fixture: dict[str, Any]) -> dict[str, Any]:
    """Adapt T02 cases into the T01 run_fixture() schema to prove direct compatibility."""
    adapted_cases: list[dict[str, Any]] = []
    for case in fixture["cases"]:
        pre = case["input_preconditions"]
        entry: dict[str, Any] = {
            "name": case["case_id"],
            "ops": pre["ops"],
            "expects": case["expected_outcome"]["ops"],
            "final_status": case["expected_outcome"]["final_status"],
        }
        if "initial_current" in pre:
            entry["initial_current"] = pre["initial_current"]
        if "artifact_bytes" in pre:
            entry["artifact_bytes"] = pre["artifact_bytes"]
        adapted_cases.append(entry)
    return {"cases": adapted_cases}


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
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
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    for lineno, line in enumerate(raw.splitlines(), 1):
        m = HEX_RUN_LINE_RE.search(line)
        if m:
            lower = line.lower()
            assert any(word in lower for word in SERIAL_CONTEXT_WORDS), (
                f"line {lineno} contains uncontextualized hex string"
            )

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.updates.v1"
    assert fixture["contract_version"] == agent_mod.CONTRACT_VERSION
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

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys found: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["agent_scope"] == agent_mod.AGENT_SCOPE
    assert tuple(pre["valid_channels"]) == agent_mod.VALID_CHANNELS
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["agent_software_only_no_upstream_client_upgrades"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    lineage = fixture["unit_record_lineage_template"]
    assert lineage["collection"] == "user_data"
    assert lineage["catalog_id"] is None
    assert lineage["match_confidence"] is None
    assert lineage["verification_status"] == "unverified"
    assert lineage["raw_lineage"]["source_id"] == lineage["source_id"]
    assert lineage["raw_lineage"]["source_record_id"] == lineage["source_record_id"]

    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_posture_keys = {
        "live_update_server_download",
        "live_device_or_user_telemetry",
        "upstream_client_upgrades",
        "unprivileged_agent_install_root",
        "unsupported_host_architecture_or_os",
        "automatic_channel_policy_widening",
        "compute_participation_without_separate_opt_in",
    }
    assert required_posture_keys <= set(unsupported.keys())
    for key in required_posture_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_all_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == {"positive", "negative", "boundary"}

    required_keys = {
        "case_id",
        "classification",
        "description",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert len(case["input_preconditions"]["ops"]) == len(case["expected_outcome"]["ops"]), cid
        assert case["expected_outcome"]["ops"] == case["observed_outcome"]["ops"], cid
        assert case["expected_outcome"]["final_status"] == case["observed_outcome"]["final_status"], cid


# ------------------------------------------------------------------ full replay


def test_all_t02_cases_replay_against_agent_update_store() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        cid = case["case_id"]
        _, results, final_status = _replay_case(case)
        for idx, (actual, expected, observed) in enumerate(
            zip(
                results,
                case["expected_outcome"]["ops"],
                case["observed_outcome"]["ops"],
                strict=True,
            )
        ):
            assert actual["disposition"] == expected["disposition"] == observed["disposition"], (
                f"{cid} op[{idx}] disposition mismatch"
            )
            assert actual["reason"] == expected["reason"] == observed["reason"], (
                f"{cid} op[{idx}] reason mismatch"
            )
            if "outcome" in expected:
                assert actual.get("outcome") == expected["outcome"] == observed["outcome"], (
                    f"{cid} op[{idx}] outcome mismatch"
                )
            if "current_version" in expected:
                assert actual["status"]["current_version"] == expected["current_version"]
            if "staged_manifest_id" in expected:
                assert actual["status"]["staged_manifest_id"] == expected["staged_manifest_id"]
        assert final_status == case["expected_outcome"]["final_status"]
        assert final_status == case["observed_outcome"]["final_status"]

    adapted = _adapt_for_run_fixture(fixture)
    failures = agent_mod.run_fixture(adapted)
    assert not failures, "\n".join(failures)


def test_parent_t01_fixture_still_passes_unmodified() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    failures = agent_mod.run_fixture(t01_fixture)
    assert not failures, "\n".join(failures)


# ------------------------------------------------------------------ targeted invariant checks


def test_case_001_and_002_staged_install_and_interrupted_valid_recovery() -> None:
    fixture = _load_fixture()

    c1 = _case_by_id(fixture, "UPD-T02-001-SIGNED-STAGE-AND-COMMIT")
    _, results1, status1 = _replay_case(c1)
    assert results1[0]["record"]["manifest"]["status"] == "verified"
    assert results1[2]["current"] == {"version": "1.1.0", "schema_version": 2, "channel": "stable"}
    assert status1["current_version"] == "1.1.0"
    assert status1["staged_manifest_id"] is None

    c2 = _case_by_id(fixture, "UPD-T02-002-INTERRUPTED-VALID-RECOVERABLE")
    _, results2, status2 = _replay_case(c2)
    # Before commit, prior version 1.0.0 remains active while stage holds man-upd-002.
    assert results2[2]["status"]["current_version"] == "1.0.0"
    assert results2[2]["status"]["staged_manifest_id"] == "man-upd-002"
    assert results2[3]["outcome"] == "recoverable"
    assert status2["current_version"] == "1.2.0"
    assert status2["staged_manifest_id"] is None


def test_case_003_and_009_channel_gates_without_policy_widening() -> None:
    fixture = _load_fixture()

    c3 = _case_by_id(fixture, "UPD-T02-003-BETA-AGENT-ACCEPTS-STABLE-BOUND-KEY")
    _, results3, status3 = _replay_case(c3)
    assert results3[0]["record"]["manifest"]["key_id"] == "key-synth-example-2"
    assert status3["current_version"] == "1.1.0"
    assert status3["current_channel"] == "stable"

    c9 = _case_by_id(fixture, "UPD-T02-009-CHANNEL-GATE-NO-POLICY-WIDENING")
    _, results9, status9 = _replay_case(c9)
    assert results9[1]["disposition"] == "refused"
    assert results9[1]["reason"] == "channel_gate_refused"
    assert status9["current_channel"] == "stable"
    assert status9["staged_manifest_id"] is None


def test_case_004_005_006_012_tampered_and_backwards_schema_keep_prior_recoverable() -> None:
    fixture = _load_fixture()

    c4 = _case_by_id(fixture, "UPD-T02-004-TAMPERED-ARTIFACT-AT-STAGE-REJECTED")
    _, results4, status4 = _replay_case(c4)
    assert results4[1] == {"disposition": "refused", "reason": "tampered_artifact"}
    assert status4["current_version"] == "1.0.0"
    assert status4["staged_manifest_id"] is None

    c5 = _case_by_id(fixture, "UPD-T02-005-INTERRUPTED-TAMPERED-STAGE-DISCARDED")
    _, results5, status5 = _replay_case(c5)
    assert results5[3] == {"disposition": "refused", "reason": "tampered_artifact"}
    assert results5[4]["outcome"] == "discarded_tampered_stage"
    assert results5[5] == {"disposition": "refused", "reason": "nothing_staged"}
    assert status5["current_version"] == "1.0.0"
    assert status5["current_schema_version"] == 1
    assert status5["staged_manifest_id"] is None

    c6 = _case_by_id(fixture, "UPD-T02-006-BACKWARDS-SCHEMA-REJECTED-PRIOR-RECOVERABLE")
    _, results6, status6 = _replay_case(c6)
    assert results6[1] == {"disposition": "refused", "reason": "backwards_schema_rejected"}
    assert results6[2] == {"disposition": "refused", "reason": "nothing_staged"}
    assert status6["current_version"] == "1.2.0"
    assert status6["current_schema_version"] == 3
    assert status6["staged_manifest_id"] is None

    c12 = _case_by_id(fixture, "UPD-T02-012-RECOVERY-AND-SUBSEQUENT-VALID-UPGRADE-BOUNDARY")
    _, results12, status12 = _replay_case(c12)
    assert results12[1]["reason"] == "backwards_schema_rejected"
    assert results12[5]["outcome"] == "discarded_tampered_stage"
    assert results12[8]["disposition"] == "accepted"
    assert status12["current_version"] == "1.2.0"
    assert status12["current_schema_version"] == 2
    assert status12["staged_manifest_id"] is None


def test_case_007_008_010_011_signature_scope_and_boundary_refusals() -> None:
    fixture = _load_fixture()
    observed_refusals: set[str] = set()
    for cid in (
        "UPD-T02-004-TAMPERED-ARTIFACT-AT-STAGE-REJECTED",
        "UPD-T02-005-INTERRUPTED-TAMPERED-STAGE-DISCARDED",
        "UPD-T02-006-BACKWARDS-SCHEMA-REJECTED-PRIOR-RECOVERABLE",
        "UPD-T02-007-INVALID-OR-MISSING-SIGNATURE-REJECTED",
        "UPD-T02-008-UPSTREAM-CLIENT-OUT-OF-SCOPE-REFUSED",
        "UPD-T02-009-CHANNEL-GATE-NO-POLICY-WIDENING",
        "UPD-T02-010-VERSION-EQUAL-DOWNGRADE-AND-FORMAT-BOUNDARY",
        "UPD-T02-011-VALIDATION-AND-STATE-BOUNDARIES",
    ):
        _, results, _ = _replay_case(_case_by_id(fixture, cid))
        for res in results:
            if res["disposition"] == "refused":
                observed_refusals.add(res["reason"])

    expected_refusal_codes = {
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
    assert expected_refusal_codes <= observed_refusals


# ------------------------------------------------------------------ negative controls


def test_negative_control_tampered_fixture_manifest_is_detected() -> None:
    manifest = {
        "manifest_id": "man-neg-ctrl",
        "agent_scope": agent_mod.AGENT_SCOPE,
        "version": "1.1.0",
        "schema_version": 2,
        "channel": "stable",
        "artifact_digest": _sha256_text("synthetic-neg-ctrl-artifact"),
        "artifact_size": 4096,
    }
    key_id = "key-synth-test-neg"
    signed = {
        **manifest,
        "key_id": key_id,
        "signature": agent_mod.sign_manifest(manifest, key_id),
    }
    assert agent_mod.verify_signature(signed) is True

    # Mutating version, schema_version, channel, or artifact_digest must fail verification.
    for field, tampered_val in (
        ("version", "9.9.9"),
        ("schema_version", 1),
        ("channel", "beta"),
        ("artifact_digest", "f" * 64),
        ("key_id", "key-synth-test-other"),
    ):
        mutated = dict(signed)
        mutated[field] = tampered_val
        assert agent_mod.verify_signature(mutated) is False
        store = agent_mod.AgentUpdateStore()
        res = store.apply({"operation": "submit_manifest", "manifest": mutated})
        if field == "key_id":
            assert res == {"disposition": "refused", "reason": "invalid_signature"}
        else:
            assert res["disposition"] == "refused"
            assert res["reason"] == "invalid_signature"
        assert store.status()["status"]["current_version"] == "1.0.0"

    # Tampering a fixture expectation must fail run_fixture().
    fixture = _load_fixture()
    adapted = _adapt_for_run_fixture(fixture)
    adapted["cases"][0]["expects"][2]["disposition"] = "refused"
    failures = agent_mod.run_fixture(adapted)
    assert failures, "tampered fixture expectation must not silently pass"
