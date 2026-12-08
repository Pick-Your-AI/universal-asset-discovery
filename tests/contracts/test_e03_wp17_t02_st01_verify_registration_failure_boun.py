"""Offline negative & boundary contract replay tests for UAD-E03-WP17-T02-ST01 (#387).

Replays every negative and boundary case (plus positive/round-trip parity
checks) in ``tests/fixtures/planning/e03/registration.json`` against the real
capability registration contract module
(``packages/uad_capability_registration/capability_registration.py``) and the
parent T02 contract suite
(``tests/contracts/test_e03_wp17_t02_registration.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp17_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions plus
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, source payload lineage, explicit ``unverified`` fields,
  and separate compute opt-in).
- Replays all negative and boundary cases under an offline guard blocking
  network sockets and subprocesses, confirming read denial, unsigned descriptors,
  opt-out/revoked/pending/missing consent, workload-by-implication refusal,
  unapproved collectors/capabilities, strict semver bounds (inclusive ``since``,
  exclusive ``until``), fail-closed precedence order, prior-grant preservation
  on failed updates, and selective consent revocation create zero false
  supported capabilities.
- Exercises strict ``PluginVersion.parse`` edge cases, malformed manifests and
  registry documents, dict/object input validation, and negative controls
  verifying weakened registration invariants fail.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "registration.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "capability-registration.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_capability_registration" / "capability_registration.py"
)
PARENT_T01_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_capability_registration"
    / "tests"
    / "test_capability_registration.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp17_t02_registration.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "registration.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP17-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp17_t02_st01_"
REG_MODULE_KEY = f"{MODULE_KEY_PREFIX}capability_registration"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_registration"

POSITIVE_CASE_IDS = (
    "REG-T02-001-APPROVED-PASSIVE-REGISTRATION",
    "REG-T02-002-UPDATE-RULES-SAME-AND-OTHER-VERSIONS",
    "REG-T02-012-DOCUMENT-ROUND-TRIP-AND-COLLECTION-BOUNDARY",
)

NEGATIVE_CASE_IDS = (
    "REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY",
    "REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY",
    "REG-T02-006-OPT-OUT-AND-NON-ACTIVE-CONSENT",
    "REG-T02-007-WORKLOAD-BY-IMPLICATION-REFUSED",
    "REG-T02-008-UNAPPROVED-COLLECTOR-AND-CAPABILITY",
)

BOUNDARY_CASE_IDS = (
    "REG-T02-003-VERSION-WINDOW-BOUNDARY-EDGES",
    "REG-T02-009-UNKNOWN-VERSION-AND-MALFORMED-MANIFEST",
    "REG-T02-010-FAIL-CLOSED-PRECEDENCE-ORDER",
    "REG-T02-011-CONSENT-REVOCATION-AND-FAILED-UPDATE",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_collector_scheduling",
        "live_device_or_user_telemetry",
        "missing_read_permission",
        "unsigned_capability_descriptor",
        "revoked_or_opted_out_consent",
        "unapproved_or_incompatible_plugin",
        "workload_capability_without_separate_opt_in",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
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
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hostname",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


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


REG_MOD = _load_module(REG_MODULE_KEY, PARENT_MODULE_PATH)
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


def _new_registry(
    fixture: dict[str, Any],
    approved: dict[str, dict[str, Any]] | None = None,
) -> Any:
    return REG_MOD.CapabilityRegistry(
        approved=approved,
        consent_states=copy.deepcopy(fixture["preconditions"]["consent_states"]),
    )


def _manifest_from_dict(manifest_dict: dict[str, Any]) -> Any:
    assert manifest_dict.get("unverified") is True
    assert manifest_dict.get("source_contract_version") == REG_MOD.CONTRACT_VERSION_STR
    return REG_MOD.CapabilityManifest(**copy.deepcopy(manifest_dict))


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


def _assert_no_false_supported_capability(registry: Any, collector_name: str) -> None:
    states = registry.capability_states(collector_name)
    assert all(state != REG_MOD.SUPPORTED for state in states.values()), states
    assert registry.granted_capabilities(collector_name) == ()


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert REG_MODULE_KEY in sys.modules
    assert sys.modules[REG_MODULE_KEY] is REG_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.reg_mod is not REG_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        assert not (directory / "__init__.py").exists(), directory

    assert not (ROOT / "db").exists()
    for py_path in (ROOT / "packages").rglob("*.py"):
        rel_parts = py_path.relative_to(ROOT / "packages").parts[:-1]
        assert all("-" not in part for part in rel_parts), py_path


def test_supporting_docs_and_parent_contract_align() -> None:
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
    assert "UAD-E03-WP17-T02-ST01" in prompt_text
    assert "Read denial, unsigned descriptor and opt-out fixtures create no false supported capability." in prompt_text
    assert "tests/fixtures/planning/e03/registration.json" in prompt_text
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "incomplete_manifest",
        "no_capabilities_declared",
        "consent_missing",
        "version_unknown",
        "unapproved_collector",
        "version_incompatible",
        "unsigned_descriptor",
        "consent_not_active",
        "permission_denied",
        "capability_not_approved",
        "supported",
        "unsupported",
        "unknown",
        "revoke_consent",
    ):
        assert phrase in doc_text, phrase

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.registration.v1"
    assert fixture["contract_version"] == REG_MOD.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP17-T02"
    assert fixture["issue"] == 347
    assert fixture["parent"] == {"id": "UAD-E03-WP17", "issue": 111}
    assert fixture["subtask"] == {"id": "UAD-E03-WP17-T02-ST01", "issue": 387}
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
    assert arch["workload_capability_by_implication_forbidden"] is True

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_KEYS <= set(unsupported.keys())
    for key in EXPECTED_UNSUPPORTED_KEYS:
        assert isinstance(unsupported[key], str) and unsupported[key], key
    for live_key in ("live_collector_scheduling", "live_device_or_user_telemetry"):
        assert "not_a_live_pass" in unsupported[live_key]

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
        assert pre["collection"] == "user_data", cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}, cid
        assert by_id[cid]["failure_state"]["failed"] is True, cid

    for cid in NEGATIVE_CASE_IDS:
        fail = by_id[cid]["failure_state"]
        assert fail["disposition"] == "refused", cid
        assert fail["no_false_supported_capability"] is True, cid


# ------------------------------------------------------------------ replay helpers


def _replay_case_to_observed(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Execute one fixture case against CapabilityRegistry under _offline_guard()."""
    cid = case["case_id"]
    pre = copy.deepcopy(case["input_preconditions"])

    if cid == "REG-T02-001-APPROVED-PASSIVE-REGISTRATION":
        manifest = _manifest_from_dict(pre["manifest"])
        registry = _new_registry(fixture)
        outcome = registry.register(manifest)
        return {
            "registered": outcome.registered,
            "reason": outcome.reason,
            "granted": list(outcome.granted),
            "granted_capabilities": list(registry.granted_capabilities(manifest.collector_name)),
            "states": registry.capability_states(manifest.collector_name),
        }

    if cid == "REG-T02-002-UPDATE-RULES-SAME-AND-OTHER-VERSIONS":
        registry = _new_registry(fixture)
        step_results: list[dict[str, Any]] = []
        for step in pre["steps"]:
            manifest = _manifest_from_dict(step["manifest"])
            outcome = registry.register(manifest)
            collector = manifest.collector_name
            step_results.append(
                {
                    "step_id": step["step_id"],
                    "registered": outcome.registered,
                    "granted": list(outcome.granted),
                    "registrations_count": len(registry.registrations(collector)),
                    "granted_capabilities": list(registry.granted_capabilities(collector)),
                    "states": registry.capability_states(collector),
                }
            )
        return {"step_results": step_results}

    if cid == "REG-T02-003-VERSION-WINDOW-BOUNDARY-EDGES":
        probe_results: list[dict[str, Any]] = []
        for probe in pre["probes"]:
            registry = _new_registry(fixture)
            manifest = _manifest_from_dict(probe["manifest"])
            outcome = registry.register(manifest)
            if not outcome.registered:
                _assert_no_false_supported_capability(registry, manifest.collector_name)
            probe_results.append(
                {
                    "probe_id": probe["probe_id"],
                    "registered": outcome.registered,
                    "reason": outcome.reason,
                    "granted": list(outcome.granted),
                    "states": registry.capability_states(manifest.collector_name),
                }
            )
        return {"probe_results": probe_results}

    if cid in {
        "REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY",
        "REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY",
    }:
        manifest = _manifest_from_dict(pre["manifest"])
        registry = _new_registry(fixture)
        outcome = registry.register(manifest)
        _assert_no_false_supported_capability(registry, manifest.collector_name)
        return {
            "registered": outcome.registered,
            "reason": outcome.reason,
            "granted": list(outcome.granted),
            "granted_capabilities": list(registry.granted_capabilities(manifest.collector_name)),
            "states": registry.capability_states(manifest.collector_name),
        }

    if cid in {
        "REG-T02-006-OPT-OUT-AND-NON-ACTIVE-CONSENT",
        "REG-T02-008-UNAPPROVED-COLLECTOR-AND-CAPABILITY",
    }:
        probe_results = []
        for probe in pre["probes"]:
            registry = _new_registry(fixture)
            manifest = _manifest_from_dict(probe["manifest"])
            outcome = registry.register(manifest)
            _assert_no_false_supported_capability(registry, manifest.collector_name)
            probe_results.append(
                {
                    "probe_id": probe["probe_id"],
                    "registered": outcome.registered,
                    "reason": outcome.reason,
                    "granted": list(outcome.granted),
                    "states": registry.capability_states(manifest.collector_name),
                }
            )
        return {"probe_results": probe_results}

    if cid == "REG-T02-007-WORKLOAD-BY-IMPLICATION-REFUSED":
        probe_results = []
        for probe in pre["probes"]:
            registry = _new_registry(fixture)
            manifest = _manifest_from_dict(probe["manifest"])
            outcome = registry.register(manifest)
            _assert_no_false_supported_capability(registry, manifest.collector_name)
            probe_results.append(
                {
                    "probe_id": probe["probe_id"],
                    "registered": outcome.registered,
                    "reason": outcome.reason,
                    "granted": list(outcome.granted),
                    "granted_capabilities": list(
                        registry.granted_capabilities(manifest.collector_name)
                    ),
                    "states": registry.capability_states(manifest.collector_name),
                }
            )
        return {"probe_results": probe_results}

    if cid == "REG-T02-009-UNKNOWN-VERSION-AND-MALFORMED-MANIFEST":
        unknown_reasons: set[str | None] = set()
        for token in pre["unknown_version_tokens"]:
            registry = _new_registry(fixture)
            outcome = registry.register(
                REG_MOD.CapabilityManifest(
                    collector_name="bastet-collector",
                    collector_version=token,
                    platform="darwin",
                    capabilities=["passive.cpu"],
                    consent_event_id="syn-consent-active-001",
                    source_contract_version=REG_MOD.CONTRACT_VERSION_STR,
                    permissions=["read:passive"],
                    signed=True,
                    signature_ref="synthetic-sig-bastet-unknown",
                    unverified=True,
                )
            )
            assert outcome.registered is False
            _assert_no_false_supported_capability(registry, "bastet-collector")
            unknown_reasons.add(outcome.reason)
        assert len(unknown_reasons) == 1
        unknown_reason = next(iter(unknown_reasons))

        malformed_reasons: dict[str, str | None] = {}
        for probe in pre["malformed_manifests"]:
            registry = _new_registry(fixture)
            manifest = _manifest_from_dict(probe["manifest"])
            outcome = registry.register(manifest)
            assert outcome.registered is False
            _assert_no_false_supported_capability(registry, manifest.collector_name or "bastet-collector")
            malformed_reasons[probe["probe_id"]] = outcome.reason

        return {
            "unknown_version_reason": unknown_reason,
            "malformed_reasons": malformed_reasons,
        }

    if cid == "REG-T02-010-FAIL-CLOSED-PRECEDENCE-ORDER":
        probe_reasons: dict[str, str | None] = {}
        for probe in pre["probes"]:
            registry = _new_registry(fixture)
            manifest = _manifest_from_dict(probe["manifest"])
            outcome = registry.register(manifest)
            assert outcome.registered is False
            _assert_no_false_supported_capability(registry, manifest.collector_name)
            probe_reasons[probe["probe_id"]] = outcome.reason
        return {"probe_reasons": probe_reasons}

    if cid == "REG-T02-011-CONSENT-REVOCATION-AND-FAILED-UPDATE":
        registry = _new_registry(fixture)
        assert registry.register(_manifest_from_dict(pre["initial_bastet"])).registered is True
        assert registry.register(_manifest_from_dict(pre["initial_http"])).registered is True

        unsigned_res = registry.register(_manifest_from_dict(pre["failed_unsigned_update"]))
        denial_res = registry.register(_manifest_from_dict(pre["failed_read_denial_update"]))
        assert unsigned_res.registered is False
        assert denial_res.registered is False

        post_failed_granted = list(registry.granted_capabilities("bastet-collector"))
        post_failed_states = registry.capability_states("bastet-collector")

        registry.revoke_consent(pre["revoked_consent_event_id"])
        post_revocation_granted = list(registry.granted_capabilities("bastet-collector"))
        post_revocation_states = registry.capability_states("bastet-collector")
        post_revocation_http_granted = list(registry.granted_capabilities("generic-http-collector"))
        _assert_no_false_supported_capability(registry, "bastet-collector")

        reregister_res = registry.register(_manifest_from_dict(pre["initial_bastet"]))
        assert reregister_res.registered is False
        _assert_no_false_supported_capability(registry, "bastet-collector")

        return {
            "unsigned_update_reason": unsigned_res.reason,
            "read_denial_update_reason": denial_res.reason,
            "post_failed_update_bastet_granted": post_failed_granted,
            "post_failed_update_bastet_states": post_failed_states,
            "post_revocation_bastet_granted": post_revocation_granted,
            "post_revocation_bastet_states": post_revocation_states,
            "post_revocation_http_granted": post_revocation_http_granted,
            "reregister_after_revocation_reason": reregister_res.reason,
        }

    if cid == "REG-T02-012-DOCUMENT-ROUND-TRIP-AND-COLLECTION-BOUNDARY":
        registry = _new_registry(fixture)
        assert registry.register(_manifest_from_dict(pre["manifest"])).registered is True

        document = registry.to_document()
        problems = REG_MOD.validate_document(document)
        rebuilt = REG_MOD.load_document(copy.deepcopy(document))
        round_trip_equal = rebuilt.to_document() == document

        all_invalid_rejected = True
        for bad in pre["invalid_documents"]:
            if not REG_MOD.validate_document(bad["document"]):
                all_invalid_rejected = False
            try:
                REG_MOD.load_document(bad["document"])
                all_invalid_rejected = False
            except REG_MOD.CapabilityRegistrationError:
                pass

        return {
            "schema_version": document["schema_version"],
            "round_trip_equal": round_trip_equal,
            "validation_errors_count": len(problems),
            "invalid_documents_rejected": all_invalid_rejected,
        }

    raise AssertionError(f"Unhandled case_id: {cid}")


def _assert_observed_matches_recorded(
    cid: str,
    live_observed: dict[str, Any],
    recorded_observed: dict[str, Any],
) -> None:
    """Verify recorded observed_outcome matches live replay observations."""
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    recorded_payload = {
        key: value
        for key, value in recorded_observed.items()
        if key not in {"offline_verification", "live_pass"}
    }
    assert live_observed == recorded_payload, cid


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
    assert pre["collection"] == "user_data", cid
    assert failure_state["failed"] is True, cid
    assert failure_state["not_a_live_pass"] is True, cid

    with _offline_guard():
        live_observed = _replay_case_to_observed(FIXTURE, case)

    assert live_observed == expected, cid
    _assert_observed_matches_recorded(cid, live_observed, recorded_observed)


def test_positive_and_round_trip_cases_replay_cleanly() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["failed"] is False, cid
        assert failure_state["reason"] is None, cid
        assert failure_state["not_a_live_pass"] is True, cid

        with _offline_guard():
            live_observed = _replay_case_to_observed(FIXTURE, case)

        assert live_observed == expected, cid
        _assert_observed_matches_recorded(cid, live_observed, recorded_observed)


# ------------------------------------------------------------------ boundary & negative controls


@pytest.mark.parametrize(
    "bad_version",
    (
        None,
        200,
        ["2", "0", "0"],
        "",
        "   ",
        "unknown",
        " UNKNOWN ",
        "?",
        "None",
        "NULL",
        "v2.0.0",
        "2.0",
        "2.0.0.1",
        "2.0.0-alpha",
        "2.0.a",
        "-1.0.0",
        "1.-2.0",
        "1.0.-3",
    ),
)
def test_plugin_version_parse_rejects_malformed_and_non_strict_semver(
    bad_version: Any,
) -> None:
    assert REG_MOD.PluginVersion.parse(bad_version) is None


def test_plugin_version_parse_accepts_trimmed_non_negative_semver_boundaries() -> None:
    zero = REG_MOD.PluginVersion.parse("0.0.0")
    trimmed = REG_MOD.PluginVersion.parse("  2.10.3  ")
    assert zero == REG_MOD.PluginVersion(0, 0, 0)
    assert str(zero) == "0.0.0"
    assert trimmed == REG_MOD.PluginVersion(2, 10, 3)
    assert zero < trimmed
    assert (zero == "0.0.0") is False


@pytest.mark.parametrize(
    ("collector", "version", "expected_registered", "expected_reason"),
    (
        ("bastet-collector", "0.9.9", False, "version_incompatible"),
        ("bastet-collector", "1.0.0", True, None),
        ("bastet-collector", "99.99.99", True, None),
        ("generic-http-collector", "1.2.9", False, "version_incompatible"),
        ("generic-http-collector", "1.3.0", True, None),
        ("generic-http-collector", "1.9.9", True, None),
        ("generic-http-collector", "2.0.0", False, "version_incompatible"),
        ("generic-http-collector", "2.0.1", False, "version_incompatible"),
    ),
)
def test_approved_version_window_boundaries_inclusive_since_exclusive_until(
    collector: str,
    version: str,
    expected_registered: bool,
    expected_reason: str | None,
) -> None:
    approval = REG_MOD.APPROVED_COLLECTORS[collector]
    registry = _new_registry(FIXTURE)
    manifest = REG_MOD.CapabilityManifest(
        collector_name=collector,
        collector_version=version,
        platform="linux",
        capabilities=list(approval["capabilities"][:1]),
        consent_event_id="syn-consent-active-001",
        source_contract_version=REG_MOD.CONTRACT_VERSION_STR,
        permissions=list(approval["required_permissions"]),
        signed=True,
        signature_ref=f"synthetic-sig-{collector}-{version}",
        unverified=True,
    )
    with _offline_guard():
        outcome = registry.register(manifest)

    assert outcome.registered is expected_registered
    assert outcome.reason == expected_reason
    if not expected_registered:
        _assert_no_false_supported_capability(registry, collector)


def test_dict_input_and_non_manifest_errors_and_permission_sorting() -> None:
    by_id = _cases_by_id(FIXTURE)
    positive_manifest = copy.deepcopy(
        by_id["REG-T02-001-APPROVED-PASSIVE-REGISTRATION"]["input_preconditions"]["manifest"]
    )
    registry = _new_registry(FIXTURE)
    with _offline_guard():
        dict_outcome = registry.register(positive_manifest)
    assert dict_outcome.registered is True
    assert dict_outcome.granted == ("passive.cpu",)

    for bad_input in ("not-a-manifest", 123, ["passive.cpu"], None):
        with pytest.raises(
            REG_MOD.CapabilityRegistrationError,
            match="must be a CapabilityManifest",
        ):
            registry.register(bad_input)

    # Missing multiple required permissions reports sorted deterministic list.
    multi_perm_approved = {
        "synthetic-multi-perm-collector": {
            "since": "1.0.0",
            "until": None,
            "capabilities": ("passive.cpu",),
            "required_permissions": ("read:zeta", "read:alpha"),
        }
    }
    multi_reg = _new_registry(FIXTURE, approved=multi_perm_approved)
    multi_outcome = multi_reg.register(
        REG_MOD.CapabilityManifest(
            collector_name="synthetic-multi-perm-collector",
            collector_version="1.0.0",
            platform="linux",
            capabilities=["passive.cpu"],
            consent_event_id="syn-consent-active-001",
            source_contract_version=REG_MOD.CONTRACT_VERSION_STR,
            permissions=[],
            signed=True,
            signature_ref="synthetic-sig-multi-100",
            unverified=True,
        )
    )
    assert multi_outcome == REG_MOD.RegistrationOutcome(
        registered=False,
        reason="permission_denied:read:alpha,read:zeta",
        granted=(),
    )
    _assert_no_false_supported_capability(multi_reg, "synthetic-multi-perm-collector")


def test_malformed_documents_and_immutability_on_failed_register() -> None:
    malformed_docs: list[Any] = [
        "not-a-document",
        ["list-not-dict"],
        {"schema_version": "0.9.9", "consent_states": {}, "registrations": []},
        {"schema_version": "1.0.0", "consent_states": [], "registrations": []},
        {"schema_version": "1.0.0", "consent_states": {}, "registrations": {}},
        {"schema_version": "1.0.0", "consent_states": {}, "registrations": ["not-an-entry"]},
        {
            "schema_version": "1.0.0",
            "consent_states": {},
            "registrations": [
                {
                    "collector_name": "bastet-collector",
                    "collector_version": "",
                    "granted": ["passive.cpu"],
                    "consent_event_id": "syn-consent-active-001",
                }
            ],
        },
        {
            "schema_version": "1.0.0",
            "consent_states": {},
            "registrations": [
                {
                    "collector_name": "bastet-collector",
                    "collector_version": "2.0.0",
                    "granted": [123],
                    "consent_event_id": "syn-consent-active-001",
                }
            ],
        },
    ]
    for bad_doc in malformed_docs:
        assert REG_MOD.validate_document(bad_doc)
        with pytest.raises(REG_MOD.CapabilityRegistrationError):
            REG_MOD.load_document(bad_doc)

    # Failed registrations never mutate existing registrations or document snapshot.
    by_id = _cases_by_id(FIXTURE)
    valid_manifest = copy.deepcopy(
        by_id["REG-T02-001-APPROVED-PASSIVE-REGISTRATION"]["input_preconditions"]["manifest"]
    )
    manifest_snapshot = copy.deepcopy(valid_manifest)
    registry = _new_registry(FIXTURE)
    assert registry.register(valid_manifest).registered is True
    assert valid_manifest == manifest_snapshot

    doc_before = registry.to_document()
    for failing_case_id in (
        "REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY",
        "REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY",
    ):
        failing_manifest = _manifest_from_dict(
            by_id[failing_case_id]["input_preconditions"]["manifest"]
        )
        assert registry.register(failing_manifest).registered is False

    assert registry.to_document() == doc_before


def test_negative_controls_catch_weakened_registration_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)

    # 1. Weakening required_permissions must break REG-T02-004 read denial.
    case_004 = by_id["REG-T02-004-READ-DENIAL-NO-FALSE-CAPABILITY"]
    weakened_approved = copy.deepcopy(REG_MOD.APPROVED_COLLECTORS)
    weakened_approved["bastet-collector"]["required_permissions"] = ()
    weak_reg = _new_registry(FIXTURE, approved=weakened_approved)
    outcome_004 = weak_reg.register(
        _manifest_from_dict(case_004["input_preconditions"]["manifest"])
    )
    assert outcome_004.registered is not case_004["expected_outcome"]["registered"]

    # 2. Flipping signed=False -> True breaks REG-T02-005 unsigned refusal.
    case_005 = by_id["REG-T02-005-UNSIGNED-DESCRIPTOR-NO-FALSE-CAPABILITY"]
    tampered_005 = copy.deepcopy(case_005["input_preconditions"]["manifest"])
    tampered_005["signed"] = True
    tampered_005["signature_ref"] = "synthetic-tampered-sig"
    outcome_005 = _new_registry(FIXTURE).register(_manifest_from_dict(tampered_005))
    assert outcome_005.registered is not case_005["expected_outcome"]["registered"]

    # 3. Stripping workload capability from mixed manifest flips REG-T02-007.
    case_007 = by_id["REG-T02-007-WORKLOAD-BY-IMPLICATION-REFUSED"]
    mixed = copy.deepcopy(case_007["input_preconditions"]["probes"][1]["manifest"])
    mixed["capabilities"] = ["passive.cpu"]
    outcome_007 = _new_registry(FIXTURE).register(_manifest_from_dict(mixed))
    assert outcome_007.registered is True
    assert outcome_007.registered is not case_007["expected_outcome"]["probe_results"][1]["registered"]

    # 4. Guessing a fallback version when PluginVersion.parse fails breaks REG-T02-009.
    case_009 = by_id["REG-T02-009-UNKNOWN-VERSION-AND-MALFORMED-MANIFEST"]
    orig_parse = REG_MOD.PluginVersion.parse
    REG_MOD.PluginVersion.parse = classmethod(  # type: ignore[method-assign]
        lambda cls, value: orig_parse(value) or cls(2, 0, 0)
    )
    try:
        guessed_outcome = _new_registry(FIXTURE).register(
            REG_MOD.CapabilityManifest(
                collector_name="bastet-collector",
                collector_version=case_009["input_preconditions"]["unknown_version_tokens"][0],
                platform="darwin",
                capabilities=["passive.cpu"],
                consent_event_id="syn-consent-active-001",
                source_contract_version=REG_MOD.CONTRACT_VERSION_STR,
                permissions=["read:passive"],
                signed=True,
                signature_ref="synthetic-sig-bastet-unknown",
                unverified=True,
            )
        )
        assert guessed_outcome.registered is True
        assert guessed_outcome.reason != case_009["expected_outcome"]["unknown_version_reason"]
    finally:
        REG_MOD.PluginVersion.parse = orig_parse  # type: ignore[method-assign]

    # 5. Treating exclusive until as inclusive breaks REG-T02-003.
    case_003 = by_id["REG-T02-003-VERSION-WINDOW-BOUNDARY-EDGES"]
    widened_approved = copy.deepcopy(REG_MOD.APPROVED_COLLECTORS)
    widened_approved["generic-http-collector"]["until"] = "2.0.1"
    widened_reg = _new_registry(FIXTURE, approved=widened_approved)
    until_probe = _manifest_from_dict(case_003["input_preconditions"]["probes"][1]["manifest"])
    until_outcome = widened_reg.register(until_probe)
    assert until_outcome.registered is True
    assert (
        until_outcome.registered
        is not case_003["expected_outcome"]["probe_results"][1]["registered"]
    )
