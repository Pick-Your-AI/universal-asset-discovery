"""Offline negative & boundary contract replay tests for UAD-E03-WP06-T02-ST01 (#333).

Replays every negative and boundary case (plus positive parity checks) in
``tests/fixtures/planning/e03/software-detection.json`` against the real
software capability detection contract module
(``packages/uad_software_capability_detection/software_capability_detection.py``)
and parent T02 contract suite
(``tests/contracts/test_e03_wp06_t02_software_detection.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp06_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording and replay of ``preconditions``, ``input``,
  ``expected``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True`` and ``live_pass=False`` (never a live pass).
- Exercises duplicate entries, side-by-side versions, absent API, private user
  path redaction and document guards, unsupported platforms, denied/inaccessible
  source permissions, unauthorized sources/aliases, and malformed inputs.
- Confirms PostgreSQL three-collection separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``), preserved source payload
  lineage, explicit unverified fields, and separate compute opt-in.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "software-detection.json"
MODULE_PATH = (
    ROOT / "packages" / "uad_software_capability_detection" / "software_capability_detection.py"
)
PARENT_T01_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_software_capability_detection"
    / "tests"
    / "test_software_capability_detection.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e03_wp06_t02_software_detection.py"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "software-detection.md"
POINTER_README_PATH = (
    ROOT / "packages" / "agent-runtime" / "software-capability-detection" / "README.md"
)
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP06-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp06_t02_st01_"
SD_MODULE_KEY = f"{MODULE_KEY_PREFIX}software_capability_detection"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_software_detection"

T01_CASE_IDS = (
    "sd-01-basic-package",
    "sd-02-duplicate-entries",
    "sd-03-side-by-side-versions",
    "sd-04-absent-api",
    "sd-05-private-user-paths-redacted",
    "sd-06-unauthorized-source",
    "sd-07-inaccessible-source-not-removal",
    "sd-08-alias-resolves-to-canonical",
)

POSITIVE_ACCEPTANCE_CASE_IDS = (
    "E03-WP06-SD-001-BASIC-PACKAGE",
    "E03-WP06-SD-002-DUPLICATE-ENTRIES-COLLAPSE",
    "E03-WP06-SD-003-SIDE-BY-SIDE-VERSIONS",
    "E03-WP06-SD-004-SAME-VERSION-DUAL-PUBLIC-ROOTS",
)

NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS = (
    "E03-WP06-SD-005-ABSENT-API-EMPTY-RESULT",
    "E03-WP06-SD-006-PRIVATE-USER-PATHS-REDACTED",
    "E03-WP06-SD-007-UNAUTHORIZED-SOURCE-REFUSED",
    "E03-WP06-SD-008-INACCESSIBLE-SOURCE-NOT-REMOVAL",
    "E03-WP06-SD-009-ALIAS-RESOLVES-TO-CANONICAL",
)

BOUNDARY_CASE_IDS = (
    "E03-WP06-SD-BND-001-PRIVATE-PATH-PREFIXES-AND-DOC-GUARD",
    "E03-WP06-SD-BND-002-PLATFORM-ISOLATION-AND-UNSUPPORTED-PLATFORM",
    "E03-WP06-SD-BND-003-DENIED-PERMISSION-AND-UNAUTHORIZED-ALIAS",
    "E03-WP06-SD-BND-004-MALFORMED-INPUTS-AND-DOCUMENT-FAIL-CLOSED",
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
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo Python module under a unique sys.modules key before exec_module."""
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


SD_MOD = _load_module(SD_MODULE_KEY, MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()
CORE_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["cases"]
}
NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASES: list[dict[str, Any]] = [
    case
    for case in FIXTURE["acceptance_cases"]
    if case["kind"] in ("negative", "boundary")
]
BOUNDARY_CASES: list[dict[str, Any]] = list(FIXTURE["boundary_cases"])


def _offline_guard() -> Any:
    """Block socket connections and subprocess launches during offline replay."""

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


def _build_detector(
    occurrences: list[dict[str, Any]],
    *,
    aliases: dict[str, str] | None = None,
    inaccessible_sources: list[str] | None = None,
) -> Any:
    detector = SD_MOD.SoftwareCapabilityDetector()
    for alias, canonical in (aliases or {}).items():
        detector.add_alias(alias, canonical)
    for entry in occurrences:
        detector.ingest(SD_MOD.Occurrence(**entry))
    for namespace in inaccessible_sources or []:
        detector.mark_source_inaccessible(namespace)
    return detector


def _resolve_occurrences(case: dict[str, Any]) -> list[dict[str, Any]]:
    inp = case["input"]
    if "occurrences_ref" in inp:
        return copy.deepcopy(CORE_CASES_BY_ID[inp["occurrences_ref"]]["occurrences"])
    return copy.deepcopy(inp["occurrences"])


def _replay_acceptance_case(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Replay one acceptance case offline and return (observed_outcome, extra_evidence)."""
    pre = case["preconditions"]
    inp = copy.deepcopy(case["input"])
    occurrences = _resolve_occurrences(case)

    with _offline_guard():
        if case["failure_state"]["rejected"]:
            try:
                _build_detector(
                    occurrences,
                    aliases=pre["aliases"],
                    inaccessible_sources=pre["inaccessible_sources"],
                )
            except SD_MOD.SoftwareDetectionError as exc:
                observed = {
                    "live_pass": False,
                    "observed_via": "offline_contract_replay",
                    "rejected": True,
                    "error": str(exc),
                }
                return observed, {"detector": None, "result": None}
            raise AssertionError(f"Expected SoftwareDetectionError for {case['case_id']}")

        detector = _build_detector(
            occurrences,
            aliases=pre["aliases"],
            inaccessible_sources=pre["inaccessible_sources"],
        )
        result = detector.detect(inp["query"]["package"], inp["query"]["platform"])
        doc = detector.to_document()
        doc_problems = SD_MOD.validate_document(doc)

        observed: dict[str, Any] = {
            "live_pass": False,
            "observed_via": "offline_contract_replay",
            "installed_versions": list(result.installed_versions),
            "occurrence_count": result.occurrence_count,
        }
        exp = case["expected"]
        if "side_by_side" in exp:
            observed["side_by_side"] = [list(pair) for pair in result.side_by_side]
        if "source_namespaces" in exp:
            observed["source_namespaces"] = list(result.source_namespaces)
        if "sources_inaccessible" in exp:
            observed["sources_inaccessible"] = list(result.sources_inaccessible)
        if "source_status" in exp:
            statuses = detector.source_status()
            inaccessible_statuses = {statuses[ns] for ns in result.sources_inaccessible}
            assert len(inaccessible_statuses) == 1
            observed["source_status"] = next(iter(inaccessible_statuses))
        if "no_private_path_in_document" in exp:
            serialized = json.dumps(doc, sort_keys=True)
            has_private = any(
                SD_MOD.is_private_user_path(val)
                for val in _walk_keys_and_strings(doc)[1]
            )
            observed["no_private_path_in_document"] = (
                not has_private and doc_problems == [] and "/Users/" not in serialized
            )
        return observed, {"detector": detector, "result": result, "document": doc}


# ------------------------------------------------------------------ layout & module keys


def test_unique_sys_modules_registration_and_no_forbidden_init_files() -> None:
    """Register unique uad_e03_wp06_t02_st01_* keys pre-exec and forbid __init__.py."""
    keys = (SD_MODULE_KEY, PARENT_T02_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX), key
        assert key in sys.modules, key

    assert sys.modules[SD_MODULE_KEY] is SD_MOD
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.sd is not SD_MOD
    assert Path(SD_MOD.__file__).resolve() == MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_PATH.resolve()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "packages" / "agent-runtime" / "software-capability-detection",
    ):
        assert not (directory / "__init__.py").exists(), directory

    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_PATH,
        DOC_PATH,
        POINTER_README_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for symbol in (
        "AUTHORIZED_SOURCES",
        "CONTRACT_VERSION_STR",
        "DetectionResult",
        "Occurrence",
        "PRIVATE_PATH_PREFIXES",
        "SoftwareCapabilityDetector",
        "SoftwareDetectionError",
        "StoredOccurrence",
        "is_private_user_path",
        "load_document",
        "validate_document",
    ):
        assert hasattr(SD_MOD, symbol), symbol


def test_supporting_docs_and_work_item_alignment() -> None:
    """Work-item prompt, planning doc, pointer README, and three-collections doc align."""
    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for token in (
        "UAD-E03-WP06-T02-ST01",
        "unsupported platforms or permissions, not a live pass",
        "duplicate entries, side-by-side versions and absent API without listing private user paths",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "tests/fixtures/planning/e03/software-detection.json",
    ):
        assert token in prompt_text, token

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    readme_text = POINTER_README_PATH.read_text(encoding="utf-8")
    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/planning/e03/software-detection.json" in doc_text
    assert "tests/fixtures/planning/e03/software-detection.json" in readme_text
    for case_id in T01_CASE_IDS:
        assert case_id in doc_text, case_id
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text, schema
    assert "never destroy raw evidence" in collections_text


# ------------------------------------------------------------------ fixture & separation


def test_fixture_metadata_synthetic_only_non_live_and_hygiene() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and zero secrets/telemetry."""
    assert FIXTURE["fixture_id"] == "software-detection.v1"
    assert FIXTURE["schema_version"] == SD_MOD.CONTRACT_VERSION_STR == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E03-WP06-T02"
    assert FIXTURE["issue"] == 303
    assert FIXTURE["parent"] == {"id": "UAD-E03-WP06", "issue": 100}
    assert FIXTURE["subtask"] == {"id": "UAD-E03-WP06-T02-ST01", "issue": 333}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_device_or_user_telemetry"] is False
    assert FIXTURE["contains_credentials"] is False
    assert FIXTURE["live_operations"] is False

    pre = FIXTURE["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["passive_discovery_only"] is True
    assert pre["compute_participation_requires_separate_opt_in"] is True
    assert tuple(pre["authorized_sources"]) == SD_MOD.AUTHORIZED_SOURCES
    assert tuple(pre["private_path_prefixes"]) == SD_MOD.PRIVATE_PATH_PREFIXES

    arch = FIXTURE["architectural_constraints"]
    assert arch["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_specific_records_collection"] == "user_data"
    assert arch["preserve_source_payload_lineage"] is True
    assert arch["keep_unverified_fields_explicit"] is True
    assert arch["separate_compute_opt_in_required"] is True

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern

    keys, strings = _walk_keys_and_strings(FIXTURE)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        assert not UNDASHED_HEX_RE.search(text), text


def test_case_inventory_and_separate_input_expected_failure_observed() -> None:
    """All cases separate preconditions/input, expected, failure_state, and observed_outcome."""
    assert tuple(c["case_id"] for c in FIXTURE["cases"]) == T01_CASE_IDS
    assert {
        c["case_id"] for c in FIXTURE["acceptance_cases"] if c["kind"] == "positive"
    } == set(POSITIVE_ACCEPTANCE_CASE_IDS)
    assert {
        c["case_id"] for c in NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASES
    } == set(NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASE_IDS)
    assert [c["case_id"] for c in BOUNDARY_CASES] == list(BOUNDARY_CASE_IDS)

    for case in [*FIXTURE["acceptance_cases"], *BOUNDARY_CASES]:
        cid = case["case_id"]
        pre = case["preconditions"]
        inp = case["input"]
        exp = case["expected"]
        failure_state = case["failure_state"]
        obs = case["observed_outcome"]

        assert isinstance(pre, dict) and isinstance(inp, dict), cid
        assert isinstance(exp, dict) and isinstance(failure_state, dict) and isinstance(obs, dict), cid
        assert exp is not obs, cid
        assert "observed_via" not in exp, cid
        assert "rejected" in failure_state, cid
        assert pre["offline_replay_only"] is True, cid
        assert pre["live_operations_allowed"] is False, cid

        synthetic_only = bool(FIXTURE["synthetic_only"] and pre["offline_replay_only"])
        live_pass = bool(
            pre["live_operations_allowed"] is True and obs.get("live_pass") is True
        )
        assert synthetic_only is True, cid
        assert live_pass is False, cid
        assert obs["live_pass"] is False, cid
        assert obs["observed_via"] == "offline_contract_replay", cid


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_ACCEPTANCE_CASES],
)
def test_replay_negative_and_boundary_acceptance_cases_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    """Replay every negative/boundary acceptance case offline against real detector."""
    cid = case["case_id"]
    input_snapshot = copy.deepcopy(case["input"])
    expected = case["expected"]
    observed = case["observed_outcome"]
    failure_state = case["failure_state"]

    replayed, _ = _replay_acceptance_case(case)

    assert case["input"] == input_snapshot, cid
    assert replayed["live_pass"] is False, cid
    assert replayed["observed_via"] == "offline_contract_replay", cid
    assert replayed == observed, cid

    for key, exp_val in expected.items():
        assert replayed[key] == exp_val, f"{cid}: expected[{key!r}] mismatch"
        assert observed[key] == exp_val, f"{cid}: observed[{key!r}] mismatch"

    if case["kind"] == "negative":
        assert failure_state["rejected"] is True, cid
        assert replayed["rejected"] is True, cid
        assert replayed["error"] == failure_state["error"], cid
    else:
        assert failure_state["rejected"] is False, cid
        assert failure_state["error"] is None, cid


@pytest.mark.parametrize(
    "case",
    BOUNDARY_CASES,
    ids=[case["case_id"] for case in BOUNDARY_CASES],
)
def test_replay_boundary_cases_expected_vs_observed(case: dict[str, Any]) -> None:
    """Replay every T02 boundary_cases entry offline and compare expected vs observed."""
    cid = case["case_id"]
    pre = case["preconditions"]
    inp = copy.deepcopy(case["input"])
    expected = case["expected"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    with _offline_guard():
        if cid == "E03-WP06-SD-BND-001-PRIVATE-PATH-PREFIXES-AND-DOC-GUARD":
            assert tuple(pre["private_path_prefixes"]) == SD_MOD.PRIVATE_PATH_PREFIXES
            detector = SD_MOD.SoftwareCapabilityDetector()
            redacted_roots: list[Any] = []
            for idx, private_root in enumerate(inp["private_paths"]):
                assert SD_MOD.is_private_user_path(private_root) is True
                stored = detector.ingest(
                    SD_MOD.Occurrence(
                        package="synthetic-private-test",
                        version=f"1.0.{idx}",
                        platform="darwin",
                        source_namespace="synthetic-app-inventory",
                        install_root=private_root,
                        architecture="amd64",
                    )
                )
                redacted_roots.append(stored.install_root)

            preserved_public: list[bool] = []
            for idx, public_root in enumerate(inp["public_paths"]):
                assert SD_MOD.is_private_user_path(public_root) is False
                stored = detector.ingest(
                    SD_MOD.Occurrence(
                        package="synthetic-public-test",
                        version=f"2.0.{idx}",
                        platform="darwin",
                        source_namespace="synthetic-package-query",
                        install_root=public_root,
                        architecture="amd64",
                    )
                )
                preserved_public.append(stored.install_root == public_root)

            doc = detector.to_document()
            assert SD_MOD.validate_document(doc) == []
            serialized = json.dumps(doc, sort_keys=True)
            for private_root in inp["private_paths"]:
                assert private_root not in serialized

            tampered = copy.deepcopy(doc)
            tampered["occurrences"][0]["install_root"] = inp["private_paths"][0]
            problems = SD_MOD.validate_document(tampered)
            assert any(
                failure_state["document_validation_error_substring"] in p for p in problems
            )

            replayed_observed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "all_private_redacted_to": None if all(r is None for r in redacted_roots) else redacted_roots,
                "public_paths_preserved": all(preserved_public),
                "unredacted_document_rejected": bool(problems),
            }
            assert replayed_observed == observed
            assert expected["all_private_redacted_to"] is None
            assert expected["public_paths_preserved"] is replayed_observed["public_paths_preserved"]
            assert expected["unredacted_document_rejected"] is replayed_observed["unredacted_document_rejected"]
            assert expected["live_pass"] is False

        elif cid == "E03-WP06-SD-BND-002-PLATFORM-ISOLATION-AND-UNSUPPORTED-PLATFORM":
            detector = SD_MOD.SoftwareCapabilityDetector()
            detector.ingest(SD_MOD.Occurrence(**inp["ingested_occurrence"]))
            unsupported_res = detector.detect(
                inp["ingested_occurrence"]["package"], inp["query_unsupported_platform"]
            )
            other_res = detector.detect(
                inp["ingested_occurrence"]["package"], inp["query_other_platform"]
            )
            darwin_res = detector.detect(inp["ingested_occurrence"]["package"], "darwin")

            replayed_observed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "unsupported_platform_installed_versions": list(unsupported_res.installed_versions),
                "unsupported_platform_occurrence_count": unsupported_res.occurrence_count,
                "other_platform_installed_versions": list(other_res.installed_versions),
                "darwin_installed_versions": list(darwin_res.installed_versions),
                "compute_participation_allowed": bool(
                    pre["compute_opt_in_granted"] and pre["live_operations_allowed"]
                ),
            }
            assert replayed_observed == observed
            assert unsupported_res.side_by_side == ()
            assert unsupported_res.source_namespaces == ()
            assert failure_state["rejected"] is False
            assert failure_state["reason"] == "unsupported_or_unobserved_platform"
            for key in (
                "unsupported_platform_installed_versions",
                "unsupported_platform_occurrence_count",
                "other_platform_installed_versions",
                "darwin_installed_versions",
                "compute_participation_allowed",
            ):
                assert replayed_observed[key] == expected[key], key
            assert expected["live_pass"] is False

        elif cid == "E03-WP06-SD-BND-003-DENIED-PERMISSION-AND-UNAUTHORIZED-ALIAS":
            detector = SD_MOD.SoftwareCapabilityDetector()

            unauthorized_src_err = ""
            try:
                detector.ingest(
                    SD_MOD.Occurrence(
                        package="synthetic-viewer",
                        version="1.0.0",
                        platform="darwin",
                        source_namespace=inp["unauthorized_source"],
                        install_root="/opt/synthetic",
                    )
                )
            except SD_MOD.SoftwareDetectionError as exc:
                unauthorized_src_err = str(exc)

            alias_spec = inp["unauthorized_alias"]
            unauthorized_alias_err = ""
            try:
                detector.add_alias(alias_spec["alias"], alias_spec["canonical"])
            except SD_MOD.SoftwareDetectionError as exc:
                unauthorized_alias_err = str(exc)

            denied_ns = inp["denied_permission_source"]
            detector.ingest(
                SD_MOD.Occurrence(
                    package="synthetic-viewer",
                    version="1.0.0",
                    platform="linux",
                    source_namespace=denied_ns,
                    install_root="/opt/synthetic",
                )
            )
            detector.mark_source_inaccessible(denied_ns)
            denied_status = detector.source_status()[denied_ns]
            res = detector.detect("synthetic-viewer", "linux")

            replayed_observed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "unauthorized_source_rejected": unauthorized_src_err == expected["unauthorized_source_error"],
                "unauthorized_alias_rejected": expected["unauthorized_alias_error"] in unauthorized_alias_err,
                "denied_source_status": denied_status,
                "compute_participation_allowed": bool(
                    pre["compute_opt_in_granted"] and pre["live_operations_allowed"]
                ),
            }
            assert replayed_observed == observed
            assert failure_state["rejected"] is True
            assert unauthorized_src_err == failure_state["error"]
            assert res.installed_versions == ("1.0.0",)
            assert res.sources_inaccessible == (denied_ns,)
            assert expected["live_pass"] is False
            assert expected["compute_participation_allowed"] is False

        elif cid == "E03-WP06-SD-BND-004-MALFORMED-INPUTS-AND-DOCUMENT-FAIL-CLOSED":
            detector = SD_MOD.SoftwareCapabilityDetector()

            empty_pkg_err = ""
            try:
                detector.ingest(inp["empty_package_occurrence"])
            except SD_MOD.SoftwareDetectionError as exc:
                empty_pkg_err = str(exc)

            non_str_root_err = ""
            try:
                detector.ingest(inp["non_string_root_occurrence"])
            except SD_MOD.SoftwareDetectionError as exc:
                non_str_root_err = str(exc)

            detector.ingest(
                SD_MOD.Occurrence(
                    package="synthetic-viewer",
                    version="1.0.0",
                    platform="darwin",
                    source_namespace="synthetic-package-query",
                    install_root="/opt/synthetic",
                    architecture="arm64",
                )
            )
            doc = detector.to_document()
            rebuilt = SD_MOD.load_document(copy.deepcopy(doc))
            round_trip_ok = rebuilt.to_document() == doc

            bad_doc = copy.deepcopy(doc)
            bad_doc["schema_version"] = inp["bad_schema_version"]
            bad_doc_rejected = False
            try:
                SD_MOD.load_document(bad_doc)
            except SD_MOD.SoftwareDetectionError:
                bad_doc_rejected = True

            replayed_observed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "empty_package_rejected": empty_pkg_err == failure_state["error"],
                "non_string_root_rejected": "install_root must be a string or null" in non_str_root_err,
                "bad_document_rejected": bad_doc_rejected,
                "valid_round_trip_lossless": round_trip_ok,
            }
            assert replayed_observed == observed
            assert failure_state["rejected"] is True
            assert expected["empty_package_rejected"] is replayed_observed["empty_package_rejected"]
            assert expected["non_string_root_rejected"] is replayed_observed["non_string_root_rejected"]
            assert expected["bad_document_rejected"] is replayed_observed["bad_document_rejected"]
            assert expected["valid_round_trip_lossless"] is replayed_observed["valid_round_trip_lossless"]
            assert expected["live_pass"] is False

        else:
            pytest.fail(f"Unhandled boundary case: {cid}")


# ------------------------------------------------------------------ positive parity & edge cases


def test_positive_acceptance_cases_and_t01_duplicate_side_by_side_parity() -> None:
    """Positive acceptance cases and duplicate/side-by-side cases replay cleanly offline."""
    for case in FIXTURE["acceptance_cases"]:
        if case["kind"] != "positive":
            continue
        replayed, _ = _replay_acceptance_case(case)
        assert replayed == case["observed_outcome"], case["case_id"]
        for key, exp_val in case["expected"].items():
            assert replayed[key] == exp_val, f"{case['case_id']}: {key}"

    # Duplicate entries collapse installed_versions while keeping raw occurrence_count.
    dup_detector = _build_detector(CORE_CASES_BY_ID["sd-02-duplicate-entries"]["occurrences"])
    dup_res = dup_detector.detect("synthetic-viewer", "darwin")
    assert dup_res.installed_versions == ("1.0.0",)
    assert dup_res.side_by_side == ()
    assert dup_res.occurrence_count == 3

    # Side-by-side versions report distinct (version, public_root) pairs sorted.
    sbs_detector = _build_detector(CORE_CASES_BY_ID["sd-03-side-by-side-versions"]["occurrences"])
    sbs_res = sbs_detector.detect("synthetic-runtime", "darwin")
    assert sbs_res.installed_versions == ("1.0.0", "2.0.0")
    assert sbs_res.side_by_side == (("1.0.0", "/opt/synthetic"), ("2.0.0", "/opt/synthetic-2"))
    assert sbs_res.occurrence_count == 2


def test_private_user_paths_never_listed_across_detection_and_serialization() -> None:
    """All private user path prefixes redact to None without exposing private paths."""
    synthetic_private_roots = (
        "/Users/example-alice/Applications/synthetic-viewer",
        "/home/example-bob/.local/bin/synthetic-viewer",
        "~/Applications/synthetic-viewer",
        "/private/var/folders/synthetic/viewer",
        "C:\\Users\\example-carol\\AppData\\Local\\synthetic-viewer",
        "\\Users\\example-dave\\synthetic-viewer",
    )
    detector = SD_MOD.SoftwareCapabilityDetector()
    for idx, private_root in enumerate(synthetic_private_roots):
        assert SD_MOD.is_private_user_path(private_root) is True
        stored = detector.ingest(
            SD_MOD.Occurrence(
                package="synthetic-viewer",
                version=f"1.{idx}.0",
                platform="darwin",
                source_namespace="synthetic-app-inventory",
                install_root=private_root,
                architecture="arm64",
            )
        )
        assert stored.install_root is None

    # Adding a public root yields side-by-side entries with private roots redacted to None.
    detector.ingest(
        SD_MOD.Occurrence(
            package="synthetic-viewer",
            version="9.0.0",
            platform="darwin",
            source_namespace="synthetic-package-query",
            install_root="/opt/synthetic-public",
            architecture="arm64",
        )
    )
    res = detector.detect("synthetic-viewer", "darwin")
    assert res.occurrence_count == len(synthetic_private_roots) + 1
    assert ("9.0.0", "/opt/synthetic-public") in res.side_by_side
    for idx in range(len(synthetic_private_roots)):
        assert (f"1.{idx}.0", None) in res.side_by_side

    doc = detector.to_document()
    assert SD_MOD.validate_document(doc) == []
    serialized = json.dumps(doc, sort_keys=True)
    for token in (
        "example-alice",
        "example-bob",
        "example-carol",
        "example-dave",
        "~/Applications",
        "/private/var",
    ):
        assert token not in serialized

    assert SD_MOD.is_private_user_path(None) is False
    assert SD_MOD.is_private_user_path(123) is False
    assert SD_MOD.is_private_user_path("/opt/synthetic-public") is False


def test_absent_api_unsupported_platforms_and_inaccessible_source_isolation() -> None:
    """Absent API, unsupported platforms, and inaccessible sources never infer removal."""
    detector = SD_MOD.SoftwareCapabilityDetector()
    detector.ingest(
        SD_MOD.Occurrence(
            package="synthetic-viewer",
            version="1.2.0",
            platform="linux",
            source_namespace="synthetic-package-query",
            install_root="/opt/synthetic",
        )
    )
    detector.ingest(
        SD_MOD.Occurrence(
            package="synthetic-other",
            version="2.0.0",
            platform="windows",
            source_namespace="synthetic-sysinfo",
            install_root="/opt/synthetic-win",
        )
    )
    detector.mark_source_inaccessible("synthetic-sysinfo")

    # Absent package returns empty result without raising or marking unrelated inaccessible sources.
    absent = detector.detect("synthetic-nonexistent", "linux")
    assert absent == SD_MOD.DetectionResult(
        package="synthetic-nonexistent",
        platform="linux",
        installed_versions=(),
        side_by_side=(),
        occurrence_count=0,
        source_namespaces=(),
        sources_inaccessible=(),
    )

    # Unsupported platform returns empty result and never implies removal.
    for unsupported_platform in ("plan9-synthetic", "synthetic-rtos", "solaris-synthetic"):
        res_unsup = detector.detect("synthetic-viewer", unsupported_platform)
        assert res_unsup.installed_versions == ()
        assert res_unsup.side_by_side == ()
        assert res_unsup.occurrence_count == 0
        assert res_unsup.sources_inaccessible == ()

    # Accessible package on linux does not report windows-only inaccessible source.
    linux_res = detector.detect("synthetic-viewer", "linux")
    assert linux_res.installed_versions == ("1.2.0",)
    assert linux_res.sources_inaccessible == ()

    # Package from inaccessible source retains its occurrences and reports inaccessible status.
    win_res = detector.detect("synthetic-other", "windows")
    assert win_res.installed_versions == ("2.0.0",)
    assert win_res.sources_inaccessible == ("synthetic-sysinfo",)
    assert detector.source_status() == {
        "synthetic-app-inventory": "accessible",
        "synthetic-package-query": "accessible",
        "synthetic-sysinfo": "inaccessible",
    }

    # Wildcard platform=None aggregates across platforms and preserves inaccessible attribution.
    wildcard_res = detector.detect("synthetic-other", None)
    assert wildcard_res.platform is None
    assert wildcard_res.installed_versions == ("2.0.0",)
    assert wildcard_res.sources_inaccessible == ("synthetic-sysinfo",)


def test_malformed_occurrences_aliases_and_documents_fail_closed() -> None:
    """All malformed inputs, unauthorized sources/aliases, and bad documents fail closed."""
    detector = SD_MOD.SoftwareCapabilityDetector()

    # Empty required string fields fail closed without mutating stored occurrences.
    for field in ("package", "version", "platform", "source_namespace"):
        payload = {
            "package": "synthetic-viewer",
            "version": "1.0.0",
            "platform": "darwin",
            "source_namespace": "synthetic-package-query",
            "install_root": None,
        }
        payload[field] = ""
        with pytest.raises(SD_MOD.SoftwareDetectionError, match=f"occurrence {field} must be"):
            detector.ingest(payload)
    assert detector.occurrences() == ()

    # Non-Occurrence / non-dict and non-string install_root fail closed.
    with pytest.raises(SD_MOD.SoftwareDetectionError, match="must be an Occurrence"):
        detector.ingest(42)
    with pytest.raises(SD_MOD.SoftwareDetectionError, match="install_root must be a string or null"):
        detector.ingest(
            {
                "package": "synthetic-viewer",
                "version": "1.0.0",
                "platform": "darwin",
                "source_namespace": "synthetic-package-query",
                "install_root": ["not", "a", "str"],
            }
        )

    # Alias validation rejects empty values and unauthorized canonical targets.
    with pytest.raises(SD_MOD.SoftwareDetectionError, match="alias and canonical must be non-empty"):
        detector.add_alias("alias-only", "")
    with pytest.raises(SD_MOD.SoftwareDetectionError, match="is not an authorized source"):
        detector.add_alias("rogue-alias", "rogue-scanner")

    # Malformed documents fail validate_document and load_document without partial state.
    assert SD_MOD.validate_document("not-a-dict") == ["document must be an object"]
    bad_doc = {
        "schema_version": "9.9.9",
        "occurrences": [
            "not-an-object",
            {
                "package": "",
                "version": "1.0.0",
                "platform": "darwin",
                "source_namespace": "synthetic-package-query",
                "install_root": "/Users/example-alice/bad",
            },
        ],
        "inaccessible_sources": "not-a-list",
        "aliases": [],
    }
    problems = SD_MOD.validate_document(bad_doc)
    assert any("schema_version must be" in p for p in problems)
    assert any("occurrences[0] must be an object" in p for p in problems)
    assert any("occurrences[1].package must be a non-empty string" in p for p in problems)
    assert any("occurrences[1].install_root is a private user path" in p for p in problems)
    assert any("inaccessible_sources must be an array" in p for p in problems)
    assert any("aliases must be an object" in p for p in problems)
    with pytest.raises(SD_MOD.SoftwareDetectionError):
        SD_MOD.load_document(bad_doc)

    # Custom authorized_sources overrides default allowlist cleanly.
    custom = SD_MOD.SoftwareCapabilityDetector(authorized_sources=("synthetic-custom-only",))
    with pytest.raises(SD_MOD.SoftwareDetectionError, match="unauthorized_source:synthetic-package-query"):
        custom.ingest(
            SD_MOD.Occurrence(
                package="synthetic-viewer",
                version="1.0.0",
                platform="linux",
                source_namespace="synthetic-package-query",
            )
        )
    custom.add_alias("custom-alias", "synthetic-custom-only")
    custom.ingest(
        SD_MOD.Occurrence(
            package="synthetic-viewer",
            version="1.0.0",
            platform="linux",
            source_namespace="custom-alias",
            install_root="/opt/custom",
        )
    )
    custom.mark_source_inaccessible("synthetic-custom-only")
    round_tripped = SD_MOD.load_document(copy.deepcopy(custom.to_document()))
    assert round_tripped.to_document() == custom.to_document()
    assert round_tripped.detect("synthetic-viewer", "linux").sources_inaccessible == (
        "synthetic-custom-only",
    )
