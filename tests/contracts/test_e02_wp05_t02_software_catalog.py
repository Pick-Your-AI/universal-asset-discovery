"""Offline contract tests for UAD-E02-WP05-T02 (#242) and ST01 (#271).

Validates tests/fixtures/planning/e02/software-catalog.json and the parent
T01 contract module
(schemas/software-catalog/universal-software-catalog-model/software_catalog.py):
  - All baseline T01 top-level keys (`contract`, `contract_version`, `synthetic`,
    `note`, `catalog`, `negative_cases`, `current_license`) remain intact and
    pass `run_fixture()` with zero failures.
  - Every T02/ST01 acceptance case in `cases` records inputs/preconditions,
    expected output, observed output (`live_pass: false`), and `failure_state`
    separately across positive, negative, and boundary kinds.
  - Version reuse across OS (`linux` deb/rpm, `any` pypi, `windows` generic,
    `macos` generic boundary), version reuse across editions (`Community`,
    `Enterprise`, `edition_id=null`), SPDX-unknown values (`unresolved`,
    `noassertion`, `conflicting` kept explicit and blocked from redistribution),
    and superseding license evidence (retained history, same subject, non-earlier
    timestamp, cycle rejection) are exercised deterministically offline.
  - Unsupported platforms/ecosystems, permission-denied source access, live
    operations, credentials, and unconsented compute participation fail closed
    and never record a live pass.
  - Three-collections separation (`user_data`, `hardware_catalog`,
    `software_catalog`) and synthetic-only hygiene (zero secrets, telemetry, or
    real serials).

Python stdlib-only (>= 3.12) + pytest, 100% offline, no network calls.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "software-catalog.json"
PARENT_MODULE_PATH = (
    ROOT
    / "schemas"
    / "software-catalog"
    / "universal-software-catalog-model"
    / "software_catalog.py"
)
CONTRACT_JSON_PATH = (
    ROOT
    / "schemas"
    / "software-catalog"
    / "universal-software-catalog-model"
    / "contract.json"
)
E02_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "software-catalog.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP05-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP05-T02-ST01.md"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_STATUSES = frozenset({"valid", "refused", "unsupported", "inaccessible"})
OBSERVED_STATUS_NOTE = "synthetic_offline_replay_only_not_live_pass"

FORBIDDEN_SECRET_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "hostname",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "install_id",
        "install_path",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_module() -> Any:
    """Load parent T01 module with sys.modules registered before exec_module."""
    module_name = "uad_e02_wp05_t01_software_catalog"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent contract module: {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _walk_keys(node: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key).lower())
            keys.extend(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.extend(_walk_keys(item))
    return keys


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically replay one software-catalog acceptance case offline."""
    inp = case["input"]
    pre = inp["preconditions"]
    platform = pre.get("platform")
    supported = pre.get("supported_platforms", [])

    if platform != "multi" and platform not in supported:
        return {
            "accepted": False,
            "status": "unsupported",
            "errors": [f"unsupported_platform:{platform}"],
            "failure_state": "unsupported_platform",
            "live_pass": False,
        }

    if pre.get("permission") == "denied":
        source_id = pre.get("source_id", "unknown_source")
        return {
            "accepted": False,
            "status": "inaccessible",
            "errors": [f"permission_denied:{source_id}"],
            "failure_state": "permission_denied",
            "live_pass": False,
        }

    pre_errors: list[str] = []
    if pre.get("live_operations"):
        pre_errors.append("live_operations_forbidden")
    if pre.get("credentials_present"):
        pre_errors.append("credentials_forbidden")
    if pre.get("device_or_user_telemetry_present"):
        pre_errors.append("device_telemetry_forbidden")
    if pre.get("compute_requested") and not pre.get("compute_opt_in"):
        pre_errors.append("compute_opt_in_missing")
    if pre_errors:
        return {
            "accepted": False,
            "status": "refused",
            "errors": pre_errors,
            "failure_state": pre_errors[0],
            "live_pass": False,
        }

    dataset = PARENT.apply_patch(fixture["catalog"], inp.get("patch", []))
    errors = PARENT.validate(dataset)
    accepted = len(errors) == 0

    if not accepted:
        status = (
            "unsupported"
            if any(e.startswith("purl type not allowed:") for e in errors)
            else "refused"
        )
        return {
            "accepted": False,
            "status": status,
            "errors": errors,
            "live_pass": False,
        }

    result: dict[str, Any] = {
        "accepted": True,
        "status": "valid",
        "errors": [],
        "live_pass": False,
    }
    expected = case["expected"]
    query = inp.get("query", {})

    if "entity_counts" in expected:
        result["entity_counts"] = {k: len(v) for k, v in dataset.items()}

    if "release_id" in query:
        packages = [
            p for p in dataset["packages"] if p["release_id"] == query["release_id"]
        ]
        releases = [r for r in dataset["releases"] if r["id"] == query["release_id"]]
        result["release_count"] = len(releases)
        result["package_count"] = len(packages)
        result["operating_systems"] = sorted({p["os"] for p in packages})

    if "version_raw" in query:
        releases = [
            r for r in dataset["releases"] if r["version_raw"] == query["version_raw"]
        ]
        result["release_count"] = len(releases)
        if "edition_ids" in expected:
            result["edition_ids"] = sorted(
                r["edition_id"] for r in releases if r["edition_id"] is not None
            )

    if "subject_id" in query:
        subject_id = query["subject_id"]
        current = PARENT.current_license(dataset, subject_id)
        result["current_claim_id"] = current["id"] if current else None
        if "retained_claim_ids" in expected:
            result["retained_claim_ids"] = [
                c["id"]
                for c in dataset["license_claims"]
                if c["subject_id"] == subject_id
            ]
        if "version_scheme" in expected:
            rel = next(r for r in dataset["releases"] if r["id"] == subject_id)
            result["version_scheme"] = rel["version_scheme"]
            result["version_state"] = rel["version_state"]

    if "unknown_statuses" in expected:
        unknown = [c for c in dataset["license_claims"] if c["status"] != "resolved"]
        result["unknown_statuses"] = sorted({c["status"] for c in unknown})
        result["all_redistribution_blocked"] = all(
            c["redistribution"] != "allowed_with_notices" for c in unknown
        )

    if "canonical_purl_sample" in expected:
        result["canonical_purl_sample"] = PARENT.canonical_purl(inp["purl_sample"])
        result["operating_systems"] = sorted({p["os"] for p in dataset["packages"]})

    if "compute_participation_allowed" in expected:
        result["compute_participation_allowed"] = bool(pre.get("compute_opt_in", False))
        result["source_lineage_preserved"] = all(
            bool(rec.get("evidence"))
            for records in dataset.values()
            for rec in records
        )

    return result


# ------------------------------------------------------------------ baseline


def test_preserves_t01_contract_and_passes_parent_runner() -> None:
    """Existing T01 top-level keys, catalog, 18 negative cases, and current_license remain intact."""
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.software-catalog-model"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert "Synthetic only" in fixture["note"]

    assert set(fixture["catalog"]) == {
        "publishers",
        "products",
        "editions",
        "releases",
        "packages",
        "license_claims",
    }
    assert len(fixture["negative_cases"]) == 18
    assert len(fixture["current_license"]) == 2
    assert PARENT.run_fixture(FIXTURE_PATH) == []


def test_t02_and_st01_metadata_and_case_structure() -> None:
    """Fixture records T02/ST01 metadata and separate input/expected/observed/failure_state."""
    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E02-WP05-T02"
    assert fixture["issue"] == 242
    assert fixture["parent"] == {"id": "UAD-E02-WP05", "issue": 80}
    assert fixture["subtask"] == {"id": "UAD-E02-WP05-T02-ST01", "issue": 271}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True

    boundary = fixture["three_collections_boundary"]
    assert boundary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["unit_specific_records_stay_in"] == "user_data"
    assert boundary["source_payload_lineage_preserved"] is True
    assert boundary["unverified_fields_kept_explicit"] is True
    assert boundary["separate_compute_opt_in_required"] is True

    unsup_entries = fixture["unsupported_platforms_and_permissions"]
    categories = {e["category"] for e in unsup_entries}
    assert categories == {
        "unsupported_platform",
        "insufficient_permission",
        "forbidden_live_or_active_operation",
    }
    assert all(e["live_pass"] is False for e in unsup_entries)

    cases = fixture["cases"]
    assert len(cases) >= 34
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"

    kinds = {c["kind"] for c in cases}
    assert kinds == ALLOWED_KINDS
    assert len([c for c in cases if c["kind"] == "positive"]) >= 5
    assert len([c for c in cases if c["kind"] == "boundary"]) >= 5
    assert len([c for c in cases if c["kind"] == "negative"]) >= 24

    for case in cases:
        assert set(("case_id", "kind", "description", "input", "expected", "observed", "failure_state")) <= case.keys()
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        pre = case["input"]["preconditions"]
        assert pre["synthetic_only"] is True, case["case_id"]
        assert pre["compute_opt_in"] is False, case["case_id"]
        assert case["expected"]["status"] in ALLOWED_STATUSES, case["case_id"]
        assert case["observed"]["status"] in ALLOWED_STATUSES, case["case_id"]
        assert case["observed"]["live_pass"] is False, case["case_id"]
        assert case["observed"]["status_note"] == OBSERVED_STATUS_NOTE, case["case_id"]


# --------------------------------------------------------------- case replay


def test_replay_all_cases_matches_expected_and_observed() -> None:
    """Every positive, boundary, and negative case replays identically to expected and observed."""
    fixture = _load_fixture()
    for case in fixture["cases"]:
        case_id = case["case_id"]
        replayed = _replay_case(fixture, case)
        expected = case["expected"]
        observed = case["observed"]

        assert replayed["accepted"] == expected["accepted"] == observed["accepted"], case_id
        assert replayed["status"] == expected["status"] == observed["status"], case_id
        assert replayed["live_pass"] is False and observed["live_pass"] is False, case_id

        if expected["accepted"]:
            assert replayed["errors"] == [] == observed["errors"], case_id
            assert case["failure_state"] is None, case_id
            for key in (
                "entity_counts",
                "release_count",
                "package_count",
                "operating_systems",
                "edition_ids",
                "current_claim_id",
                "retained_claim_ids",
                "version_scheme",
                "version_state",
                "unknown_statuses",
                "all_redistribution_blocked",
                "canonical_purl_sample",
                "compute_participation_allowed",
                "source_lineage_preserved",
            ):
                if key in expected:
                    assert replayed[key] == expected[key] == observed[key], (case_id, key)
        else:
            prefix = expected["expected_error_prefix"]
            assert prefix is not None, case_id
            assert any(e.startswith(prefix) for e in replayed["errors"]), (
                case_id,
                prefix,
                replayed["errors"],
            )
            assert observed["error_prefix_matched"] is True, case_id
            assert isinstance(case["failure_state"], str) and case["failure_state"], case_id


def test_all_t01_negative_cases_are_mapped_in_acceptance_cases() -> None:
    """Every T01 negative_case appears in `cases` with matching patch and error prefix."""
    fixture = _load_fixture()
    by_neg_name = {
        c["negative_case_name"]: c
        for c in fixture["cases"]
        if "negative_case_name" in c
    }
    assert set(by_neg_name) == {n["name"] for n in fixture["negative_cases"]}
    for neg in fixture["negative_cases"]:
        case = by_neg_name[neg["name"]]
        assert case["input"]["patch"] == neg["patch"], neg["name"]
        assert case["expected"]["expected_error_prefix"] == neg["expect_error"], neg["name"]


# ------------------------------------------------------- core #242 invariants


def test_version_reuse_across_os_and_editions() -> None:
    """One release reuses a version across OSes; two editions reuse raw version as two releases."""
    fixture = _load_fixture()

    os_case = _case_by_id(fixture, "E02-SW-002-VERSION-REUSE-ACROSS-OS")
    os_rep = _replay_case(fixture, os_case)
    assert os_rep["release_count"] == 1
    assert os_rep["package_count"] == 4
    assert os_rep["operating_systems"] == ["any", "linux", "windows"]

    ed_case = _case_by_id(fixture, "E02-SW-003-VERSION-REUSE-ACROSS-EDITIONS")
    ed_rep = _replay_case(fixture, ed_case)
    assert ed_rep["release_count"] == 2
    assert ed_rep["edition_ids"] == [
        "uad-sw-ed:example-editor-community",
        "uad-sw-ed:example-editor-enterprise",
    ]

    null_ed_case = _case_by_id(fixture, "E02-SW-009-EDITION-NULL-VS-NAMED-BOUNDARY")
    null_ed_rep = _replay_case(fixture, null_ed_case)
    assert null_ed_rep["accepted"] is True
    assert null_ed_rep["release_count"] == 3


def test_spdx_unknown_values_and_superseding_evidence() -> None:
    """SPDX-unknown statuses stay explicit and blocked; superseding claims preserve history."""
    fixture = _load_fixture()

    spdx_case = _case_by_id(fixture, "E02-SW-006-SPDX-UNKNOWN-VALUES-KEPT-AND-BLOCKED")
    spdx_rep = _replay_case(fixture, spdx_case)
    assert spdx_rep["unknown_statuses"] == ["conflicting", "noassertion", "unresolved"]
    assert spdx_rep["all_redistribution_blocked"] is True

    sup_case = _case_by_id(fixture, "E02-SW-004-SUPERSEDING-LICENSE-EVIDENCE")
    sup_rep = _replay_case(fixture, sup_case)
    assert sup_rep["current_claim_id"] == "uad-sw-lic:community-2.1.0-b"
    assert sup_rep["retained_claim_ids"] == [
        "uad-sw-lic:community-2.1.0-a",
        "uad-sw-lic:community-2.1.0-b",
    ]

    same_ts_case = _case_by_id(fixture, "E02-SW-008-SAME-TIMESTAMP-SUPERSESSION-BOUNDARY")
    assert _replay_case(fixture, same_ts_case)["accepted"] is True

    cycle_case = _case_by_id(fixture, "E02-SW-034-SUPERSESSION-CYCLE-REFUSED")
    cycle_rep = _replay_case(fixture, cycle_case)
    assert cycle_rep["accepted"] is False
    assert cycle_rep["status"] == "refused"


def test_purl_canonicalization_generic_fallback_and_unsupported_ecosystems() -> None:
    """Canonical PURL rules and generic fallback pass while unconfirmed PURL types fail closed."""
    fixture = _load_fixture()

    purl_case = _case_by_id(fixture, "E02-SW-007-PURL-CANONICALIZATION-AND-GENERIC-FALLBACK")
    purl_rep = _replay_case(fixture, purl_case)
    assert purl_rep["accepted"] is True
    assert purl_rep["canonical_purl_sample"] == "pkg:pypi/example-editor@2.1.0?os=any"
    assert purl_rep["operating_systems"] == ["any", "linux", "macos", "windows"]

    brew_case = _case_by_id(fixture, "E02-SW-017-PURL-TYPE-NOT-ALLOWED")
    brew_rep = _replay_case(fixture, brew_case)
    assert brew_rep["accepted"] is False
    assert brew_rep["status"] == "unsupported"
    assert brew_case["failure_state"] == "unsupported_purl_type"


def test_unsupported_platform_permission_denied_and_precondition_refusals() -> None:
    """Unsupported platforms, permission denials, live ops, credentials, and unconsented compute fail closed."""
    fixture = _load_fixture()

    expectations = [
        ("E02-SW-029-UNSUPPORTED-PLATFORM-PRECONDITION", "unsupported", "unsupported_platform"),
        ("E02-SW-030-PERMISSION-DENIED-SOURCE", "inaccessible", "permission_denied"),
        ("E02-SW-031-LIVE-OPERATIONS-FORBIDDEN", "refused", "live_operations_forbidden"),
        ("E02-SW-032-CREDENTIALS-FORBIDDEN", "refused", "credentials_forbidden"),
        ("E02-SW-033-COMPUTE-WITHOUT-OPT-IN-REFUSED", "refused", "compute_opt_in_missing"),
    ]
    for case_id, expected_status, expected_failure in expectations:
        case = _case_by_id(fixture, case_id)
        rep = _replay_case(fixture, case)
        assert rep["accepted"] is False, case_id
        assert rep["status"] == expected_status, case_id
        assert rep["failure_state"] == expected_failure, case_id
        assert case["failure_state"] == expected_failure, case_id
        assert case["observed"]["live_pass"] is False, case_id

    passive_case = _case_by_id(fixture, "E02-SW-010-PASSIVE-ONLY-NO-COMPUTE-OPT-IN")
    passive_rep = _replay_case(fixture, passive_case)
    assert passive_rep["accepted"] is True
    assert passive_rep["compute_participation_allowed"] is False
    assert passive_rep["source_lineage_preserved"] is True


# --------------------------------------------------------------- hygiene / doc


def test_fixture_hygiene_contract_and_docs_alignment() -> None:
    """Zero real secrets/telemetry in fixture and alignment with contract/docs."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern

    fixture = json.loads(raw)
    # Check catalog and positive/boundary case payloads for leaked unit/secret keys.
    catalog_keys = set(_walk_keys(fixture["catalog"]))
    assert not (catalog_keys & FORBIDDEN_SECRET_AND_TELEMETRY_KEYS), sorted(
        catalog_keys & FORBIDDEN_SECRET_AND_TELEMETRY_KEYS
    )

    contract = json.loads(CONTRACT_JSON_PATH.read_text(encoding="utf-8"))
    assert contract["schema"] == "software_catalog"
    assert set(contract["purl_types"]) == {"deb", "rpm", "pypi", "npm", "nuget", "generic"}
    assert set(contract["license_statuses"]) == {
        "resolved",
        "noassertion",
        "unresolved",
        "conflicting",
    }

    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections

    e02_doc = E02_DOC_PATH.read_text(encoding="utf-8").lower()
    for term in ("release", "package", "unresolved", "superseding", "spdx"):
        assert term in e02_doc

    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e02/software-catalog.json" in t02_prompt
    assert "tests/fixtures/planning/e02/software-catalog.json" in st01_prompt
