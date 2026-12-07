"""Offline contract tests for UAD-E09-WP07-T01-ST01 (#676).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/installed-software-inventory.json`` against
the real installed software inventory collector module at
``collectors/fleet/installed-software-inventory/e09_wp07_installed_software_inventory.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract documentation.
- Replays all 26 planned fixture cases (positive, partial-read, empty-read,
  and negative/refusal cases) under mocked offline network guards and asserts
  exact expected disposition, completeness, ``absence_inferred == False`` on
  non-complete reads, record count, dropped fields, and projected records.
- Verifies ST01 invariants and edge cases against the real module:
  * Same-name RPM and Flatpak records remain distinct ecosystems and refuse
    cross-ecosystem version comparison.
  * RPM and DEB versions differing by explicit vs omitted epoch remain
    distinct and order correctly by epoch first (including explicit epoch ``0``
    and fail-closed conflicting/negative/invalid epoch).
  * Per-user path bait is refused in SQL queries, stripped from auxiliary
    payload fields (names only in ``dropped_fields``, never values leaked),
    and rejected fail-closed in package identity/version/architecture fields.
  * Missing, ``null``, empty, and incompatible architecture stays ``None``
    with explicit ``field_status`` and ``quality_state == "partial"`` without
    guessing host architecture.
  * Partial reads (mid-pagination 503, truncated cursor, MAX_ROWS ceiling) and
    empty/failed reads never mark previously observed software absent.
  * Three-collection separation (``user_data`` envelopes conforming to
    ``schemas/observations/v1.json`` vs ``software_catalog`` candidates).
  * Fail-closed Phase 1 gate, tenant/org/team scope, Fleet edition gate, OS
    and version pin gates, permission gates, prohibited writes, disallowed SQL
    shapes, duplicate cursors, and fixture validation mutations.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "installed-software-inventory.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "fleet" / "installed-software-inventory"
MODULE_PATH = COLLECTOR_DIR / "e09_wp07_installed_software_inventory.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp07_installed_software_inventory.py"
NOTICE_PATH = COLLECTOR_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "installed-software-inventory.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP07-T01-ST01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


isi = _load_module("e09_wp07_installed_software_inventory", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "same-name-rpm-and-flatpak-host",
    "rpm-versions-differing-by-epoch",
    "deb-versions-differing-by-epoch",
    "per-user-path-bait-sql-apps",
    "per-user-path-bait-sql-programs",
    "per-user-path-bait-payload-stripped",
    "per-user-path-bait-in-identity",
    "missing-architecture-windows-programs",
    "missing-architecture-null-vs-all-deb",
    "partial-read-mid-pagination-503",
    "partial-read-truncated-cursor",
    "empty-read-never-marks-absent",
    "phase1-gate-not-passed",
    "unapproved-tenant-rejected",
    "org-scope-mismatch-rejected",
    "fleet-edition-gated-team-filter",
    "os-gate-deb-on-macos",
    "os-gate-mobile-ios",
    "os-gate-unverified-freebsd",
    "version-pin-mismatch",
    "permission-denied-privileged-scope",
    "permission-denied-fleet-403",
    "prohibited-write-live-query",
    "disallowed-wildcard-query",
    "duplicate-cursor-rejected",
    "software-catalog-global-versions",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http.client", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = isi.load_fixture(FIXTURE_PATH)
APPROVED_TENANTS: list[str] = list(FIXTURE["approved_tenants"])
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _collect_offline(case: dict[str, Any]) -> Any:
    """Replay one case offline with network sockets and file opens blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        return isi.collect(case, approved_tenants=APPROVED_TENANTS)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        OBSERVATION_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "fleet",
        COLLECTOR_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    module_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(module_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {alias.name} in {MODULE_PATH}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                f"forbidden import {node.module} in {MODULE_PATH}"
            )

    test_tree = ast.parse(Path(__file__).resolve().read_text(encoding="utf-8"))
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - {"socket"})
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - {"socket"})

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


# --------------------------------------------------- fixture metadata, digest & docs


def test_fixture_metadata_capabilities_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert FIXTURE["license"] == {
        "expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)",
        "selected_route": None,
        "vendored_upstream_source": False,
    }

    caps = FIXTURE["capabilities"]
    assert caps == isi.capabilities()
    assert caps["phase"] == "phase_2_passive_inventory"
    assert caps["requires_phase1_gate"] is True
    assert caps["read_only"] is True
    assert caps["collects_user_file_paths"] is False
    assert caps["partial_read_marks_absent"] is False
    assert caps["vendored_upstream_source"] is False

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert isi.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = isi.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "installed-software-inventory.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == isi.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == isi.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent offline runs.
    run_1 = isi.replay(FIXTURE)
    run_2 = isi.replay(FIXTURE)
    assert run_1 == run_2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.kind == case["kind"]
    assert result.disposition == expected["disposition"], result.detail
    assert result.completeness == expected["completeness"]
    assert result.absence_inferred is expected["absence_inferred"]
    assert len(result.records) == expected["record_count"]
    assert list(result.dropped_fields) == expected["dropped_fields"]
    assert isi.project_result_records(result) == expected["records"]

    # Invariant: partial, empty, or failed reads NEVER mark software absent.
    if result.completeness != "complete":
        assert result.absence_inferred is False

    # Invariant: no forbidden path or secret keys appear in normalized records.
    for rec in result.records:
        raw_keys = {str(k).lower() for k in rec["raw_sanitized"]}
        assert not (raw_keys & isi.FORBIDDEN_PATH_AND_SECRET_FIELDS)
        assert rec["collection_target"] in {"user_data", "software_catalog"}


# ----------------------------------------------------------- ST01 case-specific checks


def test_st01_same_name_rpm_and_flatpak_distinct_ecosystems() -> None:
    res = _collect_offline(CASES_BY_ID["same-name-rpm-and-flatpak-host"])
    assert res.disposition == isi.ACCEPTED
    assert res.completeness == "complete"
    assert res.absence_inferred is False
    assert len(res.records) == 2

    rpm_rec, flatpak_rec = res.records
    assert rpm_rec["name"] == flatpak_rec["name"] == "example-studio"
    assert rpm_rec["source"] == "rpm_packages"
    assert rpm_rec["ecosystem"] == "rpm"
    assert rpm_rec["package_identity"] == "rpm:example-studio"
    assert rpm_rec["installed_version"] == "2.4.0-1.fc40"

    assert flatpak_rec["source"] == "flatpak_packages"
    assert flatpak_rec["ecosystem"] == "flatpak"
    assert flatpak_rec["package_id"] == "org.example.Studio"
    assert flatpak_rec["package_identity"] == "flatpak:org.example.Studio"
    assert flatpak_rec["installed_version"] == "2.4.0"

    assert rpm_rec["installation_key"] != flatpak_rec["installation_key"]

    cross = isi.compare_installed_versions(rpm_rec, flatpak_rec)
    assert cross == {"comparable": False, "differ_by": "ecosystem", "result": None}


def test_st01_versions_differing_by_epoch_preserved_and_compared() -> None:
    rpm_res = _collect_offline(CASES_BY_ID["rpm-versions-differing-by-epoch"])
    assert rpm_res.disposition == isi.ACCEPTED
    r_e1, r_e2, r_none = rpm_res.records
    assert r_e1["installed_version"] == "1:3.0.13-1.el9"
    assert r_e1["version_components"]["epoch"] == 1
    assert r_e1["version_components"]["epoch_explicit"] is True
    assert r_e2["installed_version"] == "2:3.0.13-1.el9"
    assert r_e2["version_components"]["epoch"] == 2
    assert r_e2["version_components"]["epoch_explicit"] is True
    assert r_none["installed_version"] == "3.0.13-1.el9"
    assert r_none["version_components"]["epoch"] is None
    assert r_none["version_components"]["epoch_explicit"] is False
    assert len({r["installation_key"] for r in rpm_res.records}) == 3

    assert isi.compare_installed_versions(r_e1, r_e2) == {
        "comparable": True,
        "differ_by": "epoch",
        "result": -1,
    }
    assert isi.compare_installed_versions(r_e2, r_e1) == {
        "comparable": True,
        "differ_by": "epoch",
        "result": 1,
    }
    assert isi.compare_installed_versions(r_none, r_e1) == {
        "comparable": True,
        "differ_by": "epoch",
        "result": -1,
    }

    deb_res = _collect_offline(CASES_BY_ID["deb-versions-differing-by-epoch"])
    assert deb_res.disposition == isi.ACCEPTED
    d_none, d_e1 = deb_res.records
    assert d_none["installed_version"] == "7.88.1-10"
    assert d_none["version_components"]["epoch"] is None
    assert d_e1["installed_version"] == "1:7.88.1-10"
    assert d_e1["version_components"]["epoch"] == 1
    assert d_none["installation_key"] != d_e1["installation_key"]
    assert isi.compare_installed_versions(d_none, d_e1) == {
        "comparable": True,
        "differ_by": "epoch",
        "result": -1,
    }


def test_st01_per_user_path_bait_refused_and_stripped_without_leaks() -> None:
    sql_apps = _collect_offline(CASES_BY_ID["per-user-path-bait-sql-apps"])
    assert sql_apps.disposition == isi.REJECTED_RESTRICTED_COLUMN
    assert sql_apps.records == ()

    sql_programs = _collect_offline(CASES_BY_ID["per-user-path-bait-sql-programs"])
    assert sql_programs.disposition == isi.REJECTED_RESTRICTED_COLUMN
    assert sql_programs.records == ()

    stripped = _collect_offline(CASES_BY_ID["per-user-path-bait-payload-stripped"])
    assert stripped.disposition == isi.ACCEPTED_PARTIAL
    assert stripped.completeness == "complete"
    assert stripped.dropped_fields == ("installed_paths", "path", "token", "username")
    assert len(stripped.records) == 1
    assert stripped.records[0]["quality_state"] == "partial"

    bait_values = (
        "/Users/example-alice/Applications/ExampleEditor.app",
        "example-alice",
        "example-fake-token-placeholder",
    )
    serialized_result = json.dumps(dataclasses.asdict(stripped))
    for secret in bait_values:
        assert secret not in serialized_result

    envelopes = isi.build_observations(
        stripped,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
    )
    assert len(envelopes) == 1
    assert envelopes[0]["quality"]["state"] == "partial"
    serialized_envelopes = json.dumps(envelopes)
    for secret in bait_values:
        assert secret not in serialized_envelopes

    id_bait = _collect_offline(CASES_BY_ID["per-user-path-bait-in-identity"])
    assert id_bait.disposition == isi.REJECTED_UNEXPECTED_RESULT
    assert id_bait.records == ()
    assert "/home/example-bob" not in id_bait.detail


def test_st01_missing_architecture_explicit_null_never_guessed() -> None:
    win = _collect_offline(CASES_BY_ID["missing-architecture-windows-programs"])
    assert win.disposition == isi.ACCEPTED_PARTIAL
    assert win.completeness == "complete"
    assert win.records[0]["architecture"] is None
    assert win.records[0]["field_status"]["architecture"] == "omitted"
    assert win.records[0]["quality_state"] == "partial"

    deb = _collect_offline(CASES_BY_ID["missing-architecture-null-vs-all-deb"])
    assert deb.disposition == isi.ACCEPTED_PARTIAL
    null_rec, all_rec = deb.records
    assert null_rec["architecture"] is None
    assert null_rec["field_status"]["architecture"] == "null"
    assert null_rec["quality_state"] == "partial"
    assert all_rec["architecture"] == "all"
    assert all_rec["field_status"]["architecture"] == "present"
    assert all_rec["quality_state"] == "observed"


def test_st01_partial_and_empty_reads_preserve_prior_inventory() -> None:
    prior = [
        {"ecosystem": "rpm", "installation_key": "rpm|rpm:example-agent|1.8.0-1.el9|x86_64"},
        {"ecosystem": "rpm", "installation_key": "rpm|rpm:example-other|2.0.0-1.el9|x86_64"},
        {"ecosystem": "flatpak", "installation_key": "flatpak|flatpak:org.example.Studio|2.4.0|x86_64"},
    ]

    p503 = _collect_offline(CASES_BY_ID["partial-read-mid-pagination-503"])
    assert p503.disposition == isi.ACCEPTED_PARTIAL
    assert p503.completeness == "partial"
    assert p503.absence_inferred is False
    assert p503.requests_made == 2
    assert p503.pages_consumed == 1
    assert p503.partial_failures == ({"page": 1, "status": 503, "error": "UpstreamTransientError"},)

    ptrunc = _collect_offline(CASES_BY_ID["partial-read-truncated-cursor"])
    assert ptrunc.disposition == isi.ACCEPTED_PARTIAL
    assert ptrunc.completeness == "partial"
    assert ptrunc.absence_inferred is False
    assert ptrunc.partial_failures == (
        {"page": 0, "error": "TruncatedPagination", "has_next_results": True},
    )

    empty = _collect_offline(CASES_BY_ID["empty-read-never-marks-absent"])
    assert empty.disposition == isi.ACCEPTED_EMPTY
    assert empty.completeness == "empty"
    assert empty.absence_inferred is False
    assert empty.records == ()

    for res in (
        p503,
        ptrunc,
        empty,
        _collect_offline(CASES_BY_ID["phase1-gate-not-passed"]),
        _collect_offline(CASES_BY_ID["permission-denied-fleet-403"]),
    ):
        reconciled = isi.reconcile_prior_inventory(prior, res, queried_ecosystem="rpm")
        assert reconciled["absence_inferred"] is False
        assert reconciled["reconciliation_policy"] == "preserve_all_prior_on_partial_or_empty_read"
        assert reconciled["absent_keys"] == ()
        assert len(reconciled["preserved_keys"]) == len(prior)

    # Complete single-ecosystem read preserves other ecosystems (e.g. flatpak).
    rpm_complete = _collect_offline(CASES_BY_ID["rpm-versions-differing-by-epoch"])
    reconciled_rpm = isi.reconcile_prior_inventory(prior, rpm_complete, queried_ecosystem="rpm")
    assert reconciled_rpm["reconciliation_policy"] == "ecosystem_scoped_complete_reconciliation"
    assert "flatpak|flatpak:org.example.Studio|2.4.0|x86_64" in reconciled_rpm["preserved_keys"]
    assert "flatpak|flatpak:org.example.Studio|2.4.0|x86_64" not in reconciled_rpm["absent_keys"]
    assert reconciled_rpm["absence_inferred"] is True
    assert set(reconciled_rpm["absent_keys"]) == {
        "rpm|rpm:example-agent|1.8.0-1.el9|x86_64",
        "rpm|rpm:example-other|2.0.0-1.el9|x86_64",
    }


def test_st01_gates_permissions_writes_queries_cursors_and_three_collections() -> None:
    gate_expectations = (
        ("phase1-gate-not-passed", isi.PHASE1_GATE_REQUIRED),
        ("unapproved-tenant-rejected", isi.REJECTED_UNAPPROVED_TENANT),
        ("org-scope-mismatch-rejected", isi.REJECTED_ORG_SCOPE),
        ("fleet-edition-gated-team-filter", isi.REJECTED_EDITION_GATED),
        ("os-gate-deb-on-macos", isi.UNSUPPORTED_FOR_OS),
        ("os-gate-mobile-ios", isi.UNSUPPORTED_FOR_OS),
        ("os-gate-unverified-freebsd", isi.NOT_YET_VERIFIED),
        ("version-pin-mismatch", isi.NOT_YET_VERIFIED),
        ("permission-denied-privileged-scope", isi.OS_PERMISSION_LIMITED),
        ("permission-denied-fleet-403", isi.REJECTED_PERMISSION),
        ("prohibited-write-live-query", isi.PROHIBITED_WRITE),
        ("disallowed-wildcard-query", isi.REJECTED_QUERY_SHAPE),
        ("duplicate-cursor-rejected", isi.REJECTED_DUPLICATE_CURSOR),
    )
    for cid, expected_disp in gate_expectations:
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == expected_disp, cid
        assert res.completeness == "failed"
        assert res.absence_inferred is False
        assert res.records == ()

    prohibited = _collect_offline(CASES_BY_ID["prohibited-write-live-query"])
    assert prohibited.requests_made == 0
    assert prohibited.pages_consumed == 0

    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    host_res = _collect_offline(CASES_BY_ID["same-name-rpm-and-flatpak-host"])
    envelopes = isi.build_observations(
        host_res,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observed_at="2026-06-15T12:00:00Z",
        ingested_at="2026-06-15T12:00:01Z",
    )
    assert len(envelopes) == 2
    for env in envelopes:
        assert set(schema["required"]) <= set(env)
        assert set(env) <= set(schema["properties"])
        assert env["schema_version"] == "1.0.0"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["normalized_value"]["collection_target"] == "user_data"
        assert env["quality"]["state"] == "observed"
        assert len(env["source_record_id"]) <= 256
        for uuid_key in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(env[uuid_key])

    cat_res = _collect_offline(CASES_BY_ID["software-catalog-global-versions"])
    assert cat_res.disposition == isi.ACCEPTED
    assert (
        isi.build_observations(
            cat_res,
            source_id="10000000-0000-4000-8000-000000000001",
            device_id="10000000-0000-4000-8000-000000000002",
            observed_at="2026-06-15T12:00:00Z",
            ingested_at="2026-06-15T12:00:01Z",
        )
        == []
    )
    candidates = isi.build_catalog_candidates(cat_res)
    assert len(candidates) == 2
    assert {c["ecosystem"] for c in candidates} == {"rpm", "flatpak"}
    for cand in candidates:
        assert cand["collection_target"] == "software_catalog"
        assert "device_id" not in cand
        assert "tenant_id" not in cand


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_epoch_paths_arch_and_rest_boundaries() -> None:
    base_osquery = {
        "id": "edge-osquery",
        "kind": "recorded-osquery",
        "request": {
            "tenant_id": "tenant-approved-example",
            "collection_category": "installed_software_inventory",
            "phase1_passed": True,
            "os": "linux",
            "osquery_version": "5.14.1",
            "permission_scope": "unprivileged",
            "query": "SELECT name, version, release, epoch, arch FROM rpm_packages;",
        },
        "recorded": {
            "status": 0,
            "rows": [
                {
                    "name": "example-pkg",
                    "version": "1.0.0",
                    "release": "1.el9",
                    "epoch": "0",
                    "arch": "x86_64",
                }
            ],
        },
    }
    res_zero = _collect_offline(base_osquery)
    assert res_zero.disposition == isi.ACCEPTED
    assert res_zero.records[0]["version_components"]["epoch"] == 0
    assert res_zero.records[0]["version_components"]["epoch_explicit"] is True
    assert res_zero.records[0]["installed_version"] == "0:1.0.0-1.el9"

    # Conflicting, negative, non-numeric, and boolean epochs fail closed.
    for row_patch in (
        {"version": "2:1.0.0", "epoch": "1"},
        {"epoch": -1},
        {"epoch": "abc"},
        {"epoch": True},
        {"version": "1:"},
    ):
        bad = copy.deepcopy(base_osquery)
        bad["recorded"]["rows"][0].update(row_patch)
        assert _collect_offline(bad).disposition == isi.REJECTED_UNEXPECTED_RESULT

    # User-path bait across OS path styles fails closed in core identity/version fields,
    # and is stripped from auxiliary fields like arch without leaking path values.
    for bait_field, bait_val in (
        ("name", "C:\\Users\\example-carol\\tool.exe"),
        ("name", "~/bin/example-tool"),
        ("name", "\\\\example-server\\share\\tool"),
        ("version", "/Users/example-dave/app/1.0"),
    ):
        bait_case = copy.deepcopy(base_osquery)
        bait_case["recorded"]["rows"][0][bait_field] = bait_val
        res_bait = _collect_offline(bait_case)
        assert res_bait.disposition == isi.REJECTED_UNEXPECTED_RESULT
        assert res_bait.records == ()

    arch_bait_case = copy.deepcopy(base_osquery)
    arch_bait_case["recorded"]["rows"][0]["arch"] = "/home/example-eve/arch"
    res_arch_bait = _collect_offline(arch_bait_case)
    assert res_arch_bait.disposition == isi.ACCEPTED_PARTIAL
    assert res_arch_bait.dropped_fields == ("arch",)
    assert res_arch_bait.records[0]["architecture"] is None
    assert "/home/example-eve" not in json.dumps(dataclasses.asdict(res_arch_bait))

    # Empty/incompatible architecture stays null with partial quality_state.
    arch_edge = copy.deepcopy(base_osquery)
    arch_edge["recorded"]["rows"] = [
        {"name": "example-empty-arch", "version": "1.0", "arch": "   "},
        {"name": "example-int-arch", "version": "1.0", "arch": 64},
    ]
    res_arch = _collect_offline(arch_edge)
    assert res_arch.disposition == isi.ACCEPTED_PARTIAL
    assert res_arch.records[0]["architecture"] is None
    assert res_arch.records[0]["field_status"]["architecture"] == "empty"
    assert res_arch.records[1]["architecture"] is None
    assert res_arch.records[1]["field_status"]["architecture"] == "incompatible"
    assert len(res_arch.incompatible_fields) == 1

    # Non-zero osquery exit status distinguishes TCC/permission denial vs unexpected failure.
    tcc_err = copy.deepcopy(base_osquery)
    tcc_err["recorded"] = {"status": 1, "error": "TCC permission denied"}
    assert _collect_offline(tcc_err).disposition == isi.OS_PERMISSION_LIMITED

    generic_err = copy.deepcopy(base_osquery)
    generic_err["recorded"] = {"status": 2, "error": "database locked"}
    assert _collect_offline(generic_err).disposition == isi.REJECTED_UNEXPECTED_RESULT

    # Fleet REST boundary edges.
    base_rest = {
        "id": "edge-rest",
        "kind": "mock-fleet-rest",
        "request": {
            "tenant_id": "tenant-approved-example",
            "org_id": "org-example-1",
            "collection_category": "installed_software_inventory",
            "phase1_passed": True,
            "os": "linux",
            "fleet_version": "fleet-v4.62.0",
            "fleet_edition": "free",
            "method": "GET",
            "path": "/api/v1/fleet/hosts/101",
        },
        "recorded": {
            "me": {"api_only": True, "global_role": "observer", "org_id": "org-example-1"},
            "pages": [{"status": 200, "body": {"host": {"id": 101, "software": []}}}],
        },
    }

    for status_code, expected_disp in (
        (301, isi.REJECTED_REDIRECT),
        (302, isi.REJECTED_REDIRECT),
        (307, isi.REJECTED_REDIRECT),
        (401, isi.REJECTED_AUTH),
        (402, isi.REJECTED_EDITION_GATED),
        (429, isi.RETRYABLE_RATE_LIMITED),
        (500, isi.RETRYABLE_UPSTREAM_ERROR),
    ):
        case_status = copy.deepcopy(base_rest)
        case_status["recorded"]["pages"] = [{"status": status_code}]
        assert _collect_offline(case_status).disposition == expected_disp

    non_ro = copy.deepcopy(base_rest)
    non_ro["recorded"]["me"] = {"api_only": False, "global_role": "observer", "org_id": "org-example-1"}
    assert _collect_offline(non_ro).disposition == isi.REJECTED_NON_READONLY_IDENTITY

    admin_ro = copy.deepcopy(base_rest)
    admin_ro["recorded"]["me"] = {"api_only": True, "global_role": "admin", "org_id": "org-example-1"}
    assert _collect_offline(admin_ro).disposition == isi.REJECTED_NON_READONLY_IDENTITY

    bad_cat = copy.deepcopy(base_rest)
    bad_cat["request"]["collection_category"] = "compute_participation"
    assert _collect_offline(bad_cat).disposition == isi.REJECTED_UNAPPROVED_CATEGORY

    bad_fleet_ver = copy.deepcopy(base_rest)
    bad_fleet_ver["request"]["fleet_version"] = "fleet-v4.60.0"
    assert _collect_offline(bad_fleet_ver).disposition == isi.NOT_YET_VERIFIED

    # MAX_ROWS truncation produces partial completeness with absence_inferred=False.
    many_rows = copy.deepcopy(base_rest)
    many_rows["recorded"]["pages"] = [
        {
            "status": 200,
            "body": {
                "host": {
                    "id": 101,
                    "software": [
                        {
                            "name": f"example-pkg-{i}",
                            "source": "rpm_packages",
                            "version": "1.0.0-1",
                            "arch": "x86_64",
                        }
                        for i in range(isi.MAX_ROWS + 5)
                    ],
                }
            },
        }
    ]
    res_max = _collect_offline(many_rows)
    assert res_max.disposition == isi.ACCEPTED_PARTIAL
    assert res_max.completeness == "partial"
    assert res_max.absence_inferred is False
    assert len(res_max.records) == isi.MAX_ROWS
    assert res_max.partial_failures == ({"page": 0, "error": "MaxRowsReached", "limit": isi.MAX_ROWS},)

    # Disallowed SQL shapes fail closed.
    for bad_sql in (
        "SELECT name FROM rpm_packages UNION SELECT name FROM deb_packages;",
        "SELECT name FROM rpm_packages WHERE name = 'x';",
        "SELECT name FROM rpm_packages -- comment",
        "SELECT name FROM rpm_packages; SELECT name FROM deb_packages;",
        "SELECT name FROM rpm_packages LIMIT 0;",
        "SELECT name FROM rpm_packages LIMIT 5000;",
        "SELECT name FROM flatpak_packages;",
    ):
        disp, _, _, _ = isi.evaluate_osquery_sql(bad_sql, "linux")
        assert disp == isi.REJECTED_QUERY_SHAPE, bad_sql


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("license"), "missing required fields"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc["pins"].__setitem__("osquery", "5.0.0"), "pins"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "license"),
        (lambda doc: doc["capabilities"].__setitem__("collects_user_file_paths", True), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "kebab-case"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unknown tag"),
        (
            lambda doc: doc["cases"][0]["expected"].__setitem__("completeness", "partial")
            or doc["cases"][0]["expected"].__setitem__("absence_inferred", True),
            "absence_inferred",
        ),
        (
            lambda doc: doc.__setitem__(
                "cases", [c for c in doc["cases"] if "duplicate-cursor" not in c["tags"]]
            ),
            "missing required replay coverage tags",
        ),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(isi.SoftwareInventoryError) as exc_info:
            isi.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)
