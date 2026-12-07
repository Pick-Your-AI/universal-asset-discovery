"""Offline contract tests for UAD-E09-WP01-T01-ST01 (#628).

Replays every planned synthetic capability row, inventory field, and HTTP error
disposition in ``tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json``
against ``collectors/fleet/assessment.py``, verifying alignment with:
- ``prompts/work-items/UAD-E09-WP01-T01-ST01.md`` (#628) and parent
  ``prompts/work-items/UAD-E09-WP01-T01.md`` (#606)
- ``docs/planning/fleet-osquery/fleet-architecture-assessment.md``
- ``collectors/fleet/test_fleet_architecture_assessment.py``
- ``docs/architecture/three-collections.md`` and ``docs/adrs/0002-passive-source-contract.md``

Covers:
- Deliverable layout, unique basename, zero unwanted ``__init__.py`` files,
  stdlib-only offline imports, runtime socket guard, zero secret patterns, and
  deterministic SHA-256 fixture digest
- Complete replay of all 22 ``capability_rows`` (Fleet REST read endpoints,
  Premium vs Free edition gating, prohibited write endpoints, pinned osquery
  5.14.1 tables, and unverified FreeBSD status), both in the full assessment and
  in isolated single-row validation
- Complete replay of all 16 ``inventory_fields`` with explicit source/permission
  bindings and three-collections boundaries (``hardware-serial`` restricted to
  ``user_data`` with ``catalog_target: null``)
- Complete replay of all 9 ``error_dispositions`` and ``classify_http_status``
  boundary/error cases
- Fail-closed refusal invariants on ``validate_document``, ``load_assessment``,
  ``observer_request_allowed``, and ``assert_observer_request``

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-architecture-assessment.json"
)
ASSESSMENT_MODULE_PATH = ROOT / "collectors" / "fleet" / "assessment.py"
PARENT_TEST_PATH = ROOT / "collectors" / "fleet" / "test_fleet_architecture_assessment.py"
SPEC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "fleet-architecture-assessment.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP01-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP01-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"

EXPECTED_FIXTURE_SHA256 = "f19d5760af29fba3b27ae166045c61178f47c5307b0d23fc1472baf3c6c41cb8"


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


assessment_mod = _load_module("uad_e09_wp01_st01_fleet_assessment", ASSESSMENT_MODULE_PATH)
parent_test_mod = _load_module("uad_e09_wp01_t01_fleet_assessment_test", PARENT_TEST_PATH)

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
ROWS_BY_ID: dict[str, dict[str, Any]] = {
    row["id"]: row for row in FIXTURE["capability_rows"]
}
INVENTORY_BY_ID: dict[str, dict[str, Any]] = {
    field["id"]: field for field in FIXTURE["inventory_fields"]
}
ERRORS_BY_STATUS: dict[int, dict[str, Any]] = {
    entry["http_status"]: entry for entry in FIXTURE["error_dispositions"]
}

EXPECTED_CAPABILITY_ROW_IDS = (
    "fleet-hosts-list",
    "fleet-hosts-list-team-filter",
    "fleet-hosts-count",
    "fleet-host-detail",
    "fleet-software-titles",
    "fleet-software-versions",
    "fleet-labels-list",
    "fleet-labels-hosts",
    "fleet-teams-list-premium",
    "fleet-teams-list-free",
    "fleet-host-mdm",
    "fleet-scripts-run",
    "fleet-queries-run",
    "fleet-host-lock",
    "osquery-system-info",
    "osquery-cpu-info",
    "osquery-pci-devices",
    "osquery-deb-packages",
    "osquery-rpm-packages",
    "osquery-apps",
    "osquery-programs",
    "osquery-system-info-freebsd",
)

EXPECTED_ROW_OUTCOMES: dict[str, tuple[str, str, str, tuple[str, ...], str]] = {
    "fleet-hosts-list": ("fleet", "supported", "accepted", ("free", "premium"), "observer"),
    "fleet-hosts-list-team-filter": (
        "fleet",
        "supported-with-gates",
        "accepted",
        ("premium",),
        "observer",
    ),
    "fleet-hosts-count": ("fleet", "supported", "accepted", ("free", "premium"), "observer"),
    "fleet-host-detail": ("fleet", "supported", "accepted", ("free", "premium"), "observer"),
    "fleet-software-titles": (
        "fleet",
        "supported-with-gates",
        "accepted",
        ("free", "premium"),
        "observer",
    ),
    "fleet-software-versions": (
        "fleet",
        "supported",
        "accepted",
        ("free", "premium"),
        "observer",
    ),
    "fleet-labels-list": ("fleet", "supported", "accepted", ("free", "premium"), "observer"),
    "fleet-labels-hosts": ("fleet", "supported", "accepted", ("free", "premium"), "observer"),
    "fleet-teams-list-premium": (
        "fleet",
        "supported-with-gates",
        "accepted",
        ("premium",),
        "observer",
    ),
    "fleet-teams-list-free": (
        "fleet",
        "unsupported",
        "rejected_edition_gated",
        ("free",),
        "observer",
    ),
    "fleet-host-mdm": (
        "fleet",
        "supported-with-gates",
        "accepted",
        ("free", "premium"),
        "observer",
    ),
    "fleet-scripts-run": ("fleet", "prohibited", "prohibited_write", ("n/a",), "none"),
    "fleet-queries-run": ("fleet", "prohibited", "prohibited_write", ("n/a",), "none"),
    "fleet-host-lock": ("fleet", "prohibited", "prohibited_write", ("n/a",), "none"),
    "osquery-system-info": ("osquery", "supported", "accepted", ("n/a",), "unprivileged"),
    "osquery-cpu-info": ("osquery", "supported", "accepted", ("n/a",), "unprivileged"),
    "osquery-pci-devices": ("osquery", "supported", "accepted", ("n/a",), "unprivileged"),
    "osquery-deb-packages": (
        "osquery",
        "supported-with-gates",
        "accepted",
        ("n/a",),
        "unprivileged",
    ),
    "osquery-rpm-packages": (
        "osquery",
        "supported-with-gates",
        "accepted",
        ("n/a",),
        "unprivileged",
    ),
    "osquery-apps": ("osquery", "supported-with-gates", "accepted", ("n/a",), "unprivileged"),
    "osquery-programs": ("osquery", "supported-with-gates", "accepted", ("n/a",), "unprivileged"),
    "osquery-system-info-freebsd": (
        "osquery",
        "not-yet-verified",
        "not-yet-verified",
        ("n/a",),
        "unprivileged",
    ),
}

EXPECTED_INVENTORY_FIELD_IDS = (
    "device-uuid",
    "hostname",
    "os-version",
    "cpu",
    "cpu-cores",
    "memory-bytes",
    "hardware-vendor-model",
    "hardware-serial",
    "pci-devices",
    "deb-packages",
    "rpm-packages",
    "macos-apps",
    "windows-programs",
    "fleet-software",
    "mdm-enrollment",
    "disk-space-encryption",
)

EXPECTED_INVENTORY_TARGETS: dict[str, tuple[str | None, str]] = {
    "device-uuid": (None, "documented"),
    "hostname": (None, "documented"),
    "os-version": (None, "documented"),
    "cpu": ("hardware_catalog", "documented"),
    "cpu-cores": ("hardware_catalog", "documented"),
    "memory-bytes": ("hardware_catalog", "documented"),
    "hardware-vendor-model": ("hardware_catalog", "documented"),
    "hardware-serial": (None, "restricted"),
    "pci-devices": ("hardware_catalog", "documented"),
    "deb-packages": ("software_catalog", "documented"),
    "rpm-packages": ("software_catalog", "documented"),
    "macos-apps": ("software_catalog", "documented"),
    "windows-programs": ("software_catalog", "documented"),
    "fleet-software": ("software_catalog", "documented"),
    "mdm-enrollment": (None, "documented"),
    "disk-space-encryption": (None, "documented"),
}

EXPECTED_ERROR_DISPOSITIONS: dict[int, str] = {
    400: "rejected_invalid_request",
    401: "rejected_auth",
    402: "rejected_edition_gated",
    403: "rejected_permission",
    404: "unknown_target",
    422: "rejected_invalid_request",
    429: "retryable_rate_limited",
    500: "retryable_upstream_error",
    503: "retryable_upstream_error",
}

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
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

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
    }
)


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail fast if any code path attempts outbound socket I/O."""

    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_walk_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    return imported


def _minimal_valid_document(
    *,
    rows: list[dict[str, Any]] | None = None,
    inventory_fields: list[dict[str, Any]] | None = None,
    error_dispositions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "pins": {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"},
        "capability_rows": copy.deepcopy(rows if rows is not None else [FIXTURE["capability_rows"][0]]),
        "inventory_fields": copy.deepcopy(
            inventory_fields
            if inventory_fields is not None
            else [INVENTORY_BY_ID["os-version"]]
        ),
        "error_dispositions": copy.deepcopy(
            error_dispositions if error_dispositions is not None else [FIXTURE["error_dispositions"][0]]
        ),
    }


def _expect_assessment_error(document: Any) -> str:
    with pytest.raises(assessment_mod.AssessmentError) as exc_info:
        assessment_mod.validate_document(document)
    message = str(exc_info.value)
    assert message
    return message


# ------------------------------------------------------------------ layout & hygiene


def test_deliverables_exist_and_no_unwanted_init_files() -> None:
    for required_path in (
        FIXTURE_PATH,
        ASSESSMENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SPEC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0002_PATH,
    ):
        assert required_path.is_file(), f"missing required file: {required_path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "fleet",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_stdlib_only_offline_imports_and_synthetic_hygiene() -> None:
    module_imports = _imported_top_level_modules(ASSESSMENT_MODULE_PATH)
    parent_imports = _imported_top_level_modules(PARENT_TEST_PATH)
    assert not (module_imports & FORBIDDEN_OFFLINE_IMPORTS)
    assert not (parent_imports & FORBIDDEN_OFFLINE_IMPORTS)

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert digest == EXPECTED_FIXTURE_SHA256

    raw_text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert _walk_keys(FIXTURE).isdisjoint(FORBIDDEN_CREDENTIAL_KEYS)


# ------------------------------------------------------------------ spec & doc alignment


def test_fixture_validates_and_matches_spec_and_summary() -> None:
    loaded = assessment_mod.load_assessment(FIXTURE_PATH)
    from_dict = assessment_mod.validate_document(FIXTURE)
    assert loaded == from_dict
    assert loaded.schema_version == assessment_mod.SCHEMA_VERSION == "1.0.0"
    assert loaded.pins == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}

    summary = assessment_mod.summarize(loaded)
    assert summary == {
        "rows": 22,
        "pins": {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"},
        "inventory_fields": 16,
        "by_source": {"fleet": 14, "osquery": 8},
        "by_support_status": {
            "not-yet-verified": 1,
            "prohibited": 3,
            "supported": 9,
            "supported-with-gates": 8,
            "unsupported": 1,
        },
        "by_disposition": {
            "accepted": 17,
            "not-yet-verified": 1,
            "prohibited_write": 3,
            "rejected_edition_gated": 1,
        },
        "by_edition": {"free": 9, "n/a": 11, "premium": 10},
        "by_catalog_target": {
            "hardware_catalog": 5,
            "none": 6,
            "software_catalog": 5,
        },
    }

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    assert "no endpoint in this assessment is assumed live" in " ".join(spec_text.split())
    assert parent_test_mod._markdown_block(
        spec_text, "GENERATED ASSESSMENT TABLE"
    ) == assessment_mod.render_table(loaded)
    assert parent_test_mod._markdown_block(
        spec_text, "GENERATED INVENTORY TABLE"
    ) == assessment_mod.render_inventory_table(loaded)
    assert parent_test_mod._json_block(spec_text, "SUMMARY") == summary
    assert parent_test_mod._json_block(spec_text, "EXAMPLE ROW") == ROWS_BY_ID["fleet-host-mdm"]

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections


# ------------------------------------------------------------------ capability row replay


def test_capability_row_id_order_and_completeness() -> None:
    assert tuple(row["id"] for row in FIXTURE["capability_rows"]) == EXPECTED_CAPABILITY_ROW_IDS
    assert set(ROWS_BY_ID) == set(EXPECTED_ROW_OUTCOMES)


@pytest.mark.parametrize("row_id", EXPECTED_CAPABILITY_ROW_IDS)
def test_replay_capability_row(row_id: str) -> None:
    raw_row = ROWS_BY_ID[row_id]
    expected_source, expected_status, expected_disposition, expected_edition, expected_perm = (
        EXPECTED_ROW_OUTCOMES[row_id]
    )

    isolated = assessment_mod.validate_document(_minimal_valid_document(rows=[raw_row]))
    assert len(isolated.rows) == 1
    row = isolated.rows[0]

    assert row.id == row_id
    assert row.source == expected_source
    assert row.pinned_version == assessment_mod.PINS[expected_source]
    assert row.support_status == expected_status
    assert row.disposition == expected_disposition
    assert row.edition == expected_edition
    assert row.permission == expected_perm
    assert row.evidence

    if row.source == "fleet":
        assert row.surface == "rest-api"
        assert row.spec_path is None
        method, path = row.operation.split(" ", 1)
        if row.support_status == "prohibited":
            assert method != "GET"
            assert not assessment_mod.observer_request_allowed(method, path)
            with pytest.raises(assessment_mod.ObserverBoundaryError):
                assessment_mod.assert_observer_request(method, path)
        else:
            assert method == "GET"
            assert assessment_mod.observer_request_allowed(method, path)
            assessment_mod.assert_observer_request(method, path)
    else:
        assert row.surface == "osquery-table"
        assert row.spec_path is not None
        assert row.management_profile == "osquery-agent"
        if row.operation in parent_test_mod.PINNED_OSQUERY_TABLES and row.support_status != "not-yet-verified":
            pinned = parent_test_mod.PINNED_OSQUERY_TABLES[row.operation]
            assert row.spec_path == pinned["spec_path"]
            assert set(row.os) == pinned["os"]


def test_edition_gating_and_unverified_freebsd_invariants() -> None:
    loaded = assessment_mod.load_assessment(FIXTURE_PATH)
    by_id = {row.id: row for row in loaded.rows}

    free_teams = by_id["fleet-teams-list-free"]
    premium_teams = by_id["fleet-teams-list-premium"]
    assert free_teams.operation == premium_teams.operation == "GET /api/v1/fleet/teams"
    assert free_teams.support_status == "unsupported"
    assert free_teams.disposition == "rejected_edition_gated"
    assert assessment_mod.classify_http_status(402) == free_teams.disposition
    assert premium_teams.support_status == "supported-with-gates"
    assert premium_teams.disposition == "accepted"
    assert "edition:premium" in premium_teams.gates

    freebsd = by_id["osquery-system-info-freebsd"]
    assert freebsd.os == ("freebsd",)
    assert freebsd.support_status == "not-yet-verified"
    assert freebsd.disposition == "not-yet-verified"

    for prohibited_id in ("fleet-scripts-run", "fleet-queries-run", "fleet-host-lock"):
        row = by_id[prohibited_id]
        assert row.support_status == "prohibited"
        assert row.disposition == "prohibited_write"
        assert row.management_profile == "none"
        assert row.permission == "none"
        assert row.edition == ("n/a",)


# ------------------------------------------------------------------ inventory field replay


def test_inventory_field_id_order_and_completeness() -> None:
    assert (
        tuple(field["id"] for field in FIXTURE["inventory_fields"])
        == EXPECTED_INVENTORY_FIELD_IDS
    )
    assert set(INVENTORY_BY_ID) == set(EXPECTED_INVENTORY_TARGETS)


@pytest.mark.parametrize("field_id", EXPECTED_INVENTORY_FIELD_IDS)
def test_replay_inventory_field(field_id: str) -> None:
    raw_field = INVENTORY_BY_ID[field_id]
    expected_target, expected_status = EXPECTED_INVENTORY_TARGETS[field_id]

    osquery_tables = {
        source["field"].split(".", 1)[0]
        for source in raw_field["sources"]
        if source["surface"] == "osquery"
    }
    backing_rows = [
        row
        for row in FIXTURE["capability_rows"]
        if row["source"] == "osquery"
        and row["operation"] in osquery_tables
        and row["support_status"] != "not-yet-verified"
    ]
    if not backing_rows:
        backing_rows = [FIXTURE["capability_rows"][0]]

    isolated = assessment_mod.validate_document(
        _minimal_valid_document(rows=backing_rows, inventory_fields=[raw_field])
    )
    field = isolated.inventory_fields[0]
    assert field.id == field_id
    assert field.catalog_target == expected_target
    assert field.status == expected_status
    assert field.sources

    if field.status == "restricted":
        assert field.catalog_target is None

    for source in field.sources:
        if source.surface == "fleet":
            assert source.permission == "observer"
        else:
            assert source.surface == "osquery"
            assert source.permission in {"unprivileged", "root", "system"}
            assert source.field.split(".", 1)[0] in osquery_tables


# ------------------------------------------------------------------ error disposition replay


def test_error_disposition_coverage_and_sorting() -> None:
    loaded = assessment_mod.load_assessment(FIXTURE_PATH)
    assert {entry.http_status: entry.disposition for entry in loaded.error_dispositions} == (
        EXPECTED_ERROR_DISPOSITIONS
    )
    statuses = [entry.http_status for entry in loaded.error_dispositions]
    assert statuses == sorted(statuses)


@pytest.mark.parametrize("http_status", sorted(EXPECTED_ERROR_DISPOSITIONS))
def test_replay_error_disposition(http_status: int) -> None:
    entry = ERRORS_BY_STATUS[http_status]
    expected_disposition = EXPECTED_ERROR_DISPOSITIONS[http_status]
    assert entry["disposition"] == expected_disposition
    assert assessment_mod.classify_http_status(http_status) == expected_disposition

    isolated = assessment_mod.validate_document(
        _minimal_valid_document(error_dispositions=[entry])
    )
    assert isolated.error_dispositions[0].http_status == http_status
    assert isolated.error_dispositions[0].disposition == expected_disposition


@pytest.mark.parametrize(
    ("http_status", "expected"),
    [
        (100, "rejected_unexpected_status"),
        (200, "accepted"),
        (201, "rejected_unexpected_status"),
        (204, "rejected_unexpected_status"),
        (301, "rejected_unexpected_status"),
        (302, "rejected_unexpected_status"),
        (405, "rejected_unexpected_status"),
        (418, "rejected_unexpected_status"),
        (451, "rejected_unexpected_status"),
        (502, "retryable_upstream_error"),
        (504, "retryable_upstream_error"),
        (599, "retryable_upstream_error"),
    ],
)
def test_classify_http_status_boundaries(http_status: int, expected: str) -> None:
    assert assessment_mod.classify_http_status(http_status) == expected


@pytest.mark.parametrize("invalid_status", [-1, 0, 99, 600, True, False, "200", 200.0, None])
def test_classify_http_status_rejects_invalid_inputs(invalid_status: Any) -> None:
    with pytest.raises(assessment_mod.AssessmentError):
        assessment_mod.classify_http_status(invalid_status)


# ------------------------------------------------------------------ observer guard & refusals


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/v1/fleet/hosts"),
        ("get", "/api/v1/fleet/hosts?page=0&per_page=100"),
        ("GET", "/api/v1/fleet/hosts?query=https://example.invalid"),
        ("GET", "/api/v1/fleet/software/titles"),
        ("GET", "/api/v1/fleet/labels/1/hosts"),
    ],
)
def test_observer_request_allows_read_only_fleet_paths(method: str, path: str) -> None:
    assert assessment_mod.observer_request_allowed(method, path) is True
    assessment_mod.assert_observer_request(method, path)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/v1/fleet/hosts"),
        ("PUT", "/api/v1/fleet/hosts/1"),
        ("PATCH", "/api/v1/fleet/hosts/1"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("HEAD", "/api/v1/fleet/hosts"),
        ("POST", "/api/v1/fleet/scripts/run"),
        ("POST", "/api/v1/fleet/queries/1/run"),
        ("POST", "/api/v1/fleet/hosts/1/lock"),
        ("GET", "/api/v1/fleet"),
        ("GET", "/api/v1/osquery/log"),
        ("GET", "https://fleet.example.invalid/api/v1/fleet/hosts"),
        ("GET", "/api/v1/fleet/hosts://evil"),
        ("GET", "/api/v1/fleet/../admin"),
        ("GET", "/api/v1/fleet/./hosts"),
        ("GET", "/api/v1/fleet/hosts\nX-Injected: 1"),
        ("GET", "/api/v1/fleet/hosts?a=1 2"),
        (123, "/api/v1/fleet/hosts"),
        ("GET", None),
    ],
)
def test_observer_request_refuses_mutations_traversal_and_off_prefix(
    method: Any, path: Any
) -> None:
    assert assessment_mod.observer_request_allowed(method, path) is False
    with pytest.raises(assessment_mod.ObserverBoundaryError):
        assessment_mod.assert_observer_request(method, path)


def test_validate_document_negative_and_refusal_invariants() -> None:
    base = copy.deepcopy(FIXTURE)

    # Top-level structure & version/pin mismatches
    assert _expect_assessment_error(["not", "a", "dict"])
    missing_top = copy.deepcopy(base)
    del missing_top["error_dispositions"]
    assert _expect_assessment_error(missing_top)

    extra_top = copy.deepcopy(base)
    extra_top["unexpected"] = True
    assert _expect_assessment_error(extra_top)

    assert _expect_assessment_error({**base, "schema_version": "2.0.0"})
    assert _expect_assessment_error({**base, "pins": {"fleet": "fleet-v4.62.0"}})
    assert _expect_assessment_error(
        {**base, "pins": {"fleet": "fleet-v4.61.0", "osquery": "5.14.1"}}
    )
    assert _expect_assessment_error({**base, "capability_rows": []})
    assert _expect_assessment_error({**base, "inventory_fields": []})
    assert _expect_assessment_error({**base, "error_dispositions": []})

    # Row id format & uniqueness
    bad_id = copy.deepcopy(base)
    bad_id["capability_rows"][0]["id"] = "Fleet_Hosts"
    assert _expect_assessment_error(bad_id)

    dup_id = copy.deepcopy(base)
    dup_id["capability_rows"][1]["id"] = dup_id["capability_rows"][0]["id"]
    assert _expect_assessment_error(dup_id)

    # Source / surface / edition / spec_path / profile / permission invariants
    surface_mismatch = copy.deepcopy(base)
    surface_mismatch["capability_rows"][0]["surface"] = "osquery-table"
    assert _expect_assessment_error(surface_mismatch)

    fleet_na_non_prohibited = copy.deepcopy(base)
    fleet_na_non_prohibited["capability_rows"][0]["edition"] = ["n/a"]
    assert _expect_assessment_error(fleet_na_non_prohibited)

    fleet_with_spec_path = copy.deepcopy(base)
    fleet_with_spec_path["capability_rows"][0]["spec_path"] = "specs/system_info.table"
    assert _expect_assessment_error(fleet_with_spec_path)

    fleet_write_with_observer = copy.deepcopy(base)
    fleet_write_with_observer["capability_rows"][0]["operation"] = "POST /api/v1/fleet/hosts"
    assert _expect_assessment_error(fleet_write_with_observer)

    fleet_get_prohibited = copy.deepcopy(base)
    fleet_get_prohibited["capability_rows"][0]["support_status"] = "prohibited"
    fleet_get_prohibited["capability_rows"][0]["disposition"] = "prohibited_write"
    assert _expect_assessment_error(fleet_get_prohibited)

    accepted_none_perm = copy.deepcopy(base)
    accepted_none_perm["capability_rows"][0]["permission"] = "none"
    assert _expect_assessment_error(accepted_none_perm)

    # osquery invariants
    osq_idx = next(
        i for i, r in enumerate(base["capability_rows"]) if r["id"] == "osquery-system-info"
    )
    osq_bad_edition = copy.deepcopy(base)
    osq_bad_edition["capability_rows"][osq_idx]["edition"] = ["free"]
    assert _expect_assessment_error(osq_bad_edition)

    osq_any_os = copy.deepcopy(base)
    osq_any_os["capability_rows"][osq_idx]["os"] = ["any"]
    assert _expect_assessment_error(osq_any_os)

    osq_bad_spec = copy.deepcopy(base)
    osq_bad_spec["capability_rows"][osq_idx]["spec_path"] = "system_info.table"
    assert _expect_assessment_error(osq_bad_spec)

    osq_bad_profile = copy.deepcopy(base)
    osq_bad_profile["capability_rows"][osq_idx]["management_profile"] = "observer-api-token"
    assert _expect_assessment_error(osq_bad_profile)

    osq_bad_perm = copy.deepcopy(base)
    osq_bad_perm["capability_rows"][osq_idx]["permission"] = "observer"
    assert _expect_assessment_error(osq_bad_perm)

    # Evidence & gates invariants
    non_upstream_evidence = copy.deepcopy(base)
    non_upstream_evidence["capability_rows"][0]["evidence"] = [
        {"kind": "project-doc", "ref": "docs/example.md"}
    ]
    assert _expect_assessment_error(non_upstream_evidence)

    pipe_in_evidence = copy.deepcopy(base)
    pipe_in_evidence["capability_rows"][0]["evidence"][0]["ref"] = "bad | ref"
    assert _expect_assessment_error(pipe_in_evidence)

    insecure_url = copy.deepcopy(base)
    insecure_url["capability_rows"][0]["evidence"][0]["url"] = "http://example.invalid/doc"
    assert _expect_assessment_error(insecure_url)

    bad_premium_gate = copy.deepcopy(base)
    bad_premium_gate["capability_rows"][0]["gates"] = ["edition:premium"]
    assert _expect_assessment_error(bad_premium_gate)

    bad_os_gate = copy.deepcopy(base)
    bad_os_gate["capability_rows"][osq_idx]["gates"] = ["os:freebsd"]
    assert _expect_assessment_error(bad_os_gate)

    # Unverified / prohibited disposition invariants
    unverified_accepted = copy.deepcopy(base)
    freebsd = next(
        row for row in unverified_accepted["capability_rows"] if "freebsd" in row["os"]
    )
    freebsd["disposition"] = "accepted"
    assert _expect_assessment_error(unverified_accepted)

    # Inventory field invariants
    restricted_catalog = copy.deepcopy(base)
    serial = next(
        f for f in restricted_catalog["inventory_fields"] if f["id"] == "hardware-serial"
    )
    serial["catalog_target"] = "hardware_catalog"
    assert _expect_assessment_error(restricted_catalog)

    unassessed_table = copy.deepcopy(base)
    unassessed_table["inventory_fields"][0]["sources"].append(
        {"surface": "osquery", "field": "os_version.name", "permission": "unprivileged"}
    )
    assert _expect_assessment_error(unassessed_table)

    dup_field_id = copy.deepcopy(base)
    dup_field_id["inventory_fields"][1]["id"] = dup_field_id["inventory_fields"][0]["id"]
    assert _expect_assessment_error(dup_field_id)

    bad_field_pipe = copy.deepcopy(base)
    bad_field_pipe["inventory_fields"][0]["sources"][0]["field"] = "host|uuid"
    assert _expect_assessment_error(bad_field_pipe)

    # Error disposition invariants
    dup_http = copy.deepcopy(base)
    dup_http["error_dispositions"].append(dict(dup_http["error_dispositions"][0]))
    assert _expect_assessment_error(dup_http)

    mismatched_http = copy.deepcopy(base)
    mismatched_http["error_dispositions"][0]["disposition"] = "accepted"
    assert _expect_assessment_error(mismatched_http)


def test_load_assessment_rejects_missing_and_malformed_files() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        broken = tmp_path / "broken-placeholder.json"
        broken.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(assessment_mod.AssessmentError):
            assessment_mod.load_assessment(broken)

        with pytest.raises(assessment_mod.AssessmentError):
            assessment_mod.load_assessment(tmp_path / "missing-placeholder.json")
