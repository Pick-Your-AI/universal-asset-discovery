"""Offline contract tests for UAD-E09-WP04-T01-ST01 (#673).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/osquery-integration.json`` against the real
osquery integration adapter at
``collectors/osquery/osquery-integration/osquery_adapter.py`` and policy module
at ``collectors/osquery/osquery-integration/osquery_policy.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets,
  Apache-2.0 / GPL-2.0-only notice separation, and exact SHA-256 fixture
  digest matching the planning doc.
- Replays all 22 planned fixture cases (allowed tables, empty result, table
  absent, permission denied, synthetic disallowed query shapes, restricted
  column rejection/scrubbing, privileged deferred tables, malformed payloads,
  and OS verification gates) while patching ``builtins.open`` and ``socket``
  to prove zero extra open calls and zero network activity.
- Verifies ST01 acceptance invariants and edge cases against the real module:
  * ``recorded-log`` (``status``+``rows``, ``columns``, ``snapshot``) and
    ``sandbox-json`` list payloads
  * Table absent (``no such table`` -> ``unsupported_for_os``) and permission
    denied (``Operation not permitted`` / TCC -> ``os_permission_limited``)
  * Unsupported/privileged tables represented as ``not_collected``
  * No custom scripts, arbitrary SQL, wildcards, comments, or restricted
    columns/secrets collected
  * ``schemas/observations/v1.json`` envelope conformance and three-collection
    boundaries (``user_data`` vs ``hardware_catalog`` vs ``software_catalog``)
  * Missing columns, ``MAX_ROWS`` capping, and fail-closed fixture validation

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
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "osquery").is_dir(), "collectors/osquery marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "osquery-integration.json"
)
INTEGRATION_DIR = ROOT / "collectors" / "osquery" / "osquery-integration"
POLICY_PATH = INTEGRATION_DIR / "osquery_policy.py"
ADAPTER_PATH = INTEGRATION_DIR / "osquery_adapter.py"
PARENT_TEST_PATH = INTEGRATION_DIR / "test_osquery_integration.py"
NOTICE_PATH = INTEGRATION_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "osquery-integration.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP04-T01-ST01.md"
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


# osquery_adapter imports `osquery_policy` by name, so register policy first.
policy = _load_module("osquery_policy", POLICY_PATH)
adapter = _load_module("osquery_adapter", ADAPTER_PATH)

EXPECTED_CASE_IDS = (
    "allowed-system-info",
    "allowed-deb-packages",
    "allowed-pci-devices",
    "empty-result",
    "table-absent",
    "permission-denied",
    "disallowed-write",
    "disallowed-star",
    "disallowed-union",
    "disallowed-multi-statement",
    "disallowed-comment",
    "disallowed-pragma",
    "disallowed-unlisted-table",
    "disallowed-restricted-column",
    "disallowed-where",
    "disallowed-limit",
    "privileged-deferred",
    "restricted-column-dropped",
    "malformed-recorded",
    "unknown-os",
    "unsupported-os",
    "allowed-limit",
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
RAW_FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
FIXTURE: dict[str, Any] = adapter.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)


def _collect_isolated(case: dict[str, Any]) -> Any:
    """Replay one case while asserting no open() or socket calls occur."""
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected open call during collect")
    ):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ):
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected network connection"),
            ):
                return adapter.collect(case)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        POLICY_PATH,
        ADAPTER_PATH,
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
        ROOT / "collectors" / "osquery",
        INTEGRATION_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    for py_path in (POLICY_PATH, ADAPTER_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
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


def test_fixture_metadata_capabilities_notice_and_doc_sync() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["osquery"] == {
        "pin": "5.14.1",
        "schema_url": "https://osquery.io/schema/",
    }
    assert FIXTURE["license"] == {
        "expression": "Apache-2.0 OR GPL-2.0-only",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert policy.SELECTED_LICENSE_ROUTE is None

    notice_text = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "No upstream osquery source", "separate"):
        assert token in notice_text

    caps = FIXTURE["capabilities"]
    expected_caps = policy.capabilities()
    assert caps["read_only"] is True
    assert caps["statements"] == ["SELECT"]
    assert caps["max_rows"] == 1000
    assert caps["max_limit"] == 1000
    assert caps["tables"] == expected_caps["tables"]
    assert caps["deferred_tables"] == expected_caps["deferred_tables"]
    assert {d["table"] for d in caps["deferred_tables"]} == {
        "alf",
        "listening_ports",
        "processes",
        "suid_bin",
    }
    for table in caps["tables"]:
        assert table["permission"] == "unprivileged"
        assert not set(table["columns"]) & set(table["restricted"])

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert adapter.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = adapter.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "osquery-integration.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == adapter.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == adapter.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    run_1 = adapter.replay(FIXTURE)
    run_2 = adapter.replay(FIXTURE)
    assert run_1 == run_2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = copy.deepcopy(CASES_BY_ID[case_id])
    expected = case["expected"]

    result = _collect_isolated(case)
    assert result.case_id == case_id
    assert result.disposition == expected["disposition"]
    assert result.table == expected["table"]
    assert list(result.columns) == expected["columns"]
    assert list(result.dropped_columns) == expected["dropped_columns"]
    assert [dict(row) for row in result.rows] == expected["rows"]

    # Invariant: restricted columns never appear in emitted columns or rows.
    if result.table in policy.TABLE_POLICIES:
        restricted = policy.TABLE_POLICIES[result.table].restricted
        assert not (set(result.columns) & restricted)
        for row in result.rows:
            assert not (set(row) & restricted)

    # Invariant: non-accepted cases never emit rows or columns.
    if expected["disposition"] not in {
        adapter.ACCEPTED,
        adapter.ACCEPTED_EMPTY,
        adapter.ACCEPTED_PARTIAL,
    }:
        assert result.rows == ()
        assert result.columns == ()


# ----------------------------------------------------------- ST01 category & invariant checks


def test_st01_allowed_tables_empty_table_absent_and_permission_denied() -> None:
    # Allowed recorded-log (status + rows), sandbox-json (list), and columns-dict shapes.
    sys_res = _collect_isolated(CASES_BY_ID["allowed-system-info"])
    assert sys_res.disposition == adapter.ACCEPTED
    assert sys_res.detail is None
    assert sys_res.rows[0]["hostname"] == "synthetic-mac"

    deb_res = _collect_isolated(CASES_BY_ID["allowed-deb-packages"])
    assert deb_res.disposition == adapter.ACCEPTED
    assert len(deb_res.rows) == 2

    pci_res = _collect_isolated(CASES_BY_ID["allowed-pci-devices"])
    assert pci_res.disposition == adapter.ACCEPTED
    assert pci_res.rows[0]["pci_slot"] == "0000:00:02.0"

    limit_res = _collect_isolated(CASES_BY_ID["allowed-limit"])
    assert limit_res.disposition == adapter.ACCEPTED
    assert limit_res.rows == ({"hostname": "synthetic-linux"},)

    # Empty result is accepted_empty and never infers software is uninstalled.
    empty_res = _collect_isolated(CASES_BY_ID["empty-result"])
    assert empty_res.disposition == adapter.ACCEPTED_EMPTY
    assert empty_res.rows == ()
    assert empty_res.detail == "empty result set"

    # Table absent: runtime "no such table" and OS-gate unsupported_for_os.
    absent_res = _collect_isolated(CASES_BY_ID["table-absent"])
    assert absent_res.disposition == adapter.UNSUPPORTED_FOR_OS
    assert absent_res.table == "deb_packages"
    assert absent_res.detail == "no such table: deb_packages"
    assert absent_res.rows == ()

    unsup_res = _collect_isolated(CASES_BY_ID["unsupported-os"])
    assert unsup_res.disposition == adapter.UNSUPPORTED_FOR_OS
    assert unsup_res.table == "rpm_packages"
    assert unsup_res.rows == ()

    # Permission denied: TCC / operation not permitted preserves raw message.
    perm_res = _collect_isolated(CASES_BY_ID["permission-denied"])
    assert perm_res.disposition == adapter.OS_PERMISSION_LIMITED
    assert perm_res.table == "apps"
    assert perm_res.detail == "Operation not permitted: TCC denied access"
    assert perm_res.rows == ()


def test_st01_disallowed_shapes_privileged_deferred_and_secret_scrubbing() -> None:
    disallowed_shape_ids = (
        "disallowed-write",
        "disallowed-star",
        "disallowed-union",
        "disallowed-multi-statement",
        "disallowed-comment",
        "disallowed-pragma",
        "disallowed-unlisted-table",
        "disallowed-where",
        "disallowed-limit",
    )
    for cid in disallowed_shape_ids:
        res = _collect_isolated(CASES_BY_ID[cid])
        assert res.disposition == adapter.REJECTED_QUERY_SHAPE, cid
        assert res.rows == ()

    restricted_query = _collect_isolated(CASES_BY_ID["disallowed-restricted-column"])
    assert restricted_query.disposition == adapter.REJECTED_RESTRICTED_COLUMN
    assert restricted_query.table == "system_info"
    assert restricted_query.rows == ()

    # Unsupported/privileged table represented as not_collected.
    priv_res = _collect_isolated(CASES_BY_ID["privileged-deferred"])
    assert priv_res.disposition == adapter.NOT_COLLECTED
    assert priv_res.table == "processes"
    assert priv_res.rows == ()
    for deferred_table in policy.DEFERRED_TABLES:
        d_res = _collect_isolated(
            {
                "id": f"deferred-{deferred_table}",
                "kind": "recorded-log",
                "os": "linux",
                "query": f"SELECT pid FROM {deferred_table};",
                "recorded": {"status": 0, "rows": [{"pid": 1}]},
            }
        )
        assert d_res.disposition == adapter.NOT_COLLECTED
        assert d_res.table == deferred_table
        assert d_res.rows == ()

    # Unexpected restricted columns in recorded payload are scrubbed before output.
    scrub_res = _collect_isolated(CASES_BY_ID["restricted-column-dropped"])
    assert scrub_res.disposition == adapter.ACCEPTED_PARTIAL
    assert scrub_res.dropped_columns == ("board_serial", "hardware_serial")
    assert scrub_res.rows == (
        {"hostname": "synthetic-linux", "cpu_brand": "Synthetic CPU"},
    )
    serialized = json.dumps(dataclasses.asdict(scrub_res))
    serialized_rows = json.dumps(scrub_res.rows)
    assert "SYNTHETIC-SERIAL" not in serialized
    assert "SYNTHETIC-BOARD" not in serialized
    assert "hardware_serial" not in serialized_rows
    assert "board_serial" not in serialized_rows

    # Malformed recorded payload and unverified OS fail closed.
    malformed_res = _collect_isolated(CASES_BY_ID["malformed-recorded"])
    assert malformed_res.disposition == adapter.REJECTED_UNEXPECTED_RESULT
    assert malformed_res.rows == ()

    unknown_os_res = _collect_isolated(CASES_BY_ID["unknown-os"])
    assert unknown_os_res.disposition == adapter.NOT_YET_VERIFIED
    assert unknown_os_res.rows == ()


def test_st01_observation_envelopes_and_three_collection_contract() -> None:
    allowed_keys = set(OBSERVATION_SCHEMA["properties"])
    required_keys = set(OBSERVATION_SCHEMA["required"])

    sys_res = _collect_isolated(CASES_BY_ID["allowed-system-info"])
    obs_ok = adapter.build_observation(
        sys_res,
        0,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observation_id="10000000-0000-4000-8000-000000000003",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
        collector_version="osquery-integration-1",
    )
    assert required_keys <= set(obs_ok)
    assert set(obs_ok) <= allowed_keys
    assert obs_ok["schema_version"] == "1.0.0"
    assert obs_ok["source_record_id"].startswith("osquery:system_info:")
    assert obs_ok["catalog_id"] is None
    assert obs_ok["match_confidence"] is None
    assert obs_ok["quality"] == {"state": "observed", "reasons": []}
    for uuid_key in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(obs_ok[uuid_key])

    scrub_res = _collect_isolated(CASES_BY_ID["restricted-column-dropped"])
    obs_partial = adapter.build_observation(
        scrub_res,
        0,
        source_id="10000000-0000-4000-8000-000000000001",
        device_id="10000000-0000-4000-8000-000000000002",
        observation_id="10000000-0000-4000-8000-000000000004",
        observed_at="2026-01-01T00:00:00Z",
        ingested_at="2026-01-01T00:00:01Z",
        collector_version="osquery-integration-1",
    )
    assert required_keys <= set(obs_partial)
    assert set(obs_partial) <= allowed_keys
    assert obs_partial["quality"]["state"] == "partial"
    assert obs_partial["quality"]["reasons"]
    serialized = json.dumps(obs_partial)
    assert "SYNTHETIC-SERIAL" not in serialized
    assert "SYNTHETIC-BOARD" not in serialized

    # Non-accepted or empty results cannot produce observation envelopes.
    for cid in (
        "empty-result",
        "table-absent",
        "permission-denied",
        "privileged-deferred",
        "disallowed-write",
        "malformed-recorded",
    ):
        res = _collect_isolated(CASES_BY_ID[cid])
        with pytest.raises(adapter.IntegrationError):
            adapter.build_observation(
                res,
                0,
                source_id="10000000-0000-4000-8000-000000000001",
                device_id="10000000-0000-4000-8000-000000000002",
                observation_id="10000000-0000-4000-8000-000000000005",
                observed_at="2026-01-01T00:00:00Z",
                ingested_at="2026-01-01T00:00:01Z",
                collector_version="osquery-integration-1",
            )


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_policy_and_adapter_boundaries() -> None:
    # Restricted columns across other tables fail closed.
    for sql, os_name in (
        ("SELECT environment FROM apps;", "macos"),
        ("SELECT board_serial FROM system_info;", "linux"),
        ("SELECT identifying_number FROM programs;", "windows"),
        ("SELECT uninstall_string FROM programs;", "windows"),
    ):
        dec = policy.evaluate_query(sql, os_name)
        assert dec.disposition == policy.REJECTED_RESTRICTED_COLUMN, sql

    # Disallowed SQL constructs, NUL bytes, block comments, duplicates, expressions, limits.
    for bad_sql in (
        "",
        "   ",
        123,
        "SELECT hostname\x00 FROM system_info;",
        "SELECT hostname /* comment */ FROM system_info;",
        "SELECT hostname, hostname FROM system_info;",
        "SELECT COUNT(hostname) FROM system_info;",
        "SELECT hostname FROM system_info ORDER BY hostname;",
        "SELECT hostname FROM system_info GROUP BY hostname;",
        "SELECT hostname FROM system_info JOIN cpu_info;",
        "SELECT hostname FROM system_info EXCEPT SELECT name FROM apps;",
        "SELECT hostname FROM system_info INTERSECT SELECT name FROM apps;",
        "WITH cte AS (SELECT hostname FROM system_info) SELECT hostname FROM cte;",
        "ATTACH DATABASE '/tmp/test.db' AS aux;",
        "SELECT hostname FROM system_info LIMIT 0;",
        "SELECT hostname FROM system_info LIMIT 1001;",
        "SELECT nonexistent_col FROM system_info;",
    ):
        dec = policy.evaluate_query(bad_sql, "linux")
        assert dec.disposition == policy.REJECTED_QUERY_SHAPE, repr(bad_sql)

    # Table-qualified allowed column is accepted; os=None skips OS gate.
    qual_dec = policy.evaluate_query("SELECT system_info.hostname FROM system_info;", None)
    assert qual_dec.disposition == policy.ACCEPTED
    assert qual_dec.columns == ("hostname",)

    # Snapshot shape, missing column partial marking, and MAX_ROWS truncation.
    snap_res = _collect_isolated(
        {
            "id": "snapshot-missing-col",
            "kind": "recorded-log",
            "os": "linux",
            "query": "SELECT hostname, uuid FROM system_info;",
            "recorded": {"snapshot": [{"hostname": "synthetic-host-only"}]},
        }
    )
    assert snap_res.disposition == adapter.ACCEPTED_PARTIAL
    assert snap_res.rows == ({"hostname": "synthetic-host-only", "uuid": None},)
    assert snap_res.detail == "missing_column:uuid"

    capped_rows = [{"hostname": f"synthetic-host-{i}"} for i in range(policy.MAX_ROWS + 5)]
    capped_res = _collect_isolated(
        {
            "id": "capped-rows",
            "kind": "sandbox-json",
            "os": "linux",
            "query": "SELECT hostname FROM system_info;",
            "recorded": capped_rows,
        }
    )
    assert capped_res.disposition == adapter.ACCEPTED_PARTIAL
    assert len(capped_res.rows) == policy.MAX_ROWS
    assert "row_limit" in (capped_res.detail or "")

    # Error payload classification: timeout vs permission vs generic error.
    for msg, expected_disp in (
        ("query timed out after 5s", adapter.RETRYABLE_RUNTIME_ERROR),
        ("TCC access denied", adapter.OS_PERMISSION_LIMITED),
        ("no such table: deb_packages", adapter.UNSUPPORTED_FOR_OS),
        ("unexpected internal error", adapter.REJECTED_UNEXPECTED_RESULT),
    ):
        err_res = _collect_isolated(
            {
                "id": "err-case",
                "kind": "recorded-log",
                "os": "linux",
                "query": "SELECT hostname FROM system_info;",
                "recorded": {"error": msg},
            }
        )
        assert err_res.disposition == expected_disp
        assert err_res.detail == msg


def test_edge_cases_fixture_validation_and_observation_errors_fail_closed() -> None:
    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("capabilities"), "missing required fields"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc["osquery"].__setitem__("pin", "5.13.0"), "5.14.1"),
        (lambda doc: doc["license"].__setitem__("selected_route", "Apache-2.0"), "no license route"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "false"),
        (lambda doc: doc["capabilities"]["tables"][0].__setitem__("permission", "root"), "expected"),
        (lambda doc: doc["cases"][0].__setitem__("id", "Invalid_Id"), "kebab-case"),
        (lambda doc: doc["cases"][0]["tags"].append("unknown-tag"), "unsupported tag"),
        (lambda doc: doc["cases"][0]["expected"].__setitem__("disposition", "bad"), "unsupported disposition"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(RAW_FIXTURE)
        mutator(mutated)
        with pytest.raises(adapter.IntegrationError) as exc_info:
            adapter.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    sys_res = _collect_isolated(CASES_BY_ID["allowed-system-info"])
    with pytest.raises(adapter.IntegrationError, match="out of range"):
        adapter.build_observation(
            sys_res,
            99,
            source_id="10000000-0000-4000-8000-000000000001",
            device_id="10000000-0000-4000-8000-000000000002",
            observation_id="10000000-0000-4000-8000-000000000003",
            observed_at="2026-01-01T00:00:00Z",
            ingested_at="2026-01-01T00:00:01Z",
            collector_version="osquery-integration-1",
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        missing = Path(tmpdir) / "missing.json"
        with pytest.raises(adapter.IntegrationError, match="cannot read fixture"):
            adapter.load_fixture(missing)
