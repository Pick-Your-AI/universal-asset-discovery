"""Offline tests for optional, privacy-minimized user account discovery (#658).

Stdlib-only; runs under the repository's pytest command with zero network,
zero host scans and zero extra file opens during replay.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

_MODULE_PATH = HERE / "e09_wp11_user_account_discovery.py"
_SPEC = importlib.util.spec_from_file_location(
    "e09_wp11_user_account_discovery", _MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)

FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/user-account-discovery.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/user-account-discovery.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas/observations/v1.json"


def _fixture():
    return mod.load_fixture(FIXTURE_PATH)


def _document():
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _expect_error(document):
    try:
        mod.validate_fixture(document)
    except mod.UserDiscoveryError as exc:
        return str(exc)
    raise AssertionError("expected UserDiscoveryError")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_synthetic_and_pinned():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pins"] == {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}
    assert fixture["license"] == {
        "expression": "Apache-2.0 OR GPL-2.0-only",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert mod.SELECTED_LICENSE_ROUTE is None


def test_capabilities_default_opt_out_and_privacy_minimized():
    caps = mod.capabilities()
    assert caps["default_opt_in"] is False
    assert caps["default_privacy_mode"] == "minimized"
    assert caps["phase_gate"] == "phase-2-after-passive-inventory"
    assert caps["read_only"] is True
    assert caps["categories"] == ["system", "service", "regular", "unknown"]
    assert 0 < caps["max_limit"] <= caps["max_rows"]
    for surface in caps["surfaces"]:
        assert not set(surface["default_columns"]) & set(surface["restricted_secrets"])
        assert not set(surface["default_columns"]) & {
            "username",
            "directory",
            "description",
            "email",
        }


def test_required_replay_tags_are_covered():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert mod.REQUIRED_TAGS <= tags


def test_replay_cases_match_expected_and_no_extra_io():
    fixture = _fixture()
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected open")
    ):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected connect"),
            ):
                with unittest.mock.patch.object(
                    subprocess,
                    "run",
                    side_effect=AssertionError("unexpected subprocess"),
                ):
                    results = mod.replay(fixture)

    assert len(results) == len(fixture["cases"])
    by_id = {result.case_id: result for result in results}
    for case in fixture["cases"]:
        result = by_id[case["id"]]
        expected = case["expected"]
        assert result.disposition == expected["disposition"], (case["id"], result.detail)
        assert result.counts == expected["counts"], case["id"]
        assert result.total_accounts == expected["total_accounts"], case["id"]
        assert sum(result.counts.values()) == result.total_accounts, case["id"]
        assert list(result.redacted_fields) == expected["redacted_fields"], case["id"]
        assert result.identifiers_emitted is expected["identifiers_emitted"], case["id"]


def test_default_discovery_redacts_all_personal_identifiers_and_secrets():
    fixture = _fixture()
    by_id = {result.case_id: result for result in mod.replay(fixture)}
    forbidden_tokens = [
        "example-root",
        "example-svc",
        "example.alice",
        "alice@example.invalid",
        "/home/example.alice",
        "Example Regular User",
        "example-placeholder-hash",
        "example-mac-root",
        "example.bob",
        "/Users/example.bob",
        "EXAMPLE-ADMIN",
        "example.winuser",
        "example.hiveuser",
        "example-nt-hash-placeholder",
        "S-1-5-21-1000000000-2000000000-3000000000-1001",
        "example.carol",
        "carol@example.invalid",
        "/home/example.carol",
        "example.never-collected",
        "example.blocked",
    ]
    for case_id, result in by_id.items():
        if result.identifiers_emitted:
            continue
        assert result.scoped_records == (), case_id
        payload = json.dumps(
            {
                "disposition": result.disposition,
                "counts": result.counts,
                "redacted_fields": list(result.redacted_fields),
                "detail": result.detail,
            }
        )
        for token in forbidden_tokens:
            assert token not in payload, (case_id, token)


def test_scoped_approval_validation_and_bounds():
    fixture = _fixture()
    by_id = {result.case_id: result for result in mod.replay(fixture)}
    scoped = by_id["scoped-approval-emits-approved-only"]
    assert scoped.identifiers_emitted is True
    assert scoped.scoped_records == ({"category": "regular", "uid": 1000},)
    scoped_json = json.dumps(scoped.scoped_records)
    assert "example.alice" not in scoped_json
    assert "/home/example.alice" not in scoped_json
    assert "example-placeholder-hash" not in scoped_json

    base_case = next(
        copy.deepcopy(c)
        for c in fixture["cases"]
        if c["id"] == "scoped-approval-emits-approved-only"
    )
    # Secret field in scoped_approval is permanently forbidden
    bad_secret = copy.deepcopy(base_case)
    bad_secret["scoped_approval"]["allowed_fields"] = ["password_hash"]
    assert mod.collect(bad_secret).disposition == mod.REJECTED_RESTRICTED_COLUMN

    # consent_owner == "none" is rejected
    bad_consent = copy.deepcopy(base_case)
    bad_consent["scoped_approval"]["consent_owner"] = "none"
    assert mod.collect(bad_consent).disposition == mod.REJECTED_UNAPPROVED_SCOPE

    # approved == False is rejected
    not_approved = copy.deepcopy(base_case)
    not_approved["scoped_approval"]["approved"] = False
    assert mod.collect(not_approved).disposition == mod.REJECTED_UNAPPROVED_SCOPE

    # Short purpose is rejected
    short_purpose = copy.deepcopy(base_case)
    short_purpose["scoped_approval"]["purpose"] = "too short"
    assert mod.collect(short_purpose).disposition == mod.REJECTED_UNAPPROVED_SCOPE


def test_sql_policy_and_malformed_hive_boundaries():
    bad_queries = (
        "DELETE FROM users;",
        "SELECT * FROM users;",
        "SELECT uid FROM users UNION SELECT uid FROM users;",
        "SELECT uid FROM users; SELECT uid FROM users;",
        "SELECT uid FROM users -- comment",
        "SELECT uid FROM users WHERE uid = 0;",
        "SELECT uid FROM users LIMIT 0;",
        "SELECT uid FROM users LIMIT 1001;",
        "SELECT name FROM osquery_info;",
        "SELECT nt_hash FROM users;",
        "SELECT username FROM users;",
    )
    for sql in bad_queries:
        case = {
            "id": "synthetic-sql-check",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_identifiers": False,
            "edition": "n/a",
            "request": {"kind": "recorded-log", "query": sql},
            "recorded": {"status": 0, "rows": []},
        }
        res = mod.collect(case)
        assert res.disposition in {
            mod.REJECTED_QUERY_SHAPE,
            mod.REJECTED_RESTRICTED_COLUMN,
        }, (sql, res)

    # Malformed hive variants
    for bad_recorded in (
        "not-a-dict",
        {"status": 0, "hive_header": "wrong", "profiles": []},
        {"status": 0, "hive_header": mod.HIVE_VALID_HEADER, "truncated": True, "profiles": []},
        {"status": 0, "hive_header": mod.HIVE_VALID_HEADER, "profiles": ["bad-entry"]},
        {"status": 0, "hive_header": mod.HIVE_VALID_HEADER, "profiles": [{"sid": "bad-sid"}]},
        {"status": 0, "hive_header": mod.HIVE_VALID_HEADER, "profiles": [{}]},
    ):
        hive_case = {
            "id": "synthetic-bad-hive",
            "source": "windows-hive",
            "os": "windows",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_identifiers": False,
            "edition": "n/a",
            "request": {"hive_path": "HKLM\\ProfileList"},
            "recorded": bad_recorded,
        }
        assert mod.collect(hive_case).disposition == mod.REJECTED_MALFORMED_HIVE

    # Windows hive on Linux is unsupported_for_os; on FreeBSD is not-yet-verified
    for os_name, expected in (("linux", mod.UNSUPPORTED_FOR_OS), ("freebsd", mod.NOT_YET_VERIFIED)):
        res = mod.collect(
            {
                "id": "synthetic-hive-os",
                "source": "windows-hive",
                "os": os_name,
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_identifiers": False,
                "edition": "n/a",
                "request": {"hive_path": "HKLM\\ProfileList"},
                "recorded": {"status": 0, "hive_header": mod.HIVE_VALID_HEADER, "profiles": []},
            }
        )
        assert res.disposition == expected


def test_unverifiable_accounts_remain_unknown_and_row_limit_caps():
    assert mod.classify_account_record({}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": -1, "shell": "/bin/bash"}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": 200, "shell": "/bin/bash"}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": 1000, "shell": ""}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": 502, "is_hidden": 1, "shell": "/bin/zsh"}, "macos") == "unknown"
    assert mod.classify_account_record({"sid": "not-a-sid"}, "windows") == "unknown"
    assert mod.classify_account_record({"uid": 1001, "type": "temp"}, "windows") == "unknown"
    assert mod.classify_account_record({"uid": 1000, "shell": "/bin/bash"}, "freebsd") == "unknown"

    many_rows = [{"uid": 1000 + i, "shell": "/bin/bash"} for i in range(mod.MAX_ROWS + 5)]
    capped = mod.collect(
        {
            "id": "synthetic-cap",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_identifiers": False,
            "edition": "n/a",
            "request": {"kind": "sandbox-json", "query": "SELECT uid, shell FROM users;"},
            "recorded": many_rows,
        }
    )
    assert capped.disposition == mod.ACCEPTED_PARTIAL
    assert capped.total_accounts == mod.MAX_ROWS
    assert capped.counts["regular"] == mod.MAX_ROWS
    assert "row_limit" in (capped.detail or "")


def test_fleet_rest_boundary_and_http_dispositions():
    for method, path in (
        ("POST", "/api/v1/fleet/hosts/1"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("GET", "/api/v2/hosts/1"),
        ("GET", "/api/v1/fleet/../admin"),
        ("GET", "/api/v1/fleet/https://example.invalid"),
    ):
        ok, _ = mod.observer_request_allowed(method, path)
        assert ok is False, (method, path)

    for status_code, expected in (
        (401, mod.REJECTED_AUTH),
        (402, mod.REJECTED_EDITION_GATED),
        (403, mod.REJECTED_PERMISSION),
        (429, mod.RETRYABLE_RUNTIME_ERROR),
        (503, mod.RETRYABLE_RUNTIME_ERROR),
        (500, mod.REJECTED_UNEXPECTED_RESULT),
    ):
        res = mod.collect(
            {
                "id": f"fleet-http-{status_code}",
                "source": "fleet-rest",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_identifiers": False,
                "edition": "premium",
                "request": {"method": "GET", "path": "/api/v1/fleet/hosts/1"},
                "recorded": {"status_code": status_code, "error": f"HTTP {status_code}"},
            }
        )
        assert res.disposition == expected, status_code


def test_build_observation_matches_v1_schema_and_user_data_isolation():
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    by_id = {result.case_id: result for result in mod.replay(_fixture())}

    obs_observed = mod.build_observation(
        by_id["osquery-linux-mixed-classified"],
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        observed_at="2026-12-06T00:00:00Z",
        ingested_at="2026-12-06T00:00:01Z",
        collector_version="e09-wp11-user-account-discovery-1",
    )
    assert set(schema["required"]) <= set(obs_observed)
    assert set(obs_observed) <= set(schema["properties"])
    assert obs_observed["catalog_id"] is None
    assert obs_observed["match_confidence"] is None
    assert obs_observed["normalized_value"]["collection"] == "user_data"
    assert obs_observed["normalized_value"]["counts"] == {
        "system": 1,
        "service": 1,
        "regular": 1,
        "unknown": 0,
    }
    assert obs_observed["quality"]["state"] == "observed"
    serialized = json.dumps(obs_observed)
    assert "example.alice" not in serialized
    assert "alice@example.invalid" not in serialized
    assert "example-placeholder-hash" not in serialized

    obs_partial = mod.build_observation(
        by_id["osquery-macos-mixed-and-unknown"],
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="44444444-4444-4444-8444-444444444444",
        observed_at="2026-12-06T00:00:00Z",
        ingested_at="2026-12-06T00:00:01Z",
        collector_version="e09-wp11-user-account-discovery-1",
    )
    assert obs_partial["quality"]["state"] == "partial"

    # Refusal cannot produce an observation
    try:
        mod.build_observation(
            by_id["default-opt-out-disabled"],
            source_id="11111111-1111-4111-8111-111111111111",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="55555555-5555-4555-8555-555555555555",
            observed_at="2026-12-06T00:00:00Z",
            ingested_at="2026-12-06T00:00:01Z",
            collector_version="e09-wp11-user-account-discovery-1",
        )
    except mod.UserDiscoveryError:
        pass
    else:
        raise AssertionError("expected UserDiscoveryError for refused result")


def test_document_matches_fixture_and_digest():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "CAPABILITY TABLE") == mod.render_capability_table()
    assert _block(text, "CASE TABLE") == mod.render_case_table(fixture)
    assert (
        _block(text, "FIXTURE DIGEST") == f"sha256: {mod.fixture_digest(FIXTURE_PATH)}"
    )


def test_validation_fails_closed():
    base = _document()

    non_synth = copy.deepcopy(base)
    non_synth["synthetic"] = False
    assert _expect_error(non_synth)

    wrong_pin = copy.deepcopy(base)
    wrong_pin["pins"]["osquery"] = "5.14.0"
    assert _expect_error(wrong_pin)

    dup_id = copy.deepcopy(base)
    dup_id["cases"][1]["id"] = dup_id["cases"][0]["id"]
    assert _expect_error(dup_id)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "malformed-hive"]
        if not case["tags"]:
            case["tags"] = ["redaction"]
    assert _expect_error(missing_tag)

    bad_total = copy.deepcopy(base)
    bad_total["cases"][0]["expected"]["total_accounts"] = 99
    assert _expect_error(bad_total)

    extra_field = copy.deepcopy(base)
    extra_field["cases"][0]["unexpected"] = True
    assert _expect_error(extra_field)

    with tempfile.TemporaryDirectory() as directory:
        broken = Path(directory) / "broken.json"
        broken.write_text("{not valid json", encoding="utf-8")
        for candidate in (broken, Path(directory) / "missing.json"):
            try:
                mod.load_fixture(candidate)
            except mod.UserDiscoveryError:
                pass
            else:
                raise AssertionError(f"expected UserDiscoveryError for {candidate}")
