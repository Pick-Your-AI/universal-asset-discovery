"""Tests for the osquery query pack architecture (UAD-E09-WP05-T01).

Stdlib-only; runs under the repository's pytest command. No osquery runtime is
used. The module under test and the #651 integration modules are imported under
unique names so a full-repository pytest run cannot collide.
"""

from __future__ import annotations

import json
from pathlib import Path
import socket
import sys
import unittest.mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import query_pack_architecture as pack  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/query-pack-architecture.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/query-pack-architecture.md"

SECRET = b"synthetic-query-pack-secret-32b!"
OTHER_SECRET = b"synthetic-other-pack-secret-32b!!"


def _fixture():
    return pack.load_fixture(FIXTURE_PATH)


def _recorded_ids(fixture):
    return {case["id"] for case in fixture["recorded_results"]}


def _validated_base(fixture):
    result = pack.lint_pack(
        fixture["base_pack"], recorded_fixtures=_recorded_ids(fixture)
    )
    assert result.valid, result.issues
    assert result.pack is not None
    return result.pack


def _signed_document(fixture, case):
    document = pack.apply_patch(fixture["base_pack"], case["patch"])
    signing = case["signing"]
    if signing == "missing":
        return {
            "schema_version": pack.PACK_SCHEMA_VERSION,
            "pack": document,
            "signature": None,
        }
    if signing == "wrong-key":
        return pack.sign_pack(document, OTHER_SECRET, fixture["key_id"])
    if signing == "untrusted-key":
        return pack.sign_pack(document, SECRET, fixture["untrusted_key_id"])
    signed = pack.sign_pack(document, SECRET, fixture["key_id"])
    if signing == "tampered":
        signed["pack"]["queries"]["apps"]["description"] = "tampered after signing"
        return signed
    assert signing == "valid"
    return signed


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_synthetic_and_pinned():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["osquery"]["pin"] == pack.OSQUERY_PIN
    assert fixture["base_pack"]["name"] == "uad-osquery-inventory"
    assert _recorded_ids(fixture) == {
        "system-info-macos",
        "apps-macos",
        "pci-devices-macos",
    }


def test_base_pack_is_valid_and_planned():
    fixture = _fixture()
    validated = _validated_base(fixture)
    assert validated.name == "uad-osquery-inventory"
    assert validated.revision == "1.0.0"
    assert validated.platform_token == "darwin"
    assert validated.operating_systems == ("macos",)
    assert {plan.table for plan in validated.queries} == {
        "system_info",
        "apps",
        "pci_devices",
    }
    for plan in validated.queries:
        assert plan.interval >= pack.MIN_INTERVAL_SECONDS
        assert plan.interval <= pack.MAX_INTERVAL_SECONDS
        assert plan.snapshot is True
        assert 1 <= plan.row_budget <= pack.MAX_SNAPSHOT_ROWS
        assert plan.fixture in _recorded_ids(fixture)
        assert plan.table in pack.OSQUERY_POLICY.TABLE_POLICIES
        assert plan.columns


def test_recorded_results_replay_through_the_651_adapter():
    fixture = _fixture()
    validated = _validated_base(fixture)
    recorded = {case["id"]: case for case in fixture["recorded_results"]}
    for plan in validated.queries:
        case = recorded[plan.fixture]
        assert case["query"] in {
            query["query"] for query in fixture["base_pack"]["queries"].values()
        }
        result = pack.OSQUERY_ADAPTER.collect(case)
        assert result.disposition == "accepted", (plan.fixture, result.detail)
        assert len(result.rows) <= plan.row_budget


def test_fixture_cases():
    fixture = _fixture()
    trusted = {fixture["key_id"]}
    recorded = _recorded_ids(fixture)
    for case in fixture["cases"]:
        document = _signed_document(fixture, case)
        result = pack.verify_signed_pack(
            document, SECRET, trusted_key_ids=trusted, recorded_fixtures=recorded
        )
        expected = case["expected"]
        assert result.valid == expected["valid"], (case["id"], result.issues)
        if expected["valid"]:
            assert result.pack is not None
        else:
            assert expected["reason"] in result.codes, (case["id"], result.codes)


def test_canonical_json_is_order_independent():
    fixture = _fixture()
    signed = pack.sign_pack(fixture["base_pack"], SECRET, fixture["key_id"])
    reordered = {
        "schema_version": signed["schema_version"],
        "signature": signed["signature"],
        "pack": {key: signed["pack"][key] for key in reversed(list(signed["pack"]))},
    }
    assert list(reordered["pack"]) != list(signed["pack"])
    result = pack.verify_signed_pack(
        reordered,
        SECRET,
        trusted_key_ids={fixture["key_id"]},
        recorded_fixtures=_recorded_ids(fixture),
    )
    assert result.valid, result.issues


def test_bounds_and_limits():
    fixture = _fixture()
    queries = {
        f"query-{index:02d}": fixture["base_pack"]["queries"]["system_info"]
        for index in range(pack.MAX_QUERIES + 1)
    }
    too_many = {**fixture["base_pack"], "queries": queries}
    assert "query_count" in pack.lint_pack(too_many).codes

    long_sql = "SELECT hostname FROM system_info WHERE " + "x" * pack.MAX_QUERY_LENGTH
    too_long = pack.apply_patch(
        fixture["base_pack"], [["queries", "system_info", "query", long_sql]]
    )
    assert "query_length" in pack.lint_pack(too_long).codes

    assert (
        pack.MIN_INTERVAL_SECONDS
        < pack.MAX_INTERVAL_SECONDS
        < pack.OSQUERY_MAX_INTERVAL_SECONDS
    )
    for bad_secret in (b"short", "not-bytes"):
        try:
            pack.sign_pack(fixture["base_pack"], bad_secret, fixture["key_id"])
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for a weak secret")
    try:
        pack.sign_pack(fixture["base_pack"], SECRET, "Bad Key")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for an invalid key id")


def test_manifest_rejects_duplicate_pack_name():
    fixture = _fixture()
    result = pack.lint_manifest([fixture["base_pack"], fixture["base_pack"]])
    assert "duplicate_pack_name" in result.codes


def test_platform_scope_is_exact():
    fixture = _fixture()
    broad = pack.apply_patch(
        fixture["base_pack"],
        [["platform", "any"], ["queries", "apps", "platform", "any"]],
    )
    assert "unsupported_for_os" in pack.lint_pack(broad).codes
    assert pack.PLATFORM_OS["darwin"] == frozenset({"macos"})
    assert pack.PLATFORM_OS["posix"] == frozenset({"linux", "macos"})
    assert pack.PLATFORM_OS["any"] == frozenset({"linux", "macos", "windows"})


def test_apply_patch_sets_and_deletes():
    fixture = _fixture()
    patched = pack.apply_patch(
        fixture["base_pack"],
        [
            ["platform", "linux"],
            ["queries", "system_info", "uad", "purpose", None],
            ["queries", "system_info", "denylist", False],
        ],
    )
    assert patched["platform"] == "linux"
    assert "purpose" not in patched["queries"]["system_info"]["uad"]
    assert patched["queries"]["system_info"]["denylist"] is False
    assert fixture["base_pack"]["platform"] == "darwin"


def test_linting_performs_no_io_or_process_execution():
    fixture = _fixture()
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected open")
    ):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch(
                "subprocess.run", side_effect=AssertionError("unexpected process")
            ):
                result = pack.lint_pack(
                    fixture["base_pack"], recorded_fixtures=_recorded_ids(fixture)
                )
    assert result.valid


def test_document_matches_fixture():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "QUERY TABLE") == pack.render_query_table(
        _validated_base(fixture)
    )
    assert _block(text, "CASE TABLE") == pack.render_case_table(fixture)
