"""Tests for the security advisory references contract (UAD-E10-WP21-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory with zero __init__.py files and is imported flat after
inserting its directory into sys.path (repo convention). The module itself
loads the #721 comparator via importlib with sys.modules[spec.name]
registered before exec_module.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "software-catalog").is_dir(), "repo root resolution is off"

from security_advisory_references import (  # noqa: E402
    OSV_SCHEMA_REVISION,
    AdvisoryReferenceStore,
    find_forbidden_keys,
)

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "security-advisory-references.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contract_version"] == "1.0.0"

    for case in fixture["cases"]:
        case_id = case["name"]
        store = AdvisoryReferenceStore()
        for position, operation in enumerate(case["ops"]):
            result = store.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            if "status" in expect:
                result_status = result.get("status")
                if result_status is None and "advisory" in result:
                    result_status = result["advisory"].get("status")
                assert result_status == expect["status"], f"{case_id} op[{position}]"
            advisory = result.get("advisory") or {}
            if "history_count" in expect:
                assert len(advisory.get("history", [])) == expect["history_count"], case_id
            if expect.get("original_preserved"):
                history = advisory.get("history", [])
                assert len(history) >= 2, case_id
                assert history[0]["status"] in ("active", "withdrawn"), case_id
            if "matched_range" in expect:
                assert result["matched_range"] == expect["matched_range"], case_id
            if "evidence_timestamp" in expect:
                assert result.get("evidence_timestamp") == expect["evidence_timestamp"], case_id
            if "aliases" in expect:
                source_aliases = result.get("aliases") or advisory.get("aliases")
                assert source_aliases == expect["aliases"], case_id
            if expect.get("no_affected_or_safe"):
                assert result.get("status") == "inapplicable", case_id
                assert "affected" not in result, case_id
                assert "safe" not in result, case_id


def test_osv_schema_revision_pinned() -> None:
    assert OSV_SCHEMA_REVISION == "1.6.2"
    store = AdvisoryReferenceStore()
    refused = store.apply({
        "operation": "ingest", "advisory_id": "SA-SCHEMA", "source": "observed",
        "ecosystem": "semver", "package_name": "pkg-x", "schema_version": "9.9.9",
        "evidence_timestamp": "2026-04-01T00:00:00Z",
        "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0"}}],
    })
    assert refused["reason"] == "unsupported_osv_schema"


def test_unknown_or_inapplicable_never_inferred() -> None:
    store = AdvisoryReferenceStore()
    unknown = store.apply({
        "operation": "match", "advisory_id": "SA-GHOST",
        "candidate": {"ecosystem": "semver", "package_name": "pkg-x", "version": "1.0.0"},
    })
    assert unknown["disposition"] == "refused"
    assert unknown["reason"] == "unknown_advisory"
    store.apply({
        "operation": "ingest", "advisory_id": "SA-INF", "source": "observed",
        "ecosystem": "semver", "package_name": "pkg-x", "schema_version": "1.6.2",
        "evidence_timestamp": "2026-04-01T00:00:00Z",
        "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0"}}],
    })
    inapplicable = store.apply({
        "operation": "match", "advisory_id": "SA-INF",
        "candidate": {"ecosystem": "semver", "package_name": "other-pkg", "version": "1.0.0"},
    })
    assert inapplicable["status"] == "inapplicable"
    assert "affected" not in inapplicable and "safe" not in inapplicable


def test_withdrawal_and_update_preserve_historic_record() -> None:
    store = AdvisoryReferenceStore()
    store.apply({
        "operation": "ingest", "advisory_id": "SA-HIST", "source": "observed",
        "ecosystem": "semver", "package_name": "pkg-h", "schema_version": "1.6.2",
        "evidence_timestamp": "2026-04-01T00:00:00Z",
        "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.2.0"}}],
    })
    store.apply({
        "operation": "update", "advisory_id": "SA-HIST",
        "replacement": {"ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0", "fixed": "1.5.0"}}],
                        "evidence_timestamp": "2026-04-02T00:00:00Z"},
    })
    withdrawn = store.apply({"operation": "withdraw", "advisory_id": "SA-HIST"})
    advisory = withdrawn["advisory"]
    assert advisory["status"] == "withdrawn"
    assert len(advisory["history"]) == 3
    assert advisory["history"][0]["ranges"][0]["events"]["fixed"] == "1.2.0"
    assert advisory["history"][1]["ranges"][0]["events"]["fixed"] == "1.5.0"
    assert advisory["history"][1]["evidence_timestamp"] == "2026-04-02T00:00:00Z"


def test_forbidden_keys_at_any_depth() -> None:
    assert find_forbidden_keys({"installed_count": 3}) == ["installed_count"]
    assert find_forbidden_keys({"meta": {"unit_serial": "SN-1"}}) == ["unit_serial"]
    assert find_forbidden_keys({"ranges": [{"type": "SEMVER"}]}) == []


def test_no_live_probing_or_reproduction() -> None:
    store = AdvisoryReferenceStore()
    for op in ("probe", "reproduce", "scan", "execute"):
        result = store.apply({"operation": op, "advisory_id": "SA-X"})
        assert result["disposition"] == "refused"
        assert result["reason"] == "unknown_operation"
    assert len(store.advisories) == 0
