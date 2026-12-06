"""Tests for the software version constraints contract (#721)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from version_constraints import VersionConstraintStore  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "version-constraints.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _evaluate(store, case):
    return store.apply({
        "operation": "evaluate",
        "target_collection": "software_catalog",
        "ecosystem": case["ecosystem"],
        "constraint": case["constraint"],
        "candidate_version": case["candidate_version"],
    })


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["cases"]) == 10


def test_each_case() -> None:
    fixture = _load_fixture()
    store = VersionConstraintStore()
    for case in fixture["cases"]:
        result = _evaluate(store, case)
        for key, value in case["expected"].items():
            assert result[key] == value, f"{case['case_id']}: {key} {result.get(key)!r} != {value!r}"


def test_pinned_comparator_and_prerelease_in_result() -> None:
    store = VersionConstraintStore()
    result = store.apply({
        "operation": "evaluate", "target_collection": "software_catalog",
        "ecosystem": "semver", "constraint": "^1.2.3", "candidate_version": "1.9.9",
    })
    assert result["terms"][0]["operator"] == "^"
    assert result["terms"][0]["version"] == "1.2.3"
    assert result["constraint"] == "^1.2.3"  # exact syntax retained
    assert result["prerelease"] is False


def test_forbidden_installation_or_tenant_keys_are_refused() -> None:
    store = VersionConstraintStore()
    result = store.apply({
        "operation": "evaluate", "target_collection": "software_catalog",
        "ecosystem": "semver", "constraint": "^1.2.3", "candidate_version": "1.9.9",
        "device_id": "device-1",
    })
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_installation_or_tenant_data"


def test_no_untrusted_code_execution() -> None:
    source = (HERE / "version_constraints.py").read_text(encoding="utf-8")
    assert "eval(" not in source
    assert "exec(" not in source
