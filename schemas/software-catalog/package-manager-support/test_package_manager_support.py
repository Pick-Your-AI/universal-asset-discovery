"""Tests for the package manager support contract (#719)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from package_manager_support import PackageManagerSupportStore  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "package-manager-support.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _operation(case: dict) -> dict:
    return {
        "operation": "record_inventory",
        "target_collection": "software_catalog",
        "manager": case["manager"],
        "os": case["os"],
        "status": case["status"],
        "snapshot": "snap-pinned-1",
        "recorded_at": "2026-01-01T00:00:00Z",
        "claim_origin": "observed",
        "evidence": [{"source_id": "catalog-entry", "source_type": "catalog_entry", "recorded_at": "2026-01-01T00:00:00Z"}],
        "packages": [{"name": "pkg-a", "version": "1.0.0"}],
    }


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["cases"]) == 9


def test_each_case() -> None:
    fixture = _load_fixture()
    store = PackageManagerSupportStore()
    for case in fixture["cases"]:
        result = store.apply(_operation(case))
        for key, value in case["expected"].items():
            if key == "status":
                assert result["record"]["status"] == value, f"{case['case_id']}: status"
            else:
                assert result[key] == value, f"{case['case_id']}: {key} {result.get(key)!r} != {value!r}"


def test_never_triggers_install_update_or_discovery() -> None:
    store = PackageManagerSupportStore()
    base = {
        "operation": "record_inventory", "target_collection": "software_catalog",
        "manager": "dpkg", "os": "linux", "status": "ok", "snapshot": "snap-1",
        "recorded_at": "2026-01-01T00:00:00Z", "claim_origin": "observed",
        "evidence": [{"source_id": "s", "source_type": "catalog_entry", "recorded_at": "2026-01-01T00:00:00Z"}],
        "packages": [],
    }
    for action in ("install", "update", "remove"):
        result = store.apply({**base, "action": action})
        assert result["disposition"] == "refused", action
        assert result["reason"] == "mutation_forbidden", action


def test_forbidden_installation_or_tenant_keys_are_refused() -> None:
    fixture = _load_fixture()
    store = PackageManagerSupportStore()
    case = fixture["cases"][0]
    operation = _operation(case)
    operation["device_id"] = "device-1"
    result = store.apply(operation)
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_installation_or_tenant_data"
