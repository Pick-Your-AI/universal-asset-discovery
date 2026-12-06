"""Tests for the UAD Software Builds Catalog v1 contract (#715)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from software_builds import SoftwareBuildsStore  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "builds.json"

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _base_operation(**overrides) -> dict:
    op = {
        "operation": "register_build",
        "target_collection": "software_catalog",
        "version_id": "5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64",
        "architecture": "amd64",
        "release_time": "2026-01-01T00:00:00Z",
        "upstream_source_commit": None,
        "artifacts": [{"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": 100, "url": "https://example.invalid/a.bin"}],
        "claims": [],
        "evidence": [{"source_id": "synthetic-builds-source", "source_type": "catalog_entry", "recorded_at": "2026-01-01T00:00:00Z"}],
    }
    op.update(overrides)
    return op


def _strip_expect(op: dict) -> dict:
    return {k: v for k, v in op.items() if not k.startswith("expect")}


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["version_id"] == "5e7c2a9b-3d4f-4b6a-8e1d-9c3f5a7b2e64"


def test_each_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        store = SoftwareBuildsStore()
        last_build_id = None
        for operation in case["operations"]:
            op = dict(operation)
            if op["operation"] == "verify_artifact" and op.get("build_id") is None:
                op["build_id"] = last_build_id
            result = store.apply(_strip_expect(op))
            assert result["disposition"] == operation["expect"], f"{case['case_id']}: {result}"
            if "expect_reason" in operation:
                assert result["reason"] == operation["expect_reason"], case["case_id"]
            if operation["operation"] == "register_build" and result["disposition"] == "accepted":
                last_build_id = result["record"]["build"]["build_id"]
                if "expect_verification_state" in operation:
                    assert result["record"]["build"]["verification_state"] == operation["expect_verification_state"], case["case_id"]
        if "final_build_count" in case:
            assert len(store.builds) == case["final_build_count"], case["case_id"]


def test_build_equality_is_not_inferred_from_display_version() -> None:
    store = SoftwareBuildsStore()
    first = store.apply(_base_operation(artifacts=[{"artifact_id": "a1", "digest": DIGEST_A, "size_bytes": 100, "url": "u"}]))
    second = store.apply(_base_operation(artifacts=[{"artifact_id": "a1", "digest": DIGEST_B, "size_bytes": 101, "url": "u"}]))
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "accepted"
    assert first["record"]["build"]["build_id"] != second["record"]["build"]["build_id"]
    assert len(store.builds) == 2


def test_duplicate_build_is_refused() -> None:
    store = SoftwareBuildsStore()
    op = _base_operation()
    first = store.apply(op)
    assert first["disposition"] == "accepted"
    second = store.apply(op)
    assert second["disposition"] == "refused"
    assert second["reason"] == "duplicate_build"


def test_forbidden_installation_or_tenant_keys_are_refused() -> None:
    store = SoftwareBuildsStore()
    result = store.apply(_base_operation(device_id="device-123"))
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_installation_or_tenant_data"


def test_missing_digest_is_explicit() -> None:
    store = SoftwareBuildsStore()
    result = store.apply(_base_operation(artifacts=[{"artifact_id": "a1", "digest": None, "size_bytes": None, "url": "u"}]))
    assert result["disposition"] == "accepted"
    build = result["record"]["build"]
    assert build["verification_state"] == "missing_digest"
    assert build["artifacts"][0]["digest"] is None
