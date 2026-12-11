"""Contract tests for the UAD-E20-WP07 (#1457) synthetic bundle and SPDX SBOM.

The WP07 receipt checksum must be the real SHA-256 of the artifact it
describes, and ``sbom_ref`` must point to a real SBOM. The artifact is a
synthetic bundle (a deterministic USTAR tar of the two pinned input files),
built by ``scripts/build-release/e20_wp07_synthetic_bundle.py``. These tests
rebuild it offline and compare.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUILDER_PATH = ROOT / "scripts" / "build-release" / "e20_wp07_synthetic_bundle.py"
EVALUATOR_PATH = ROOT / "tests" / "contracts" / "test_promotion_pipeline.py"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "receipt.json"
SBOM_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp07" / "sbom.spdx.json"


def _load(module_key: str, path: Path):
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = module
    spec.loader.exec_module(module)
    return module


BUILDER = _load("uad_e20_wp07_synthetic_bundle_builder", BUILDER_PATH)
EVALUATOR = _load("uad_e20_wp07_bundle_promotion_pipeline", EVALUATOR_PATH)
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
SBOM = json.loads(SBOM_PATH.read_text(encoding="utf-8"))


def _offline_build() -> bytes:
    with (
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(socket.socket, "connect", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
    ):
        return BUILDER.build_bundle()


def test_bundle_is_deterministic_and_matches_receipt_checksum() -> None:
    first = _offline_build()
    second = _offline_build()
    assert first == second
    assert BUILDER.bundle_checksum(first) == RECEIPT["artifact"]["checksum"]
    assert RECEIPT["artifact"]["checksum"] != EVALUATOR.PLACEHOLDER_CHECKSUM
    assert RECEIPT["artifact"]["artifact_id"] == BUILDER.ARTIFACT_ID
    assert RECEIPT["version"] == BUILDER.ARTIFACT_VERSION
    assert RECEIPT["artifact"]["bundle_builder"] == "scripts/build-release/e20_wp07_synthetic_bundle.py"
    doc = (ROOT / RECEIPT["artifact"]["bundle_doc"]).read_text(encoding="utf-8")
    assert RECEIPT["artifact"]["checksum"] in doc
    assert "[gap]" in doc


def test_bundle_holds_exactly_the_pinned_inputs_with_fixed_metadata() -> None:
    with tarfile.open(fileobj=io.BytesIO(_offline_build()), mode="r") as archive:
        members = archive.getmembers()
        assert [m.name for m in members] == list(BUILDER.BUNDLE_MEMBERS)
        assert set(BUILDER.BUNDLE_MEMBERS) == set(RECEIPT["input_digests"])
        for member in members:
            assert member.isreg()
            assert (member.mtime, member.uid, member.gid, member.mode) == (0, 0, 0, 0o644)
            assert (member.uname, member.gname) == ("", "")
            data = archive.extractfile(member).read()
            assert "sha256:" + hashlib.sha256(data).hexdigest() == RECEIPT["input_digests"][member.name]


def test_sbom_fixture_is_current_spdx_and_bound_to_the_bundle() -> None:
    assert SBOM_PATH.read_bytes() == BUILDER.sbom_bytes(), "run e20_wp07_synthetic_bundle.py --write"
    assert (ROOT / RECEIPT["artifact"]["sbom_ref"]).resolve() == SBOM_PATH.resolve()
    assert RECEIPT["artifact"]["sbom_format"] == SBOM["spdxVersion"] == "SPDX-2.3"
    assert EVALUATOR.is_sbom_document(SBOM_PATH)
    assert SBOM["dataLicense"] == "CC0-1.0"
    assert SBOM["SPDXID"] == "SPDXRef-DOCUMENT"

    (package,) = SBOM["packages"]
    assert SBOM["documentDescribes"] == [package["SPDXID"]]
    assert {"algorithm": "SHA256", "checksumValue": RECEIPT["artifact"]["checksum"].removeprefix("sha256:")} in package["checksums"]

    files_by_name = {f["fileName"].removeprefix("./"): f for f in SBOM["files"]}
    assert set(files_by_name) == set(RECEIPT["input_digests"])
    sha1s = []
    for name, entry in files_by_name.items():
        checksums = {c["algorithm"]: c["checksumValue"] for c in entry["checksums"]}
        assert "sha256:" + checksums["SHA256"] == RECEIPT["input_digests"][name]
        assert checksums["SHA1"] == hashlib.sha1((ROOT / name).read_bytes()).hexdigest()
        sha1s.append(checksums["SHA1"])
    expected_code = hashlib.sha1("".join(sorted(sha1s)).encode("ascii")).hexdigest()
    assert package["packageVerificationCode"]["packageVerificationCodeValue"] == expected_code

    relationships = {(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in SBOM["relationships"]}
    assert ("SPDXRef-DOCUMENT", "DESCRIBES", package["SPDXID"]) in relationships
    for entry in SBOM["files"]:
        assert (package["SPDXID"], "CONTAINS", entry["SPDXID"]) in relationships
    # Honest scope: synthetic, no runtime binary, no third-party components.
    assert "not a runtime binary" in SBOM["creationInfo"]["comment"]
    assert "ADR 0003" in SBOM["creationInfo"]["comment"]


def test_prod_gate_verifies_real_bundle_bytes_and_refuses_tampered_bytes() -> None:
    bundle = _offline_build()
    verified = EVALUATOR.evaluate_promotion(copy.deepcopy(RECEIPT), "prod", artifact_bytes=bundle)
    assert "artifact_digest_mismatch" not in verified["violations"]
    assert "placeholder_checksum" not in verified["violations"]
    assert "sbom_ref_not_sbom" not in verified["violations"]
    assert verified["publish_step_reached"] is False

    tampered = EVALUATOR.evaluate_promotion(copy.deepcopy(RECEIPT), "prod", artifact_bytes=bundle + b"x")
    assert tampered["decision"] == "block"
    assert "artifact_digest_mismatch" in tampered["violations"]

    # Without the bytes, the checksum_note keeps prod blocked.
    unverified = EVALUATOR.evaluate_promotion(copy.deepcopy(RECEIPT), "prod")
    assert unverified["decision"] == "block"
    assert unverified["violations"] == ["unverified_artifact"]


def test_builder_fails_closed_on_missing_member(tmp_path: Path) -> None:
    with pytest.raises(BUILDER.BundleError, match="bundle member is missing"):
        BUILDER.build_bundle(tmp_path)


def test_builder_check_mode_passes_on_committed_sbom(capsys: pytest.CaptureFixture[str]) -> None:
    assert BUILDER.main(["--check"]) == 0
    assert capsys.readouterr().out.strip() == RECEIPT["artifact"]["checksum"]


def test_builder_imports_stdlib_only() -> None:
    import ast

    tree = ast.parse(BUILDER_PATH.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "argparse", "datetime", "hashlib", "io", "json", "pathlib", "sys", "tarfile"}
