"""Offline contract tests for independent artifact identity verification (UAD-E17-WP03-T01-ST01, #1303).

Verifies:
- SHA-256 digest is checked BEFORE opening or unpacking any archive.
- Changing one archive byte or passing a deliberately mismatched expected SHA
  fails closed before archive inspection or filesystem extraction.
- Expected build outputs (api, dashboard, collector) are listed purely from
  archive data without executing any package entry points.
- Incorrect source commit claims, cross-component commit drift, tampered payload
  files, unlisted files, missing metadata, path traversal, and symlinks all
  fail closed with zero files written to unpack_dir.
- Doc-sync between docs/release/check-artifact-identity-independently.md and
  tests/fixtures/release/e17-wp03-st01/artifact-identity-cases.json.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUILD_RELEASE_PATH = ROOT / "scripts" / "build-release" / "build_release.py"
CHECKER_PATH = ROOT / "scripts" / "build-release" / "check_artifact_identity.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "release" / "e17-wp03-st01" / "artifact-identity-cases.json"
)
DOC_PATH = ROOT / "docs" / "release" / "check-artifact-identity-independently.md"
EXPECTED_PARENT_SHA256 = (
    "849005da2814f45c14f33aca77fecaf5341025a767f09f457ec62ac5633447e5"
)


def _load_module(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


build_release = _load_module("build_release", BUILD_RELEASE_PATH)
checker = _load_module("check_artifact_identity", CHECKER_PATH)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCENARIOS = FIXTURE["scenarios"]
SCENARIO_BY_ID = {case["case_id"]: case for case in SCENARIOS}


def _prepare_build(root: Path) -> tuple[Path, list[dict]]:
    """Build synthetic api, dashboard, collector packages via parent build_release.py."""
    inputs = FIXTURE["build_inputs"]
    components_dir = root / "components"
    locks_dir = root / "locks"
    locks_dir.mkdir(parents=True, exist_ok=True)

    for component, files in inputs["payloads"].items():
        comp_dir = components_dir / component
        comp_dir.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            (comp_dir / rel).write_text(content, encoding="utf-8")

    lock_map: dict[str, str] = {}
    for component, lock_content in inputs["dependency_locks"].items():
        (locks_dir / f"{component}.lock").write_text(lock_content, encoding="utf-8")
        lock_map[component] = f"locks/{component}.lock"

    manifest = {
        "schema_version": inputs["manifest_schema_version"],
        "source": dict(inputs["source"]),
        "toolchain": dict(inputs["toolchain"]),
        "dependency_locks": lock_map,
    }
    manifest_path = root / "build-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    out_dir = root / "build-out"
    metadata = build_release.build_all(manifest_path, components_dir, out_dir)
    return out_dir, metadata


def _repack_tar_gz_members(
    out_archive: Path,
    members: list[tuple[str, bytes]],
    *,
    extra_infos: list[tuple[tarfile.TarInfo, bytes]] | None = None,
) -> str:
    """Create a deterministic .tar.gz from explicit member records; return sha256."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for rel, data in members:
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
        for info, data in extra_infos or []:
            tf.addfile(info, io.BytesIO(data))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    raw = gz_buf.getvalue()
    out_archive.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _materialize_scenario_archive(
    case: dict, build_dir: Path, work_dir: Path
) -> tuple[Path, str, str, str | None]:
    """Build and mutate an archive according to a fixture scenario.

    Returns (archive_path, expected_sha256, expected_commit_sha, expected_source_name).
    """
    fmt = case["archive_format"]
    ext = ".tar.gz" if fmt == "tar.gz" else f".{fmt}"
    archive_path = work_dir / f"{case['case_id']}{ext}"
    packed = checker.pack_release_archive(build_dir, archive_path)
    expected_sha256 = packed["sha256"]
    expected_commit_sha = FIXTURE["build_inputs"]["source"]["sha"]
    expected_source_name = FIXTURE["build_inputs"]["source"]["name"]

    mutation = case["mutation"]
    if mutation == "none":
        prefix = case.get("sha_prefix", "")
        return archive_path, f"{prefix}{expected_sha256}", expected_commit_sha, expected_source_name

    if mutation == "flip_one_archive_byte":
        raw = bytearray(archive_path.read_bytes())
        raw[-1] ^= 0x01
        archive_path.write_bytes(bytes(raw))
        return archive_path, expected_sha256, expected_commit_sha, expected_source_name

    if mutation == "mismatched_expected_sha":
        return (
            archive_path,
            case["override_expected_sha256"],
            expected_commit_sha,
            expected_source_name,
        )

    if mutation == "malformed_expected_sha":
        return (
            archive_path,
            case["override_expected_sha256"],
            expected_commit_sha,
            expected_source_name,
        )

    if mutation in ("wrong_expected_commit", "malformed_expected_commit"):
        return (
            archive_path,
            expected_sha256,
            case["override_expected_commit_sha"],
            expected_source_name,
        )

    if mutation == "wrong_expected_source_name":
        return (
            archive_path,
            expected_sha256,
            expected_commit_sha,
            case["override_expected_source_name"],
        )

    # Repack mutations: modify internal members and recompute outer archive SHA-256
    # so tests verify internal metadata, commit, file, and path checks independently.
    base_members: list[tuple[str, bytes]] = [
        (p.relative_to(build_dir).as_posix(), p.read_bytes())
        for p in sorted(build_dir.rglob("*"))
        if p.is_file()
    ]

    if mutation == "repack_tampered_component_commit":
        target_meta = f"{case['override_component']}/build-metadata.json"
        updated = []
        for rel, data in base_members:
            if rel == target_meta:
                meta = json.loads(data.decode("utf-8"))
                meta["source"]["sha"] = case["override_component_commit_sha"]
                data = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
            updated.append((rel, data))
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_tampered_payload_file":
        target = case["target_member"]
        updated = [
            (rel, (data + b"# tampered byte\n") if rel == target else data)
            for rel, data in base_members
        ]
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_inject_unlisted_file":
        updated = [*base_members, (case["target_member"], b"# unlisted synthetic file\n")]
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_drop_component_metadata":
        target = case["target_member"]
        updated = [(rel, data) for rel, data in base_members if rel != target]
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_tampered_payload_sha256":
        target_meta = f"{case['override_component']}/build-metadata.json"
        updated = []
        for rel, data in base_members:
            if rel == target_meta:
                meta = json.loads(data.decode("utf-8"))
                meta["payload_sha256"] = case["override_payload_sha256"]
                data = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
            updated.append((rel, data))
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_path_traversal_member":
        updated = [*base_members, (case["target_member"], b"synthetic escape\n")]
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_symlink_member":
        sym = tarfile.TarInfo(name=case["target_member"])
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        new_sha = _repack_tar_gz_members(
            archive_path, base_members, extra_infos=[(sym, b"")]
        )
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    if mutation == "repack_unexpected_top_level_file":
        updated = [*base_members, (case["target_member"], b"unexpected root payload\n")]
        new_sha = _repack_tar_gz_members(archive_path, updated)
        return archive_path, new_sha, expected_commit_sha, expected_source_name

    raise AssertionError(f"Unhandled fixture mutation: {mutation!r}")


# ---------------------------------------------------------------------------
# 1. Deliverables, parent digest stability, and doc-sync contracts
# ---------------------------------------------------------------------------


def test_deliverables_and_fixture_boundaries() -> None:
    assert BUILD_RELEASE_PATH.is_file()
    assert CHECKER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "db").exists()

    actual_parent_sha = hashlib.sha256(BUILD_RELEASE_PATH.read_bytes()).hexdigest()
    assert actual_parent_sha == EXPECTED_PARENT_SHA256

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["collections_boundary"] == {
        "user_data_isolated": True,
        "hardware_catalog_isolated": True,
        "software_catalog_isolated": True,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
    }


def test_doc_matrix_matches_fixture_scenarios() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"<!-- BEGIN e17-wp03-st01-artifact-identity-matrix -->(.*?)<!-- END e17-wp03-st01-artifact-identity-matrix -->",
        doc_text,
        re.DOTALL,
    )
    assert match is not None
    rows = []
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line.startswith("| `"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        rows.append(
            {
                "case_id": cells[0],
                "kind": cells[1],
                "expected_valid": cells[2] == "true",
                "expected_reason": cells[3],
            }
        )
    expected_rows = [
        {
            "case_id": c["case_id"],
            "kind": c["kind"],
            "expected_valid": c["expected_valid"],
            "expected_reason": c["expected_reason"],
        }
        for c in SCENARIOS
    ]
    assert rows == expected_rows


# ---------------------------------------------------------------------------
# 2. Deterministic packaging and pre-unpack SHA-256 verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ext", [".tar.gz", ".tar", ".zip"])
def test_deterministic_archive_packing_across_two_clean_builds(
    tmp_path: Path, ext: str
) -> None:
    build_a, _ = _prepare_build(tmp_path / "tree-a")
    build_b, _ = _prepare_build(tmp_path / "tree-b")

    pack_a = checker.pack_release_archive(build_a, tmp_path / f"release-a{ext}")
    pack_b = checker.pack_release_archive(build_b, tmp_path / f"release-b{ext}")

    assert pack_a["sha256"] == pack_b["sha256"]
    assert Path(pack_a["archive"]).read_bytes() == Path(pack_b["archive"]).read_bytes()


def test_sha256_checked_before_opening_or_unpacking_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build_dir, _ = _prepare_build(tmp_path / "build")
    archive = tmp_path / "release.tar.gz"
    packed = checker.pack_release_archive(build_dir, archive)

    # Flip one archive byte.
    tampered = bytearray(archive.read_bytes())
    tampered[0] ^= 0xFF
    archive.write_bytes(bytes(tampered))

    def _forbidden_open(*args, **kwargs):
        raise AssertionError("archive reader must not be called when SHA-256 mismatches")

    monkeypatch.setattr(tarfile, "open", _forbidden_open)
    monkeypatch.setattr(zipfile, "ZipFile", _forbidden_open)

    unpack_dir = tmp_path / "must-not-exist"
    with pytest.raises(checker.ArtifactIdentityError) as excinfo:
        checker.verify_artifact_identity(
            archive,
            expected_sha256=packed["sha256"],
            expected_commit_sha=FIXTURE["build_inputs"]["source"]["sha"],
            unpack_dir=unpack_dir,
        )
    assert excinfo.value.reason_code == "archive_sha256_mismatch"
    assert not unpack_dir.exists()


def test_entry_points_never_executed_when_listing_or_unpacking(tmp_path: Path) -> None:
    """Verify entry points with side-effect traps are never executed."""
    sentinel = tmp_path / "entry-point-sentinel.txt"
    build_dir, _ = _prepare_build(tmp_path / "build")
    # Replace api/app.py with a side-effect trap and rebuild so digests stay valid.
    trap_code = (
        f"from pathlib import Path\n"
        f"Path({str(sentinel)!r}).write_text('EXECUTED', encoding='utf-8')\n"
        f"raise SystemExit(99)\n"
    )
    (tmp_path / "build" / "components" / "api" / "app.py").write_text(
        trap_code, encoding="utf-8"
    )
    build_release.build_all(
        tmp_path / "build" / "build-manifest.json",
        tmp_path / "build" / "components",
        build_dir,
    )
    archive = tmp_path / "release-trap.tar.gz"
    packed = checker.pack_release_archive(build_dir, archive)

    report = checker.verify_artifact_identity(
        archive,
        expected_sha256=packed["sha256"],
        expected_commit_sha=FIXTURE["build_inputs"]["source"]["sha"],
        expected_source_name=FIXTURE["build_inputs"]["source"]["name"],
    )
    assert report["verified"] is True
    assert report["unpacked"] is False
    assert report["entry_points_executed"] is False
    assert not sentinel.exists()
    assert "api/app.py" in report["expected_outputs"]
    assert "dashboard/index.py" in report["expected_outputs"]
    assert "collector/scan.py" in report["expected_outputs"]


# ---------------------------------------------------------------------------
# 3. Data-driven positive & negative-control matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", SCENARIOS, ids=[c["case_id"] for c in SCENARIOS])
def test_fixture_scenario_matrix(tmp_path: Path, case: dict) -> None:
    build_dir, _ = _prepare_build(tmp_path / "build")
    archive_path, exp_sha, exp_commit, exp_source = _materialize_scenario_archive(
        case, build_dir, tmp_path / "work"
    )
    (tmp_path / "work").mkdir(exist_ok=True)
    unpack_dir = (tmp_path / "unpacked") if case["unpack"] else None

    if case["expected_valid"]:
        report = checker.verify_artifact_identity(
            archive_path,
            expected_sha256=exp_sha,
            expected_commit_sha=exp_commit,
            expected_source_name=exp_source,
            unpack_dir=unpack_dir,
        )
        assert report["verified"] is True
        assert report["entry_points_executed"] is False
        assert report["expected_commit_sha"] == exp_commit
        assert report["unpacked"] is bool(case["unpack"])
        expected_paths = sorted(
            p.relative_to(build_dir).as_posix()
            for p in build_dir.rglob("*")
            if p.is_file()
        )
        assert report["expected_outputs"] == expected_paths
        if unpack_dir is not None:
            actual_unpacked = sorted(
                p.relative_to(unpack_dir).as_posix()
                for p in unpack_dir.rglob("*")
                if p.is_file()
            )
            assert actual_unpacked == expected_paths
            for rel in expected_paths:
                assert (unpack_dir / rel).read_bytes() == (build_dir / rel).read_bytes()
    else:
        with pytest.raises(checker.ArtifactIdentityError) as excinfo:
            checker.verify_artifact_identity(
                archive_path,
                expected_sha256=exp_sha,
                expected_commit_sha=exp_commit,
                expected_source_name=exp_source,
                unpack_dir=unpack_dir,
            )
        assert isinstance(excinfo.value, build_release.BuildError)
        assert excinfo.value.reason_code == case["expected_reason"]
        if unpack_dir is not None:
            assert not unpack_dir.exists()


# ---------------------------------------------------------------------------
# 4. Offline CLI subprocess verification
# ---------------------------------------------------------------------------


def test_cli_verify_lists_outputs_and_rejects_tamper_and_wrong_commit(
    tmp_path: Path,
) -> None:
    build_dir, _ = _prepare_build(tmp_path / "build")
    archive = tmp_path / "cli-release.tar.gz"
    pack_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(CHECKER_PATH),
            "pack",
            "--build-dir",
            str(build_dir),
            "--out-archive",
            str(archive),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    pack_info = json.loads(pack_proc.stdout)
    expected_commit = FIXTURE["build_inputs"]["source"]["sha"]

    # Positive CLI verify without unpacking
    ok_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(CHECKER_PATH),
            "verify",
            "--archive",
            str(archive),
            "--expected-sha256",
            pack_info["sha256"],
            "--expected-commit",
            expected_commit,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(ok_proc.stdout)
    assert report["verified"] is True
    assert report["unpacked"] is False
    assert report["entry_points_executed"] is False
    assert "collector/scan.py" in report["expected_outputs"]

    # Negative CLI: deliberately mismatched expected SHA
    bad_sha_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(CHECKER_PATH),
            "verify",
            "--archive",
            str(archive),
            "--expected-sha256",
            "0" * 64,
            "--expected-commit",
            expected_commit,
            "--unpack-dir",
            str(tmp_path / "bad-sha-unpack"),
        ],
        capture_output=True,
        text=True,
    )
    assert bad_sha_proc.returncode == 1
    assert "archive_sha256_mismatch" in bad_sha_proc.stderr
    assert not (tmp_path / "bad-sha-unpack").exists()

    # Negative CLI: incorrect commit claim
    bad_commit_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(CHECKER_PATH),
            "verify",
            "--archive",
            str(archive),
            "--expected-sha256",
            pack_info["sha256"],
            "--expected-commit",
            "9" * 40,
            "--unpack-dir",
            str(tmp_path / "bad-commit-unpack"),
        ],
        capture_output=True,
        text=True,
    )
    assert bad_commit_proc.returncode == 1
    assert "commit_claim_mismatch" in bad_commit_proc.stderr
    assert not (tmp_path / "bad-commit-unpack").exists()

    # Negative CLI: change one archive byte and pass original SHA
    tampered_bytes = bytearray(archive.read_bytes())
    tampered_bytes[len(tampered_bytes) // 2] ^= 0x01
    archive.write_bytes(bytes(tampered_bytes))
    tamper_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(CHECKER_PATH),
            "verify",
            "--archive",
            str(archive),
            "--expected-sha256",
            pack_info["sha256"],
            "--expected-commit",
            expected_commit,
            "--unpack-dir",
            str(tmp_path / "tamper-unpack"),
        ],
        capture_output=True,
        text=True,
    )
    assert tamper_proc.returncode == 1
    assert "archive_sha256_mismatch" in tamper_proc.stderr
    assert not (tmp_path / "tamper-unpack").exists()
