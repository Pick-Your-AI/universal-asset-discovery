"""Contract tests for scripts/build-release/build_release.py.

Covers the UAD-E17-WP03-T01 acceptance criteria:
- a named source SHA, pinned toolchain and dependency locks are consumed and
  recorded in build metadata;
- api, dashboard and collector are packaged separately with hashes;
- a missing lock input fails closed;
- two clean offline scratch builds are reproducible (byte-identical), and a
  non-reproducible pair raises a filed exception naming the component;
- changing a dependency lock updates the recorded metadata.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "build-release"))

from build_release import (  # noqa: E402
    COMPONENTS,
    BuildError,
    ReproducibilityError,
    build_all,
    compare_builds,
    load_manifest,
    read_build_metadata,
    verify_reproducibility,
)

SOURCE_SHA = "0123456789abcdef0123456789abcdef01234567"
PAYLOADS = {
    "api": {"app.py": "# synthetic api\nprint('api')\n"},
    "dashboard": {"index.py": "# synthetic dashboard\nprint('dashboard')\n"},
    "collector": {"scan.py": "# synthetic collector\nprint('collector')\n"},
}


def _write_inputs(root: Path) -> tuple[Path, Path]:
    """Create synthetic component inputs and lock files; return (components, locks)."""
    components = root / "components"
    locks = root / "locks"
    locks.mkdir(parents=True)
    for component, files in PAYLOADS.items():
        component_dir = components / component
        component_dir.mkdir(parents=True)
        for name, content in files.items():
            (component_dir / name).write_text(content, encoding="utf-8")
    for component in COMPONENTS:
        (locks / f"{component}.lock").write_text(
            f"{component}==1.0.0\n", encoding="utf-8"
        )
    return components, locks


def _write_manifest(root: Path) -> Path:
    manifest = {
        "schema_version": "1.0.0",
        "source": {"name": "universal-asset-discovery", "sha": SOURCE_SHA},
        "toolchain": {"name": "python", "version": "3.12", "pinned_version": "3.12.9"},
        "dependency_locks": {
            "api": "locks/api.lock",
            "dashboard": "locks/dashboard.lock",
            "collector": "locks/collector.lock",
        },
    }
    manifest_path = root / "build-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest_path


def test_missing_dependency_lock_fails_closed(tmp_path: Path) -> None:
    components, _ = _write_inputs(tmp_path)
    manifest_path = _write_manifest(tmp_path)
    (tmp_path / "locks" / "dashboard.lock").unlink()

    with pytest.raises(BuildError, match="missing dependency lock for dashboard"):
        build_all(manifest_path, components, tmp_path / "out")


def test_cli_missing_lock_exits_nonzero(tmp_path: Path) -> None:
    components, _ = _write_inputs(tmp_path)
    manifest_path = _write_manifest(tmp_path)
    (tmp_path / "locks" / "collector.lock").unlink()

    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(ROOT / "scripts" / "build-release" / "build_release.py"),
            "build",
            "--manifest",
            str(manifest_path),
            "--components-root",
            str(components),
            "--out-dir",
            str(tmp_path / "out"),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "missing dependency lock for collector" in proc.stderr
    assert not (tmp_path / "out").exists()


def test_packages_three_components_separately_with_hashes_and_metadata(tmp_path: Path) -> None:
    components, _ = _write_inputs(tmp_path)
    manifest_path = _write_manifest(tmp_path)
    metadata = build_all(manifest_path, components, tmp_path / "out")
    out = tmp_path / "out"

    assert [item["component"] for item in metadata] == list(COMPONENTS)
    for component in COMPONENTS:
        package = out / component
        metadata_path = package / "build-metadata.json"
        assert metadata_path.is_file()
        record = json.loads(metadata_path.read_text(encoding="utf-8"))
        assert record["component"] == component
        assert record["source"] == {
            "name": "universal-asset-discovery",
            "sha": SOURCE_SHA,
        }
        assert record["toolchain"]["pinned_version"] == "3.12.9"
        assert record["dependency_locks"]["file"] == f"locks/{component}.lock"
        assert len(record["dependency_locks"]["sha256"]) == 64
        assert len(record["payload_sha256"]) == 64
        for entry in record["files"]:
            assert len(entry["sha256"]) == 64
            assert entry["size"] > 0
            assert (package / entry["path"]).is_file()

    # Component outputs are packaged separately: no cross-component files.
    assert {p.name for p in (out / "api").iterdir()} == {
        "app.py",
        "build-metadata.json",
    }
    assert {p.name for p in (out / "dashboard").iterdir()} == {
        "index.py",
        "build-metadata.json",
    }
    assert {p.name for p in (out / "collector").iterdir()} == {
        "scan.py",
        "build-metadata.json",
    }


def test_two_clean_offline_scratch_builds_are_reproducible(tmp_path: Path) -> None:
    components, _ = _write_inputs(tmp_path)
    manifest_path = _write_manifest(tmp_path)

    build_all(manifest_path, components, tmp_path / "out-a")
    build_all(manifest_path, components, tmp_path / "out-b")

    assert compare_builds(tmp_path / "out-a", tmp_path / "out-b") == []
    result = verify_reproducibility(tmp_path / "out-a", tmp_path / "out-b")
    assert result["reproducible"] is True

    meta_a = read_build_metadata(tmp_path / "out-a")
    meta_b = read_build_metadata(tmp_path / "out-b")
    for component in COMPONENTS:
        assert meta_a[component] == meta_b[component]
        assert meta_a[component]["payload_sha256"] == meta_b[component]["payload_sha256"]


def test_lock_change_updates_recorded_metadata(tmp_path: Path) -> None:
    components, locks = _write_inputs(tmp_path)
    manifest_path = _write_manifest(tmp_path)

    build_all(manifest_path, components, tmp_path / "out-a")
    (locks / "api.lock").write_text("api==1.0.1\n", encoding="utf-8")
    build_all(manifest_path, components, tmp_path / "out-b")

    meta_a = read_build_metadata(tmp_path / "out-a")
    meta_b = read_build_metadata(tmp_path / "out-b")
    assert (
        meta_a["api"]["dependency_locks"]["sha256"]
        != meta_b["api"]["dependency_locks"]["sha256"]
    )
    # The payload did not change; only the recorded lock digest did.
    assert meta_a["api"]["payload_sha256"] == meta_b["api"]["payload_sha256"]


def test_reproducibility_exception_names_component(tmp_path: Path) -> None:
    components, _ = _write_inputs(tmp_path)
    manifest_path = _write_manifest(tmp_path)

    build_all(manifest_path, components, tmp_path / "out-a")
    build_all(manifest_path, components, tmp_path / "out-b")
    # Tamper with one package in build B: the filed exception must name it.
    (tmp_path / "out-b" / "dashboard" / "index.py").write_text(
        "# tampered\n", encoding="utf-8"
    )

    with pytest.raises(ReproducibilityError) as excinfo:
        verify_reproducibility(tmp_path / "out-a", tmp_path / "out-b")
    assert excinfo.value.components == ["dashboard"]


def test_manifest_validation_fails_closed(tmp_path: Path) -> None:
    components, _ = _write_inputs(tmp_path)
    manifest = {
        "schema_version": "1.0.0",
        "source": {"name": "universal-asset-discovery", "sha": SOURCE_SHA},
        "toolchain": {"name": "python", "version": "3.12", "pinned_version": "3.12.9"},
        "dependency_locks": {
            "api": "locks/api.lock",
            "dashboard": "locks/dashboard.lock",
            "collector": "locks/collector.lock",
        },
    }

    cases = [
        ({**manifest, "schema_version": "0.9.0"}, "schema_version"),
        ({**manifest, "source": {"name": "x", "sha": "not-a-sha"}}, "40-hex"),
        (
            {**manifest, "toolchain": {"name": "python", "version": "3.12"}},
            "pinned_version",
        ),
        ({**manifest, "dependency_locks": {"api": "locks/api.lock"}}, "dependency_locks"),
    ]
    for broken, message in cases:
        manifest_path = tmp_path / "broken.json"
        manifest_path.write_text(json.dumps(broken), encoding="utf-8")
        with pytest.raises(BuildError, match=message):
            build_all(manifest_path, components, tmp_path / "out")


def test_load_manifest_roundtrip(tmp_path: Path) -> None:
    manifest_path = _write_manifest(tmp_path)
    manifest = load_manifest(manifest_path)
    assert manifest["source"]["sha"] == SOURCE_SHA
    assert manifest["toolchain"]["pinned_version"] == "3.12.9"
    assert set(manifest["dependency_locks"]) == set(COMPONENTS)
