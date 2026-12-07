"""Contract and runtime isolation tests for deploy/images/ (UAD-E17-WP05-T01, #1282, #1305).

100% offline, stdlib-only tests verifying:
- Digest-pinned multi-stage Containerfiles for isolated api and dashboard images.
- Non-root user (65532:65532), documented ports only, zero credentials/caches/privileged source.
- Filesystem inventory allowlist gate and disposable image injection rejection (#1305).
- Read-only root filesystem startup, liveness/readiness probes, declared writable mounts only,
  and intentionally unwritable root path enforcement (#1282).
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
IMAGES_DIR = ROOT / "deploy" / "images"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


img_mod = _load_module(
    "e17_wp05_package_isolated_api_and_dashboard_images",
    IMAGES_DIR / "e17_wp05_package_isolated_api_and_dashboard_images.py",
)
rt_mod = _load_module(
    "e17_wp05_package_isolated_api_and_dashboard_images_runtime",
    IMAGES_DIR / "e17_wp05_package_isolated_api_and_dashboard_images_runtime.py",
)


def _list_layer_members(tar_path: Path) -> set[str]:
    with tarfile.open(tar_path, mode="r") as outer_tf:
        layer_bytes = outer_tf.extractfile("layer.tar").read()
    with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r") as layer_tf:
        return {m.name for m in layer_tf.getmembers()}


# ---------------------------------------------------------------------------
# 1. Positive manifest, Containerfile, ignore rules, and doc-sync contracts
# ---------------------------------------------------------------------------


def test_manifest_and_readme_doc_sync() -> None:
    manifest = img_mod.load_image_manifest()
    rows = img_mod.verify_readme_doc_sync(IMAGES_DIR / "README.md", manifest)
    assert [row["component"] for row in rows] == ["api", "dashboard"]
    assert manifest["images"]["api"]["documented_ports"] == [8080]
    assert manifest["images"]["dashboard"]["documented_ports"] == [8081]


def test_ignore_files_exclude_privileged_inventory_fixtures_and_caches() -> None:
    status = img_mod.inspect_ignore_files(IMAGES_DIR)
    assert status["status"] == "passed"


@pytest.mark.parametrize("component", ["api", "dashboard"])
def test_containerfiles_pass_digest_pin_nonroot_and_port_inspection(component: str) -> None:
    manifest = img_mod.load_image_manifest()
    cf_path = ROOT / manifest["images"][component]["containerfile"]
    result = img_mod.inspect_containerfile(component, cf_path, manifest)
    assert result["status"] == "passed"
    assert len(result["stages"]) == 2
    assert result["user"] == "65532:65532"
    assert result["exposed_ports"] == manifest["images"][component]["documented_ports"]


# ---------------------------------------------------------------------------
# 2. Negative Containerfile inspection cases (fail closed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutator", "expected_code"),
    [
        (
            lambda txt: txt.replace(
                "gcr.io/distroless/python3-debian12:nonroot@sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "gcr.io/distroless/python3-debian12:latest",
            ),
            "floating_tag",
        ),
        (
            lambda txt: txt.replace(
                "python:3.12.9-slim-bookworm@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "python:3.12.9-slim-bookworm",
            ),
            "unpinned_base",
        ),
        (
            lambda txt: txt.replace(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            ),
            "base_digest_mismatch",
        ),
        (
            lambda txt: txt.replace("USER 65532:65532", "USER 0:0"),
            "root_user_forbidden",
        ),
        (
            lambda txt: txt.replace("USER 65532:65532", ""),
            "root_user_forbidden",
        ),
        (
            lambda txt: txt.replace("EXPOSE 8080", "EXPOSE 8080 5432"),
            "undocumented_port_exposed",
        ),
        (
            lambda txt: txt + "\nCOPY collectors /app/collectors\n",
            "privileged_source_or_forbidden_copy",
        ),
        (
            lambda txt: txt + "\nCOPY apps/dashboard /app/apps/dashboard\n",
            "privileged_source_or_forbidden_copy",
        ),
        (
            lambda txt: txt.replace('"--readonly-rootfs", ', ""),
            "writable_rootfs_forbidden",
        ),
        (
            lambda txt: txt.replace('"/run/uad-api"', '"/var/lib/postgresql"'),
            "undeclared_writable_mount",
        ),
        (
            lambda txt: txt + '\nENV API_SECRET_TOKEN="synthetic-example-secret"\n',
            "packaged_credential_detected",
        ),
    ],
)
def test_containerfile_rejects_policy_violations(tmp_path: Path, mutator, expected_code: str) -> None:
    manifest = img_mod.load_image_manifest()
    original = (IMAGES_DIR / "api" / "Containerfile").read_text(encoding="utf-8")
    broken_cf = tmp_path / "Containerfile"
    broken_cf.write_text(mutator(original), encoding="utf-8")

    with pytest.raises(img_mod.ImagePolicyError) as excinfo:
        img_mod.inspect_containerfile("api", broken_cf, manifest)
    assert excinfo.value.code == expected_code


# ---------------------------------------------------------------------------
# 3. Disposable OCI archive build, allowlist verification & reproducibility
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("component", ["api", "dashboard"])
def test_disposable_image_archive_passes_allowlist_and_excludes_privileged_data(
    tmp_path: Path, component: str
) -> None:
    manifest = img_mod.load_image_manifest()
    tar_a = tmp_path / f"{component}-a.tar"
    tar_b = tmp_path / f"{component}-b.tar"

    build_a = img_mod.build_disposable_image_archive(
        component, repo_root=ROOT, out_tar_path=tar_a, manifest=manifest
    )
    build_b = img_mod.build_disposable_image_archive(
        component, repo_root=ROOT, out_tar_path=tar_b, manifest=manifest
    )

    assert build_a["layer_sha256"] == build_b["layer_sha256"]
    assert build_a["config_sha256"] == build_b["config_sha256"]

    report = img_mod.inspect_and_verify_image_archive(tar_a, component, manifest=manifest)
    assert report["status"] == "verified"
    assert report["user"] == "65532:65532"
    assert report["readonly_rootfs"] is True

    members = _list_layer_members(tar_a)
    assert "app/uad_runtime_entrypoint.py" in members
    assert not any("fixtures" in m for m in members)
    assert not any(Path(m).name.startswith("test_") for m in members)
    assert not any("__pycache__" in m or m.endswith(".pyc") for m in members)
    assert not any(m.startswith(("collectors/", "app/collectors/", "database/", "services/ingest/")) for m in members)
    if component == "api":
        assert not any("apps/dashboard" in m for m in members)
    else:
        assert not any("services/api" in m for m in members)


# ---------------------------------------------------------------------------
# 4. Disposable image unexpected file injection & OCI config tampering (#1305)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("component", "inject_files", "expected_code"),
    [
        (
            "api",
            {"app/unexpected-synthetic-file.txt": b"unexpected synthetic payload\n"},
            "path_not_in_allowlist",
        ),
        (
            "api",
            {"app/services/api/synthetic_fixtures.json": b'{"synthetic": true}\n'},
            "unexpected_fixture_data",
        ),
        (
            "dashboard",
            {"app/tests/fixtures/synthetic_leak.json": b'{"synthetic": true}\n'},
            "unexpected_fixture_data",
        ),
        (
            "api",
            {"app/services/api/test_synthetic_leak.py": b"def test_leak():\n    pass\n"},
            "unexpected_fixture_data",
        ),
        (
            "api",
            {"var/lib/apt/lists/synthetic-debian-packages": b"Package: synthetic\n"},
            "package_index_cache_detected",
        ),
        (
            "dashboard",
            {"root/.cache/pip/wheels/synthetic-0.1.0-py3-none-any.whl": b"PK\x03\x04synthetic"},
            "package_index_cache_detected",
        ),
        (
            "api",
            {"app/services/api/__pycache__/synthetic.cpython-312.pyc": b"\x00\x00\x00\x00"},
            "package_index_cache_detected",
        ),
        (
            "api",
            {"app/collectors/boinc/synthetic_collector.py": b"# privileged collector\n"},
            "privileged_source_inventory_detected",
        ),
        (
            "dashboard",
            {"app/services/api/architecture/contracts/synthetic_api.py": b"# cross-plane leak\n"},
            "privileged_source_inventory_detected",
        ),
        (
            "api",
            {"app/.env": b"UAD_SYNTHETIC_SECRET=placeholder-secret-value\n"},
            "credential_file_detected",
        ),
        (
            "dashboard",
            {"app/apps/dashboard/synthetic_cred.py": b'API_KEY = "synthetic-placeholder-key-12345"\n'},
            "packaged_credential_detected",
        ),
    ],
)
def test_disposable_image_rejects_injected_synthetic_files(
    tmp_path: Path, component: str, inject_files: dict[str, bytes], expected_code: str
) -> None:
    manifest = img_mod.load_image_manifest()
    tar_path = tmp_path / f"{component}-injected.tar"
    img_mod.build_disposable_image_archive(
        component,
        repo_root=ROOT,
        out_tar_path=tar_path,
        manifest=manifest,
        inject_files=inject_files,
    )

    with pytest.raises(img_mod.ImagePolicyError) as excinfo:
        img_mod.inspect_and_verify_image_archive(tar_path, component, manifest=manifest)
    assert excinfo.value.code == expected_code


@pytest.mark.parametrize(
    ("override_config", "expected_code"),
    [
        ({"config": {"User": "0:0"}}, "root_user_forbidden"),
        ({"config": {"ExposedPorts": {"8080/tcp": {}, "9999/tcp": {}}}}, "undocumented_port_exposed"),
        ({"config": {"ReadonlyRootfs": False}}, "writable_rootfs_forbidden"),
        (
            {
                "config": {
                    "Mounts": [
                        {"Destination": "/tmp", "Type": "tmpfs", "ReadOnly": False, "Options": ["noexec"]},
                        {"Destination": "/run/uad-api", "Type": "tmpfs", "ReadOnly": False, "Options": ["noexec"]},
                        {"Destination": "/app/data", "Type": "tmpfs", "ReadOnly": False, "Options": ["noexec"]},
                    ]
                }
            },
            "undeclared_writable_mount",
        ),
        (
            {
                "base_digests": [
                    {
                        "stage": "builder",
                        "base_ref": "python:3.12.9-slim-bookworm",
                        "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    }
                ]
            },
            "base_digest_mismatch",
        ),
    ],
)
def test_disposable_image_rejects_tampered_oci_config(
    tmp_path: Path, override_config: dict, expected_code: str
) -> None:
    manifest = img_mod.load_image_manifest()
    tar_path = tmp_path / "api-tampered.tar"
    img_mod.build_disposable_image_archive(
        "api",
        repo_root=ROOT,
        out_tar_path=tar_path,
        manifest=manifest,
        override_config=override_config,
    )

    with pytest.raises(img_mod.ImagePolicyError) as excinfo:
        img_mod.inspect_and_verify_image_archive(tar_path, "api", manifest=manifest)
    assert excinfo.value.code == expected_code


# ---------------------------------------------------------------------------
# 5. Read-only rootfs runtime startup, probes & unwritable path (#1282)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("component", ["api", "dashboard"])
def test_runtime_starts_with_readonly_rootfs_probes_and_unwritable_path(
    tmp_path: Path, component: str
) -> None:
    manifest = img_mod.load_image_manifest()
    result = img_mod.verify_runtime_readonly_and_probes(
        component, tmp_dir=tmp_path, manifest=manifest
    )
    assert result["probes"]["liveness"]["status"] == "ok"
    assert result["probes"]["liveness"]["readonly_rootfs"] is True
    assert result["probes"]["readiness"]["status"] == "ready"
    assert result["probes"]["readiness"]["uid"] == 65532
    assert result["probes"]["readiness"]["documented_port"] == manifest["images"][component]["documented_ports"][0]
    assert result["probes"]["readiness"]["unwritable_root_verified"] is True
    assert result["scratch_write_verified"] is True
    assert result["unwritable_path_blocked"] is True
    assert not Path(result["unwritable_target"]).exists()


def test_runtime_refuses_insecure_startup_configs(tmp_path: Path) -> None:
    tmp_scratch = tmp_path / "tmp"
    run_scratch = tmp_path / "run"
    tmp_scratch.mkdir()
    run_scratch.mkdir()

    # 1. Root UID rejected fail-closed.
    with pytest.raises(rt_mod.RuntimePolicyError) as exc_root:
        rt_mod.validate_runtime_config(
            component="api",
            uid=0,
            readonly_rootfs=True,
            scratch_mounts=[f"/tmp={tmp_scratch}", f"/run/uad-api={run_scratch}"],
        )
    assert exc_root.value.code == "root_user_forbidden"

    # 2. Writable rootfs rejected fail-closed.
    with pytest.raises(rt_mod.RuntimePolicyError) as exc_rw:
        rt_mod.validate_runtime_config(
            component="api",
            uid=65532,
            readonly_rootfs=False,
            scratch_mounts=[f"/tmp={tmp_scratch}", f"/run/uad-api={run_scratch}"],
        )
    assert exc_rw.value.code == "writable_rootfs_forbidden"

    # 3. Undeclared writable mount rejected fail-closed.
    with pytest.raises(rt_mod.RuntimePolicyError) as exc_mount:
        rt_mod.validate_runtime_config(
            component="dashboard",
            uid=65532,
            readonly_rootfs=True,
            scratch_mounts=[
                f"/tmp={tmp_scratch}",
                f"/run/uad-dashboard={run_scratch}",
                "/app/data",
            ],
        )
    assert exc_mount.value.code == "undeclared_writable_mount"

    # 4. Missing required scratch mount rejected fail-closed.
    with pytest.raises(rt_mod.RuntimePolicyError) as exc_missing:
        rt_mod.validate_runtime_config(
            component="api",
            uid=65532,
            readonly_rootfs=True,
            scratch_mounts=[f"/tmp={tmp_scratch}"],
        )
    assert exc_missing.value.code == "missing_scratch_mount"

    # 5. Writable root_dir rejected fail-closed.
    writable_root = tmp_path / "writable-root"
    (writable_root / "app").mkdir(parents=True)
    os.chmod(writable_root / "app", 0o755)
    with pytest.raises(rt_mod.RuntimePolicyError) as exc_writable_root:
        rt_mod.validate_runtime_config(
            component="api",
            uid=65532,
            readonly_rootfs=True,
            scratch_mounts=[f"/tmp={tmp_scratch}", f"/run/uad-api={run_scratch}"],
            root_dir=writable_root,
        )
    assert exc_writable_root.value.code == "rootfs_unexpectedly_writable"


def test_cli_verify_all_succeeds() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(IMAGES_DIR / "e17_wp05_package_isolated_api_and_dashboard_images.py"),
            "verify-all",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "passed"
    assert set(payload["components"]) == {"api", "dashboard"}
