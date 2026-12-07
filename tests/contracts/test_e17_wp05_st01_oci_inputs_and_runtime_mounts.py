"""Offline stdlib-only contract tests for UAD-E17-WP05-T01-ST01 (#1305).

Exercises every positive scenario and negative control in
``deploy/images/st01-oci-inputs-and-runtime-mounts-cases.json`` against the
parent T01 modules
(``deploy/images/e17_wp05_package_isolated_api_and_dashboard_images.py`` and
``deploy/images/e17_wp05_package_isolated_api_and_dashboard_images_runtime.py``):
- Base image SHA-256 digests are recorded and verified across manifest,
  Containerfiles, and built OCI archive config.json.
- Candidate OCI archive filesystem inventory matches the allowlist; unexpected
  synthetic files, fixture JSON, test files, OS/Python/Node dependency caches,
  privileged source inventory, and packaged credentials abort checks.
- Read-only rootfs and declared writable mounts only are enforced across
  Containerfile inspection, OCI archive config, and runtime startup.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

IMAGES_DIR = ROOT / "deploy" / "images"
MANIFEST_PATH = IMAGES_DIR / "image-manifest.json"
README_PATH = IMAGES_DIR / "README.md"
CASES_PATH = IMAGES_DIR / "st01-oci-inputs-and-runtime-mounts-cases.json"
T01_MODULE_PATH = IMAGES_DIR / "e17_wp05_package_isolated_api_and_dashboard_images.py"
T01_RUNTIME_PATH = IMAGES_DIR / "e17_wp05_package_isolated_api_and_dashboard_images_runtime.py"

SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


IMG_MOD = _load_module("uad_e17_wp05_t01_images_st01", T01_MODULE_PATH)
RT_MOD = _load_module("uad_e17_wp05_t01_runtime_st01", T01_RUNTIME_PATH)

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
POSITIVE_SCENARIOS: list[dict[str, Any]] = CASES_DATA["positive_scenarios"]
INJECTION_CONTROLS: list[dict[str, Any]] = CASES_DATA["injection_negative_controls"]
CONFIG_CONTROLS: list[dict[str, Any]] = CASES_DATA["oci_config_and_digest_negative_controls"]
CONTAINERFILE_CONTROLS: list[dict[str, Any]] = CASES_DATA["containerfile_negative_controls"]
RUNTIME_MOUNT_CONTROLS: list[dict[str, Any]] = CASES_DATA["runtime_mount_negative_controls"]


def _read_oci_archive(tar_path: Path) -> tuple[dict[str, Any], set[str], set[str]]:
    """Return (config_json, file_members, dir_members) from a disposable OCI archive."""
    with tarfile.open(tar_path, mode="r") as outer_tf:
        oci_config = json.loads(outer_tf.extractfile("config.json").read().decode("utf-8"))
        layer_bytes = outer_tf.extractfile("layer.tar").read()
    files: set[str] = set()
    dirs: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r") as layer_tf:
        for member in layer_tf.getmembers():
            if member.isdir():
                dirs.add(member.name.strip("/"))
            else:
                files.add(member.name.lstrip("/"))
    return oci_config, files, dirs


# ---------------------------------------------------------------------------
# 1. Fixture metadata, synthetic safety, base digests, and README doc sync
# ---------------------------------------------------------------------------


def test_st01_fixture_metadata_safety_and_doc_sync() -> None:
    assert CASES_DATA["work_item"] == "UAD-E17-WP05-T01-ST01"
    assert CASES_DATA["issue_number"] == 1305
    assert CASES_DATA["parent_work_item"] == "UAD-E17-WP05-T01"
    assert CASES_DATA["parent_issue_number"] == 1282
    assert CASES_DATA["deliverable_dir"] == "deploy/images"
    assert CASES_DATA["synthetic_only"] is True
    assert CASES_DATA["contains_real_pii_or_serials"] is False
    boundary = CASES_DATA["collections_boundary"]
    assert boundary["user_data_isolated"] is True
    assert boundary["hardware_catalog_isolated"] is True
    assert boundary["software_catalog_isolated"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["compute_opt_in_granted"] is False

    raw_cases = CASES_PATH.read_text(encoding="utf-8")
    readme_text = README_PATH.read_text(encoding="utf-8")
    for pattern, kind in SECRET_PATTERNS:
        assert pattern.search(raw_cases) is None, f"unexpected {kind} in {CASES_PATH.name}"
        assert pattern.search(readme_text) is None, f"unexpected {kind} in {README_PATH.name}"

    assert "UAD-E17-WP05-T01-ST01" in readme_text
    assert "#1305" in readme_text
    assert "st01-oci-inputs-and-runtime-mounts-cases.json" in readme_text
    assert "test_e17_wp05_st01_oci_inputs_and_runtime_mounts.py" in readme_text

    manifest = IMG_MOD.load_image_manifest(MANIFEST_PATH)
    assert manifest["subtask"] == "UAD-E17-WP05-T01-ST01"
    assert manifest["digest_policy"]["require_sha256_pin"] is True
    assert manifest["digest_policy"]["forbid_floating_tags"] is True
    rows = IMG_MOD.verify_readme_doc_sync(README_PATH, manifest)
    assert [row["component"] for row in rows] == ["api", "dashboard"]


def test_recorded_base_digests_and_allowlist_inputs_match_manifest_and_containerfiles() -> None:
    manifest = IMG_MOD.load_image_manifest(MANIFEST_PATH)
    for component in ("api", "dashboard"):
        expected_stages = CASES_DATA["recorded_base_digests"][component]
        manifest_stages = manifest["images"][component]["stages"]
        assert len(expected_stages) >= 2
        assert [
            {"stage": s["name"], "base_ref": s["base_ref"], "digest": s["digest"]}
            for s in manifest_stages
        ] == expected_stages
        for stage in expected_stages:
            assert SHA256_DIGEST_RE.fullmatch(stage["digest"])

        cf_path = ROOT / manifest["images"][component]["containerfile"]
        cf_result = IMG_MOD.inspect_containerfile(component, cf_path, manifest)
        assert cf_result["status"] == "passed"
        assert [
            {"stage": s["stage"], "base_ref": s["ref"], "digest": s["digest"]}
            for s in cf_result["stages"]
        ] == expected_stages

        expected_mounts = CASES_DATA["declared_writable_mounts"][component]
        assert cf_result["declared_scratch_mounts"] == sorted(expected_mounts)
        assert sorted(m["target"] for m in manifest["images"][component]["declared_writable_mounts"]) == sorted(
            expected_mounts
        )


# ---------------------------------------------------------------------------
# 2. Positive ST01 scenarios: base digests, allowlist, and runtime mounts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario",
    POSITIVE_SCENARIOS,
    ids=[case["case_id"] for case in POSITIVE_SCENARIOS],
)
def test_st01_positive_candidate_archive_allowlist_and_runtime_mounts(
    tmp_path: Path, scenario: dict[str, Any]
) -> None:
    component = scenario["component"]
    manifest = IMG_MOD.load_image_manifest(MANIFEST_PATH)
    allowlist = manifest["images"][component]["filesystem_allowlist"]

    tar_path = tmp_path / f"{component}-st01-candidate.tar"
    build_res = IMG_MOD.build_disposable_image_archive(
        component,
        repo_root=ROOT,
        out_tar_path=tar_path,
        manifest=manifest,
    )
    assert build_res["component"] == component
    assert build_res["file_count"] >= 3

    inspect_res = IMG_MOD.inspect_and_verify_image_archive(tar_path, component, manifest=manifest)
    assert inspect_res["status"] == "verified"
    assert inspect_res["user"] == scenario["expected_user"]
    assert inspect_res["exposed_ports"] == scenario["expected_ports"]
    assert inspect_res["readonly_rootfs"] is scenario["expected_readonly_rootfs"]
    assert inspect_res["writable_mounts"] == sorted(scenario["expected_writable_mounts"])
    assert inspect_res["base_digests"] == CASES_DATA["recorded_base_digests"][component]

    oci_config, file_members, dir_members = _read_oci_archive(tar_path)
    assert oci_config["base_digests"] == CASES_DATA["recorded_base_digests"][component]
    assert oci_config["config"]["ReadonlyRootfs"] is True
    assert sorted(m["Destination"] for m in oci_config["config"]["Mounts"]) == sorted(
        scenario["expected_writable_mounts"]
    )
    assert all(m["Type"] == "tmpfs" and m["ReadOnly"] is False for m in oci_config["config"]["Mounts"])

    # Every file and directory in the candidate archive must fall inside the allowlist.
    allowed_exact = set(allowlist["exact_files"])
    allowed_prefixes = tuple(allowlist["allowed_prefixes"])
    allowed_dirs = set(allowlist["allowed_directories"])
    for rel_file in file_members:
        assert rel_file in allowed_exact or (
            rel_file.startswith(allowed_prefixes) and rel_file.endswith(".py")
        ), f"unexpected file in positive candidate: {rel_file}"
    for rel_dir in dir_members:
        assert rel_dir in allowed_dirs or any(
            rel_dir.startswith(prefix.rstrip("/")) for prefix in allowed_prefixes
        ), f"unexpected dir in positive candidate: {rel_dir}"

    runtime_res = IMG_MOD.verify_runtime_readonly_and_probes(
        component, tmp_dir=tmp_path, manifest=manifest
    )
    assert set(runtime_res["probes"]) == set(scenario["expected_probe_routes"])
    assert runtime_res["probes"]["readiness"]["writable_mounts"] == sorted(
        scenario["expected_writable_mounts"]
    )
    assert runtime_res["probes"]["readiness"]["unwritable_root_verified"] is True
    assert runtime_res["scratch_write_verified"] is True
    assert runtime_res["unwritable_path_blocked"] is True
    assert not Path(runtime_res["unwritable_target"]).exists()


# ---------------------------------------------------------------------------
# 3. Negative controls: disposable image file injection aborts candidate checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    INJECTION_CONTROLS,
    ids=[case["case_id"] for case in INJECTION_CONTROLS],
)
def test_st01_disposable_image_injection_aborts_candidate_checks(
    tmp_path: Path, case: dict[str, Any]
) -> None:
    manifest = IMG_MOD.load_image_manifest(MANIFEST_PATH)
    component = case["component"]
    inject_files = {
        path: content.encode("utf-8") for path, content in case["inject_files"].items()
    }
    tar_path = tmp_path / f"{case['case_id']}.tar"
    IMG_MOD.build_disposable_image_archive(
        component,
        repo_root=ROOT,
        out_tar_path=tar_path,
        manifest=manifest,
        inject_files=inject_files,
    )

    with pytest.raises(IMG_MOD.ImagePolicyError) as excinfo:
        IMG_MOD.inspect_and_verify_image_archive(tar_path, component, manifest=manifest)
    assert excinfo.value.code == case["expected_error_code"]


# ---------------------------------------------------------------------------
# 4. Negative controls: OCI config, base digests, and declared mounts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    CONFIG_CONTROLS,
    ids=[case["case_id"] for case in CONFIG_CONTROLS],
)
def test_st01_oci_config_digest_and_mount_negative_controls(
    tmp_path: Path, case: dict[str, Any]
) -> None:
    manifest = IMG_MOD.load_image_manifest(MANIFEST_PATH)
    component = case["component"]
    tar_path = tmp_path / f"{case['case_id']}.tar"
    IMG_MOD.build_disposable_image_archive(
        component,
        repo_root=ROOT,
        out_tar_path=tar_path,
        manifest=manifest,
        override_config=case["override_config"],
    )

    with pytest.raises(IMG_MOD.ImagePolicyError) as excinfo:
        IMG_MOD.inspect_and_verify_image_archive(tar_path, component, manifest=manifest)
    assert excinfo.value.code == case["expected_error_code"]


# ---------------------------------------------------------------------------
# 5. Negative controls: Containerfile input pins & declared scratch mounts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    CONTAINERFILE_CONTROLS,
    ids=[case["case_id"] for case in CONTAINERFILE_CONTROLS],
)
def test_st01_containerfile_input_and_mount_negative_controls(
    tmp_path: Path, case: dict[str, Any]
) -> None:
    manifest = IMG_MOD.load_image_manifest(MANIFEST_PATH)
    component = case["component"]
    cf_src = ROOT / manifest["images"][component]["containerfile"]
    original = cf_src.read_text(encoding="utf-8")
    assert case["find"] in original, f"target snippet missing in {cf_src}"
    mutated_path = tmp_path / f"{case['case_id']}.Containerfile"
    mutated_path.write_text(
        original.replace(case["find"], case["replace"]),
        encoding="utf-8",
    )

    with pytest.raises(IMG_MOD.ImagePolicyError) as excinfo:
        IMG_MOD.inspect_containerfile(component, mutated_path, manifest)
    assert excinfo.value.code == case["expected_error_code"]


# ---------------------------------------------------------------------------
# 6. Negative controls: runtime writable mounts & unwritable rootfs enforcement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    RUNTIME_MOUNT_CONTROLS,
    ids=[case["case_id"] for case in RUNTIME_MOUNT_CONTROLS],
)
def test_st01_runtime_declared_mounts_only_negative_controls(
    tmp_path: Path, case: dict[str, Any]
) -> None:
    component = case["component"]
    tmp_scratch = tmp_path / "scratch-tmp"
    run_scratch = tmp_path / "scratch-run"
    tmp_scratch.mkdir(parents=True, exist_ok=True)
    run_scratch.mkdir(parents=True, exist_ok=True)

    mount_mode = case["mount_mode"]
    root_dir: Path | None = None
    scratch_mounts = [f"/tmp={tmp_scratch}", f"/run/uad-{component}={run_scratch}"]

    if mount_mode == "extra_undeclared":
        extra_dir = tmp_path / "extra-scratch"
        extra_dir.mkdir(parents=True, exist_ok=True)
        scratch_mounts.append(f"{case['extra_mount']}={extra_dir}")
    elif mount_mode == "cross_component":
        other = "dashboard" if component == "api" else "api"
        scratch_mounts = [f"/tmp={tmp_scratch}", f"/run/uad-{other}={run_scratch}"]
    elif mount_mode == "missing_run_mount":
        scratch_mounts = [f"/tmp={tmp_scratch}"]
    elif mount_mode == "relative_target":
        scratch_mounts = [f"tmp/relative={tmp_scratch}", f"/run/uad-{component}={run_scratch}"]
    elif mount_mode == "missing_host_dir":
        missing_dir = tmp_path / "does-not-exist"
        scratch_mounts = [f"/tmp={tmp_scratch}", f"/run/uad-{component}={missing_dir}"]
    elif mount_mode == "unwritable_host_dir":
        if os.geteuid() == 0:
            pytest.skip("root bypasses POSIX directory mode 0o555 write restriction")
        os.chmod(run_scratch, 0o555)
    elif mount_mode == "writable_root_dir":
        root_dir = tmp_path / "writable-root"
        (root_dir / "app").mkdir(parents=True, exist_ok=True)
        os.chmod(root_dir / "app", 0o755)
    elif mount_mode != "declared":
        raise AssertionError(f"unknown mount_mode: {mount_mode}")

    try:
        with pytest.raises(RT_MOD.RuntimePolicyError) as excinfo:
            RT_MOD.validate_runtime_config(
                component=component,
                uid=case["uid"],
                readonly_rootfs=case["readonly_rootfs"],
                scratch_mounts=scratch_mounts,
                root_dir=root_dir,
            )
        assert excinfo.value.code == case["expected_error_code"]
    finally:
        if mount_mode == "unwritable_host_dir" and run_scratch.exists():
            os.chmod(run_scratch, 0o755)
