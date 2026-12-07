"""Contract and disposable-server tests for deploy/dashboard/rollout.yaml.

Covers UAD-E17-WP12-T01 (#1289), parent UAD-E17-WP12 (#1268), and subtask
UAD-E17-WP12-T01-ST01 (#1312) 100% offline using synthetic fixtures only.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
MOD_PATH = (
    ROOT
    / "deploy"
    / "dashboard"
    / "e17_wp12_publish_a_configuration_bound_static_dashboard_m.py"
)
ROLLOUT_PATH = ROOT / "deploy" / "dashboard" / "rollout.yaml"
DOC_PATH = ROOT / "docs" / "release" / "publish-a-configuration-bound-static-dashboard-m.md"
OVERLAYS_DIR = ROOT / "config" / "overlays"
IMAGE_MANIFEST_PATH = ROOT / "deploy" / "images" / "image-manifest.json"
API_COMPAT_PATH = ROOT / "services" / "api" / "versions" / "compat" / "versions_compat.py"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp12_publish_a_configuration_bound_static_dashboard_m",
    MOD_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
m = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = m
_SPEC.loader.exec_module(m)

_COMPAT_SPEC = importlib.util.spec_from_file_location(
    "e17_wp12_test_api_versions_compat",
    API_COMPAT_PATH,
)
assert _COMPAT_SPEC is not None and _COMPAT_SPEC.loader is not None
api_compat = importlib.util.module_from_spec(_COMPAT_SPEC)
sys.modules[_COMPAT_SPEC.name] = api_compat
_COMPAT_SPEC.loader.exec_module(api_compat)


def _build_releases_a_and_b(tmp_path: Path) -> tuple[dict, dict]:
    doc = m.parse_yaml_subset(ROLLOUT_PATH.read_text(encoding="utf-8"))
    bundles: dict[str, dict] = {}
    for rel_key in ("release-a", "release-b"):
        spec = doc["releases"][rel_key]
        overlay = json.loads((OVERLAYS_DIR / f"{spec['environment']}.json").read_text(encoding="utf-8"))
        bundles[rel_key] = m.build_synthetic_release_bundle(
            release_id=spec["release_id"],
            candidate_id=spec["candidate_id"],
            version=spec["version"],
            api_compat_range=spec["api_compat_range"],
            overlay=overlay,
            out_dir=tmp_path / rel_key,
            feature_flags=spec["feature_flags"],
        )
    return bundles["release-a"], bundles["release-b"]


# ---------------------------------------------------------------------------
# 1. Rollout manifest & configuration-binding contracts
# ---------------------------------------------------------------------------


def test_deliverables_exist_and_rollout_validates() -> None:
    assert ROLLOUT_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "deploy" / "dashboard" / "__init__.py").exists()

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "deploy/dashboard/rollout.yaml" in doc_text
    assert "/preview/{candidate_id}/" in doc_text
    assert "#1289" in doc_text and "#1312" in doc_text

    report = m.verify_rollout_manifest(ROLLOUT_PATH, repo_root=ROOT)
    assert report["status"] == "verified"
    assert report["releases"] == ["release-a", "release-b"]
    assert report["environments"] == ["dev", "production", "staging"]


def test_rollout_binds_image_overlays_and_api_versions() -> None:
    doc = m.parse_yaml_subset(ROLLOUT_PATH.read_text(encoding="utf-8"))
    img_manifest = json.loads(IMAGE_MANIFEST_PATH.read_text(encoding="utf-8"))
    dash_runtime = next(
        s for s in img_manifest["images"]["dashboard"]["stages"] if s["name"] == "runtime"
    )
    assert doc["metadata"]["image_ref"] == f"uad-dashboard@{dash_runtime['digest']}"
    assert doc["architecture_boundaries"]["collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert doc["architecture_boundaries"]["tenant_data_bundled"] is False
    assert doc["architecture_boundaries"]["passive_discovery_only"] is True if "passive_discovery_only" in doc["architecture_boundaries"] else doc["metadata"]["passive_discovery_only"] is True
    assert doc["metadata"]["compute_opt_in_required"] is True

    # Supported & sunset API versions match services/api/versions/compat/versions_compat.py
    assert set(doc["api_compatibility"]["supported_api_versions"]) == set(api_compat.CONTRACT_VERSIONS)
    assert set(doc["api_compatibility"]["sunset_api_versions"]) == set(api_compat.SUNSET_VERSIONS)


@pytest.mark.parametrize(
    ("target", "replacement", "expected_code"),
    [
        ("tenant_data_bundled: false", "tenant_data_bundled: true", "rollout_validation_failed"),
        ("no-cache, no-store, must-revalidate", "public, max-age=86400", "rollout_validation_failed"),
        ("public, max-age=31536000, immutable", "no-store", "rollout_validation_failed"),
        ("enforce_candidate_asset_prefix: true", "enforce_candidate_asset_prefix: false", "rollout_validation_failed"),
        ("/preview/cand-a/", "/preview/cand-b/", "wrong_route_asset"),
        ("passive_discovery_only: true", "passive_discovery_only: false", "rollout_validation_failed"),
    ],
)
def test_rollout_validation_rejects_policy_tampering(
    tmp_path: Path, target: str, replacement: str, expected_code: str
) -> None:
    raw = ROLLOUT_PATH.read_text(encoding="utf-8")
    assert target in raw
    tampered = raw.replace(target, replacement, 1)
    bad_path = tmp_path / "rollout.yaml"
    bad_path.write_text(tampered, encoding="utf-8")

    with pytest.raises(m.RolloutManifestError) as exc_info:
        m.verify_rollout_manifest(bad_path, repo_root=ROOT)
    assert exc_info.value.code == expected_code


def test_rollout_validation_rejects_seeded_secret_marker_in_yaml(tmp_path: Path) -> None:
    raw = ROLLOUT_PATH.read_text(encoding="utf-8")
    marker = "SEEDED_" + "SECRET_MARKER_SYNTHETIC"
    bad_path = tmp_path / "rollout.yaml"
    bad_path.write_text(raw + f"\n# {marker}\n", encoding="utf-8")

    with pytest.raises(m.RolloutManifestError) as exc_info:
        m.verify_rollout_manifest(bad_path, repo_root=ROOT)
    assert exc_info.value.code == "seeded_secret_marker_detected"


# ---------------------------------------------------------------------------
# 2. Public-only runtime config & SemVer compatibility boundaries
# ---------------------------------------------------------------------------


def test_public_runtime_config_excludes_overlay_secrets_and_tenant_fields() -> None:
    prod_overlay = json.loads((OVERLAYS_DIR / "production.json").read_text(encoding="utf-8"))
    cfg = m.build_public_runtime_config(
        overlay=prod_overlay,
        release_id="release-b",
        candidate_id="cand-b",
        api_compat_range=">=1.1.0 <2.0.0",
    )
    assert set(cfg) == set(m.ALLOWED_PUBLIC_CONFIG_KEYS)
    serialized = json.dumps(cfg)
    assert "secretref://" not in serialized
    assert "postgresql" not in serialized
    assert "database_url" not in cfg
    assert "secret_refs" not in cfg
    assert "default_tenant_id" not in cfg


@pytest.mark.parametrize(
    "bad_key",
    ["tenant_id", "device_id", "serial_number", "api_key", "database_url", "raw_payload", "secret"],
)
def test_public_runtime_config_rejects_private_or_secret_keys(bad_key: str) -> None:
    staging_overlay = json.loads((OVERLAYS_DIR / "staging.json").read_text(encoding="utf-8"))
    cfg = m.build_public_runtime_config(
        overlay=staging_overlay,
        release_id="release-a",
        candidate_id="cand-a",
        api_compat_range=">=1.0.0 <1.2.0",
    )
    cfg[bad_key] = "synthetic-placeholder-val"
    with pytest.raises(m.RolloutManifestError):
        m.validate_public_runtime_config(cfg)


@pytest.mark.parametrize(
    ("api_version", "compat_range", "expected_ok"),
    [
        ("1.0.0", ">=1.0.0 <1.2.0", True),
        ("1.1.0", ">=1.0.0 <1.2.0", True),
        ("1.1.99", ">=1.0.0 <1.2.0", True),
        ("1.2.0", ">=1.0.0 <1.2.0", False),
        ("0.9.0", ">=1.0.0 <1.2.0", False),
        ("1.0.0", ">=1.1.0 <2.0.0", False),
        ("1.1.0", ">=1.1.0 <2.0.0", True),
        ("1.9.0", ">=1.1.0 <2.0.0", True),
        ("2.0.0", ">=1.1.0 <2.0.0", False),
        ("unknown", ">=1.0.0 <1.2.0", False),
        ("01.0.0", ">=1.0.0 <1.2.0", False),
        ("", ">=1.0.0 <1.2.0", False),
        (None, ">=1.0.0 <1.2.0", False),
    ],
)
def test_semver_api_compatibility_boundaries_and_fallback(
    api_version: object, compat_range: str, expected_ok: bool
) -> None:
    res = m.evaluate_api_compatibility(api_version, compat_range)
    assert res["compatible"] is expected_ok
    if expected_ok:
        assert res["status"] == "ok"
        assert res["fallback"] is None
    else:
        assert res["status"] == "incompatible_api_version"
        fb = res["fallback"]
        assert fb["code"] == "incompatible_api_version"
        assert fb["action"] == "render_incompatible_fallback"
        assert fb["http_status"] == 426
        assert fb["expose_assets"] is False
        assert fb["reload_required"] is True


# ---------------------------------------------------------------------------
# 3. Bundle verification negative controls (wrong-route, secret marker, missing chunk, hash mismatch)
# ---------------------------------------------------------------------------


def test_bundle_verification_rejects_wrong_route_assets(tmp_path: Path) -> None:
    rel_a, _ = _build_releases_a_and_b(tmp_path)
    bundle_dir = Path(rel_a["bundle_dir"])
    manifest_path = bundle_dir / "asset-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Case 1: cross-candidate route path
    manifest["assets"]["app.js"]["path"] = "/preview/cand-b/assets/app." + m._short_hash(
        manifest["assets"]["app.js"]["sha256"]
    ) + ".js"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    with pytest.raises(m.RolloutManifestError) as exc_info:
        m.verify_release_bundle(bundle_dir)
    assert exc_info.value.code == "wrong_route_asset"


def test_bundle_verification_rejects_index_referencing_wrong_route_script(tmp_path: Path) -> None:
    rel_a, _ = _build_releases_a_and_b(tmp_path)
    bundle_dir = Path(rel_a["bundle_dir"])
    index_path = bundle_dir / "index.html"
    manifest_path = bundle_dir / "asset-manifest.json"

    bad_html = index_path.read_text(encoding="utf-8").replace(
        rel_a["manifest"]["assets"]["vendor.js"]["path"],
        "/preview/cand-b/assets/vendor.deadbeef1234.js",
    )
    index_bytes = bad_html.encode("utf-8")
    index_path.write_bytes(index_bytes)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["index_sha256"] = m._sha256_digest(index_bytes)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    with pytest.raises(m.RolloutManifestError) as exc_info:
        m.verify_release_bundle(bundle_dir)
    assert exc_info.value.code == "wrong_route_asset"


def test_bundle_verification_rejects_seeded_secret_marker_in_config_and_chunk(tmp_path: Path) -> None:
    rel_a, rel_b = _build_releases_a_and_b(tmp_path)
    marker = "SEEDED_" + "SECRET_MARKER_TEST"

    # Inject into runtime-config.json
    dir_a = Path(rel_a["bundle_dir"])
    cfg_path = dir_a / "runtime-config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["environment"] = marker
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    with pytest.raises(m.RolloutManifestError) as exc_a:
        m.verify_release_bundle(dir_a)
    assert exc_a.value.code == "seeded_secret_marker_detected"

    # Inject into JS chunk
    dir_b = Path(rel_b["bundle_dir"])
    app_rel = rel_b["manifest"]["assets"]["app.js"]["path"].lstrip("/")
    app_file = dir_b / app_rel
    app_file.write_text(app_file.read_text(encoding="utf-8") + f"\n// {marker}\n", encoding="utf-8")
    with pytest.raises(m.RolloutManifestError) as exc_b:
        m.verify_release_bundle(dir_b)
    assert exc_b.value.code == "seeded_secret_marker_detected"


def test_bundle_verification_rejects_missing_chunk_and_hash_mismatch(tmp_path: Path) -> None:
    rel_a, rel_b = _build_releases_a_and_b(tmp_path)

    # Missing chunk
    dir_a = Path(rel_a["bundle_dir"])
    vendor_rel = rel_a["manifest"]["assets"]["vendor.js"]["path"].lstrip("/")
    (dir_a / vendor_rel).unlink()
    with pytest.raises(m.RolloutManifestError) as exc_missing:
        m.verify_release_bundle(dir_a)
    assert exc_missing.value.code == "missing_chunk"

    # Tampered chunk bytes -> content_hash_mismatch
    dir_b = Path(rel_b["bundle_dir"])
    css_rel = rel_b["manifest"]["assets"]["styles.css"]["path"].lstrip("/")
    css_file = dir_b / css_rel
    css_file.write_text(css_file.read_text(encoding="utf-8") + "\n/* tampered */\n", encoding="utf-8")
    with pytest.raises(m.RolloutManifestError) as exc_hash:
        m.verify_release_bundle(dir_b)
    assert exc_hash.value.code == "content_hash_mismatch"


# ---------------------------------------------------------------------------
# 4. Disposable loopback static server: Release A & B, preview routes,
#    deep links, stale index, missing chunk, wrong-route asset, injected marker
# ---------------------------------------------------------------------------


def test_disposable_server_preview_routes_deep_links_and_cache_headers(tmp_path: Path) -> None:
    rel_a, rel_b = _build_releases_a_and_b(tmp_path)
    dir_a = Path(rel_a["bundle_dir"])
    dir_b = Path(rel_b["bundle_dir"])

    with m.DisposableDashboardServer(
        active_bundle_dir=dir_a,
        preview_bundle_dirs={"cand-a": dir_a, "cand-b": dir_b},
        active_api_version="1.1.0",
    ) as srv:
        # 1. Preview route A & B load exact candidate assets with no-cache HTML
        for cand_id, rel in (("cand-a", rel_a), ("cand-b", rel_b)):
            other_rel = rel_b if cand_id == "cand-a" else rel_a
            status, headers, body = srv.request(f"/preview/{cand_id}/")
            assert status == 200
            assert headers["cache-control"] == "no-cache, no-store, must-revalidate"
            assert headers["x-content-type-options"] == "nosniff"
            assert headers["x-frame-options"] == "DENY"
            html_txt = body.decode("utf-8")
            assert f'content="{rel["release_id"]}"' in html_txt
            assert f'content="{cand_id}"' in html_txt
            for asset_meta in rel["manifest"]["assets"].values():
                expected_preview_asset = f"/preview/{cand_id}" + asset_meta["path"]
                assert expected_preview_asset in html_txt
                a_status, a_headers, a_body = srv.request(expected_preview_asset)
                assert a_status == 200
                assert a_headers["cache-control"] == "public, max-age=31536000, immutable"
                assert a_headers["x-content-type-options"] == "nosniff"
                assert "sha256:" + hashlib.sha256(a_body).hexdigest() == asset_meta["sha256"]
            for other_asset in other_rel["manifest"]["assets"].values():
                assert other_asset["path"] not in html_txt

        # 2. Representative deep links on active and preview routes
        dl_status, dl_headers, dl_body = srv.request(
            "/preview/cand-b/inventory/devices?sort=name&order=asc"
        )
        assert dl_status == 200
        assert dl_headers["cache-control"] == "no-cache, no-store, must-revalidate"
        assert 'content="release-b"' in dl_body.decode("utf-8")

        active_dl_status, active_dl_headers, active_dl_body = srv.request(
            "/catalog/hardware?sort=vendor&order=asc"
        )
        assert active_dl_status == 200
        assert active_dl_headers["cache-control"] == "no-cache, no-store, must-revalidate"
        assert 'content="release-a"' in active_dl_body.decode("utf-8")

        # Deep link carrying private query parameter is rejected fail-closed
        bad_q_status, _, bad_q_body = srv.request(
            "/inventory/devices?tenant_id=synthetic-tenant-only"
        )
        assert bad_q_status == 400
        assert json.loads(bad_q_body)["error"] == "forbidden_private_query_param"

        # 3. Runtime config is served no-store and contains public settings only
        rc_status, rc_headers, rc_body = srv.request("/preview/cand-b/runtime-config.json")
        assert rc_status == 200
        assert rc_headers["cache-control"] == "no-store, max-age=0"
        rc_json = json.loads(rc_body)
        assert set(rc_json) == set(m.ALLOWED_PUBLIC_CONFIG_KEYS)
        assert rc_json["release_id"] == "release-b"


def test_disposable_server_stale_index_and_api_incompatibility(tmp_path: Path) -> None:
    rel_a, rel_b = _build_releases_a_and_b(tmp_path)
    dir_a = Path(rel_a["bundle_dir"])
    dir_b = Path(rel_b["bundle_dir"])

    # Server rolled forward to Release B while serving API 1.1.0
    with m.DisposableDashboardServer(
        active_bundle_dir=dir_b,
        preview_bundle_dirs={"cand-a": dir_a, "cand-b": dir_b},
        active_api_version="1.1.0",
    ) as srv:
        # Mock stale cached HTML from Release A hits active Release B server
        stale_status, stale_headers, stale_body = srv.request(
            "/compat-check",
            headers={
                "X-UAD-Index-Release": rel_a["release_id"],
                "X-UAD-Index-Config-Sha256": rel_a["config_sha256"],
                "X-UAD-Index-Sha256": rel_a["index_sha256"],
                "X-UAD-Index-Api-Compat": rel_a["api_compat_range"],
            },
        )
        assert stale_status == 409
        assert stale_headers["cache-control"] == "no-store"
        stale_payload = json.loads(stale_body)
        assert stale_payload["status"] == "fallback"
        assert stale_payload["reason"] == "stale_index_mismatch"
        assert stale_payload["expose_assets"] is False
        assert stale_payload["reload_required"] is True

        # Active Release B index against API 1.1.0 passes
        ok_status, _, ok_body = srv.request(
            "/compat-check",
            headers={
                "X-UAD-Index-Release": rel_b["release_id"],
                "X-UAD-Index-Config-Sha256": rel_b["config_sha256"],
                "X-UAD-Index-Sha256": rel_b["index_sha256"],
                "X-UAD-Index-Api-Compat": rel_b["api_compat_range"],
                "X-UAD-API-Version": "1.1.0",
            },
        )
        assert ok_status == 200
        ok_payload = json.loads(ok_body)
        assert ok_payload["status"] == "ok"
        assert ok_payload["expose_assets"] is True

        # Incompatible API version (2.0.0) triggers clear fallback (426)
        incompat_status, incompat_headers, incompat_body = srv.request(
            "/compat-check",
            headers={
                "X-UAD-Index-Release": rel_b["release_id"],
                "X-UAD-Index-Config-Sha256": rel_b["config_sha256"],
                "X-UAD-Index-Sha256": rel_b["index_sha256"],
                "X-UAD-Index-Api-Compat": rel_b["api_compat_range"],
                "X-UAD-API-Version": "2.0.0",
            },
        )
        assert incompat_status == 426
        assert incompat_headers["cache-control"] == "no-store"
        incompat_payload = json.loads(incompat_body)
        assert incompat_payload["status"] == "fallback"
        assert incompat_payload["reason"] == "incompatible_api_version"
        assert incompat_payload["expose_assets"] is False
        assert incompat_payload["reload_required"] is True

        # Stale Release A preview check against API 1.2.0 fails closed
        prev_status, _, prev_body = srv.request(
            "/preview/cand-a/compat-check?api_version=1.2.0",
        )
        assert prev_status == 426
        assert json.loads(prev_body)["reason"] == "incompatible_api_version"


def test_disposable_server_missing_chunk_wrong_route_and_injected_marker(tmp_path: Path) -> None:
    rel_a, rel_b = _build_releases_a_and_b(tmp_path)
    dir_a = Path(rel_a["bundle_dir"])
    dir_b = Path(rel_b["bundle_dir"])

    with m.DisposableDashboardServer(
        active_bundle_dir=dir_b,
        preview_bundle_dirs={"cand-a": dir_a, "cand-b": dir_b},
        active_api_version="1.1.0",
    ) as srv:
        # 1. Wrong-route asset: asking cand-b preview route for cand-a's hashed JS
        cand_a_app = rel_a["manifest"]["assets"]["app.js"]["path"]
        wr_status, wr_headers, wr_body = srv.request(
            f"/preview/cand-b{cand_a_app}"
        )
        assert wr_status == 409
        assert wr_headers["cache-control"] == "no-store"
        assert json.loads(wr_body)["error"] == "wrong_route_asset"

        # 2. Missing chunk on disk (delete cand-b vendor.js after server startup)
        vendor_path = rel_b["manifest"]["assets"]["vendor.js"]["path"]
        (dir_b / vendor_path.lstrip("/")).unlink()
        miss_status, miss_headers, miss_body = srv.request(
            f"/preview/cand-b{vendor_path}"
        )
        assert miss_status == 404
        assert miss_headers["cache-control"] == "no-store"
        assert json.loads(miss_body)["error"] == "missing_chunk"

        # 3. Unknown missing chunk returns 404 JSON, never HTML fallback
        unk_status, unk_headers, unk_body = srv.request(
            "/assets/app.000000000000.js"
        )
        assert unk_status == 404
        assert unk_headers["content-type"].startswith("application/json")
        assert json.loads(unk_body)["error"] == "missing_chunk"

        # 4. Injected marker on disk inside a served JS chunk and runtime-config.json
        marker = "INJECTED_" + "SECRET_MARKER_EXAMPLE"
        app_path = rel_a["manifest"]["assets"]["app.js"]["path"]
        disk_app = dir_a / app_path.lstrip("/")
        disk_app.write_text(
            disk_app.read_text(encoding="utf-8") + f"\n// {marker}\n",
            encoding="utf-8",
        )
        inj_status, inj_headers, inj_body = srv.request(
            f"/preview/cand-a{app_path}"
        )
        assert inj_status == 403
        assert inj_headers["cache-control"] == "no-store"
        assert json.loads(inj_body)["error"] == "seeded_secret_marker_detected"

        cfg_file = dir_a / "runtime-config.json"
        cfg_obj = json.loads(cfg_file.read_text(encoding="utf-8"))
        cfg_obj["environment"] = marker
        cfg_file.write_text(json.dumps(cfg_obj), encoding="utf-8")
        cfg_status, cfg_headers, cfg_body = srv.request(
            "/preview/cand-a/runtime-config.json"
        )
        assert cfg_status == 403
        assert cfg_headers["cache-control"] == "no-store"
        assert json.loads(cfg_body)["error"] == "seeded_secret_marker_detected"


def test_cli_validate_build_and_verify_roundtrip(tmp_path: Path) -> None:
    res = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "validate-rollout", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["status"] == "verified"

    fixtures_dir = tmp_path / "fixtures"
    build_res = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "build-fixtures", "--out-dir", str(fixtures_dir)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert build_res.returncode == 0, build_res.stderr

    verify_ok = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "verify-bundle",
            "--bundle-dir",
            str(fixtures_dir / "release-a"),
            "--api-version",
            "1.1.0",
            "--fail-incompatible",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_ok.returncode == 0, verify_ok.stderr

    verify_fail = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "verify-bundle",
            "--bundle-dir",
            str(fixtures_dir / "release-a"),
            "--api-version",
            "2.0.0",
            "--fail-incompatible",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_fail.returncode == 2
    assert "incompatible_api_version" in verify_fail.stderr
