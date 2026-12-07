"""Offline stdlib-only contract tests for UAD-E17-WP12-T01-ST01 (#1312).

Exercises public-only runtime config projection, SHA-256 content-hash binding,
SemVer API compatibility fallback, manifest/bundle verification negative controls
(wrong-route assets and seeded secret markers), and disposable loopback server
behaviors (missing chunk, stale index, injected marker, wrong-route asset, and
private query-param rejection) against ``deploy/dashboard/rollout.yaml`` and the
parent T01 module using synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

ROLLOUT_PATH = ROOT / "deploy" / "dashboard" / "rollout.yaml"
MOD_PATH = (
    ROOT
    / "deploy"
    / "dashboard"
    / "e17_wp12_publish_a_configuration_bound_static_dashboard_m.py"
)
DOC_PATH = ROOT / "docs" / "release" / "publish-a-configuration-bound-static-dashboard-m.md"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "release"
    / "e17-wp12-st01"
    / "cache-and-runtime-config-cases.json"
)
OVERLAYS_DIR = ROOT / "config" / "overlays"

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


def _load_parent_module() -> Any:
    """Load parent T01 module via spec_from_file_location, registering sys.modules first."""
    mod_name = "uad_e17_wp12_t01_dashboard_rollout_st01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_releases(tmp_path: Path) -> dict[str, dict[str, Any]]:
    doc = T01.parse_yaml_subset(ROLLOUT_PATH.read_text(encoding="utf-8"))
    bundles: dict[str, dict[str, Any]] = {}
    for rel_key in ("release-a", "release-b"):
        spec = doc["releases"][rel_key]
        overlay = json.loads((OVERLAYS_DIR / f"{spec['environment']}.json").read_text(encoding="utf-8"))
        bundles[rel_key] = T01.build_synthetic_release_bundle(
            release_id=spec["release_id"],
            candidate_id=spec["candidate_id"],
            version=spec["version"],
            api_compat_range=spec["api_compat_range"],
            overlay=overlay,
            out_dir=tmp_path / rel_key,
            feature_flags=spec["feature_flags"],
        )
    return bundles


# ---------------------------------------------------------------------------
# 1. Fixture, release doc, rollout alignment, and synthetic hygiene
# ---------------------------------------------------------------------------


def test_st01_fixture_doc_and_rollout_alignment() -> None:
    assert ROLLOUT_PATH.is_file()
    assert DOC_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "deploy" / "dashboard" / "__init__.py").exists()

    assert FIXTURE["work_item"] == "UAD-E17-WP12-T01-ST01"
    assert FIXTURE["issue_number"] == 1312
    assert FIXTURE["parent_work_item"] == "UAD-E17-WP12-T01"
    assert FIXTURE["parent_issue_number"] == 1289
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E17-WP12-T01-ST01" in doc_text
    assert "#1312" in doc_text
    assert "tests/fixtures/release/e17-wp12-st01/cache-and-runtime-config-cases.json" in doc_text
    assert "tests/contracts/test_e17_wp12_st01_cache_and_runtime_config.py" in doc_text

    rollout_text = ROLLOUT_PATH.read_text(encoding="utf-8")
    rollout_doc = T01.parse_yaml_subset(rollout_text)
    assert rollout_doc["metadata"]["subtask"] == "UAD-E17-WP12-T01-ST01"

    bounds = FIXTURE["collections_boundary"]
    arch = rollout_doc["architecture_boundaries"]
    assert arch["collections"] == bounds["required_collections"]
    assert arch["unit_records_confined_to"] == bounds["unit_records_confined_to"]
    assert arch["tenant_data_bundled"] is bounds["tenant_data_bundled"]
    assert rollout_doc["metadata"]["passive_discovery_only"] is bounds["passive_discovery_only"]
    assert rollout_doc["metadata"]["compute_opt_in_required"] is bounds["compute_opt_in_required"]

    for policy_key, expected_cc in FIXTURE["expected_cache_policies"].items():
        assert rollout_doc["cache_policy"][policy_key]["cache_control"] == expected_cc

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for label, text in (
        ("cache-and-runtime-config-cases.json", raw_fixture),
        ("publish-a-configuration-bound-static-dashboard-m.md", doc_text),
        ("rollout.yaml", rollout_text),
    ):
        for rx, kind in SECRET_PATTERNS:
            assert rx.search(text) is None, f"unexpected {kind} in {label}"

    report = T01.verify_rollout_manifest(ROLLOUT_PATH, repo_root=ROOT)
    assert report["status"] == "verified"
    assert report["releases"] == ["release-a", "release-b"]


# ---------------------------------------------------------------------------
# 2. Public-only runtime config projection and negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["public_runtime_config_cases"],
    ids=lambda c: c["case_id"],
)
def test_public_runtime_config_cases(case: dict[str, Any]) -> None:
    if case["kind"] == "positive":
        overlay = json.loads((OVERLAYS_DIR / f"{case['environment']}.json").read_text(encoding="utf-8"))
        cfg = T01.build_public_runtime_config(
            overlay=overlay,
            release_id=case["release_id"],
            candidate_id=case["candidate_id"],
            api_compat_range=case["api_compat_range"],
        )
        assert set(cfg) == set(T01.ALLOWED_PUBLIC_CONFIG_KEYS)
        assert cfg["environment"] == case["environment"]
        assert cfg["release_id"] == case["release_id"]
        assert cfg["candidate_id"] == case["candidate_id"]
        assert cfg["api_base_url"] == case["expected_api_base_url"]
        assert cfg["passive_discovery_only"] is True
        assert cfg["compute_opt_in_required"] is True
        assert cfg["collections_mode"] == {
            "user_data_schema": "user_data",
            "hardware_catalog_schema": "hardware_catalog",
            "software_catalog_schema": "software_catalog",
        }
        serialized = json.dumps(cfg, sort_keys=True)
        for excluded in case["excluded_overlay_fields"]:
            assert excluded not in cfg
            assert excluded not in serialized
        assert "secretref://" not in serialized
        assert "postgresql" not in serialized
        return

    base_overlay = json.loads((OVERLAYS_DIR / "staging.json").read_text(encoding="utf-8"))
    cfg = T01.build_public_runtime_config(
        overlay=base_overlay,
        release_id="release-a",
        candidate_id="cand-a",
        api_compat_range=">=1.0.0 <1.2.0",
    )
    mut = case["mutation_type"]
    if mut == "inject_key":
        cfg[case["key"]] = copy.deepcopy(case["value"])
    elif mut == "nested_feature_flag_key":
        cfg["feature_flags"][case["key"]] = case["value"]
    elif mut == "replace_field":
        cfg[case["key"]] = copy.deepcopy(case["value"])
    else:
        raise AssertionError(f"unsupported mutation_type: {mut}")

    with pytest.raises(T01.RolloutManifestError) as exc_info:
        T01.validate_public_runtime_config(cfg)
    assert exc_info.value.code == case["expected_error_code"]


# ---------------------------------------------------------------------------
# 3. SemVer API compatibility & clear fallback behavior
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["api_compatibility_cases"],
    ids=lambda c: c["case_id"],
)
def test_api_compatibility_and_fallback_cases(case: dict[str, Any]) -> None:
    res = T01.evaluate_api_compatibility(case["api_version"], case["api_compat_range"])
    assert res["compatible"] is case["expected_compatible"]
    assert res["status"] == case["expected_status"]
    if case["expected_compatible"]:
        assert res["fallback"] is None
    else:
        fb = res["fallback"]
        assert fb is not None
        assert fb["code"] == "incompatible_api_version"
        assert fb["action"] == case["expected_action"]
        assert fb["http_status"] == case["expected_http_status"]
        assert fb["expose_assets"] is False
        assert fb["reload_required"] is True
        assert fb["message"]


# ---------------------------------------------------------------------------
# 4. Manifest & bundle verification negative controls
#    (wrong-route assets, seeded secret markers, content hash mismatches, missing chunk)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["manifest_and_bundle_negative_controls"],
    ids=lambda c: c["case_id"],
)
def test_manifest_and_bundle_negative_controls(tmp_path: Path, case: dict[str, Any]) -> None:
    if case["scope"] == "rollout_yaml":
        raw = ROLLOUT_PATH.read_text(encoding="utf-8")
        if case["mutation"] == "replace_first":
            assert case["target"] in raw
            mutated = raw.replace(case["target"], case["replacement"], 1)
        elif case["mutation"] == "append_line":
            mutated = raw + f"\n{case['value']}\n"
        else:
            raise AssertionError(f"unsupported rollout mutation: {case['mutation']}")

        bad_rollout = tmp_path / "rollout.yaml"
        bad_rollout.write_text(mutated, encoding="utf-8")
        with pytest.raises(T01.RolloutManifestError) as exc_info:
            T01.verify_rollout_manifest(bad_rollout, repo_root=ROOT)
        assert exc_info.value.code == case["expected_error_code"]
        return

    bundles = _build_releases(tmp_path)
    rel = bundles[case["release_key"]]
    bundle_dir = Path(rel["bundle_dir"])
    manifest_path = bundle_dir / "asset-manifest.json"
    config_path = bundle_dir / "runtime-config.json"
    index_path = bundle_dir / "index.html"
    mut = case["mutation"]

    if mut == "cross_candidate_asset_path":
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        short = T01._short_hash(manifest["assets"]["app.js"]["sha256"])
        manifest["assets"]["app.js"]["path"] = f"/preview/{case['other_candidate_id']}/assets/app.{short}.js"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    elif mut == "cross_candidate_index_script":
        other_path = f"/preview/{case['other_candidate_id']}/assets/vendor.deadbeef1234.js"
        bad_html = index_path.read_text(encoding="utf-8").replace(
            rel["manifest"]["assets"]["vendor.js"]["path"],
            other_path,
        )
        index_bytes = bad_html.encode("utf-8")
        index_path.write_bytes(index_bytes)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["index_sha256"] = T01._sha256_digest(index_bytes)
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    elif mut == "wrong_route_scope":
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["assets"]["styles.css"]["route_scope"] = f"/preview/{case['other_candidate_id']}/"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    elif mut == "inject_marker_runtime_config":
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        cfg["environment"] = case["marker"]
        config_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    elif mut == "inject_marker_js_chunk":
        app_file = bundle_dir / rel["manifest"]["assets"]["app.js"]["path"].lstrip("/")
        app_file.write_text(
            app_file.read_text(encoding="utf-8") + f"\n// {case['marker']}\n",
            encoding="utf-8",
        )
    elif mut == "inject_marker_index_html":
        index_path.write_text(
            index_path.read_text(encoding="utf-8") + f"\n<!-- {case['marker']} -->\n",
            encoding="utf-8",
        )
    elif mut == "tamper_css_chunk":
        css_file = bundle_dir / rel["manifest"]["assets"]["styles.css"]["path"].lstrip("/")
        css_file.write_text(
            css_file.read_text(encoding="utf-8") + "\n/* synthetic-tamper */\n",
            encoding="utf-8",
        )
    elif mut == "tamper_runtime_config":
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        cfg["feature_flags"]["compatibility_banner"] = False
        config_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    elif mut == "delete_vendor_chunk":
        vendor_file = bundle_dir / rel["manifest"]["assets"]["vendor.js"]["path"].lstrip("/")
        vendor_file.unlink()
    else:
        raise AssertionError(f"unsupported bundle mutation: {mut}")

    with pytest.raises(T01.RolloutManifestError) as exc_info:
        T01.verify_release_bundle(bundle_dir)
    assert exc_info.value.code == case["expected_error_code"]


# ---------------------------------------------------------------------------
# 5. Disposable static server cases
#    (missing chunk, stale index, injected marker, wrong-route, tampered hash, deep link)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["disposable_server_cases"],
    ids=lambda c: c["case_id"],
)
def test_disposable_server_cases(tmp_path: Path, case: dict[str, Any]) -> None:
    bundles = _build_releases(tmp_path)
    rel_a = bundles["release-a"]
    rel_b = bundles["release-b"]
    dir_a = Path(rel_a["bundle_dir"])
    dir_b = Path(rel_b["bundle_dir"])
    by_cand = {"cand-a": (rel_a, dir_a), "cand-b": (rel_b, dir_b)}
    by_rel = {"release-a": rel_a, "release-b": rel_b}

    with T01.DisposableDashboardServer(
        active_bundle_dir=dir_b,
        preview_bundle_dirs={"cand-a": dir_a, "cand-b": dir_b},
        active_api_version="1.1.0",
    ) as srv:
        sc = case["scenario"]

        if sc == "serve_preview_release":
            cand_id = case["candidate_id"]
            rel, _ = by_cand[cand_id]
            status, headers, body = srv.request(f"/preview/{cand_id}/")
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_html_cache_control"]
            assert headers["x-uad-dashboard-release"] == case["release_id"]
            assert headers["x-uad-api-version"] == "1.1.0"
            html_txt = body.decode("utf-8")
            assert f'content="{case["release_id"]}"' in html_txt
            for meta in rel["manifest"]["assets"].values():
                a_status, a_headers, a_body = srv.request(f"/preview/{cand_id}{meta['path']}")
                assert a_status == 200
                assert a_headers["cache-control"] == case["expected_asset_cache_control"]
                assert a_headers["etag"] == f'"{meta["sha256"]}"'
                assert "sha256:" + hashlib.sha256(a_body).hexdigest() == meta["sha256"]

            rc_status, rc_headers, rc_body = srv.request(f"/preview/{cand_id}/runtime-config.json")
            assert rc_status == 200
            assert rc_headers["cache-control"] == case["expected_config_cache_control"]
            assert set(json.loads(rc_body)) == set(T01.ALLOWED_PUBLIC_CONFIG_KEYS)

            mf_status, mf_headers, _ = srv.request(f"/preview/{cand_id}/asset-manifest.json")
            assert mf_status == 200
            assert mf_headers["cache-control"] == case["expected_manifest_cache_control"]
            return

        if sc == "serve_deep_link":
            status, headers, body = srv.request(case["path"])
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert f'content="{case["expected_release_id"]}"' in body.decode("utf-8")
            return

        if sc == "missing_declared_chunk":
            cand_id = case["candidate_id"]
            rel, bdir = by_cand[cand_id]
            asset_path = rel["manifest"]["assets"][case["asset_key"]]["path"]
            (bdir / asset_path.lstrip("/")).unlink()
            status, headers, body = srv.request(f"/preview/{cand_id}{asset_path}")
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert headers["content-type"].startswith("application/json")
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "unknown_chunk":
            status, headers, body = srv.request(case["path"])
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert headers["content-type"].startswith("application/json")
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "stale_index_cross_release":
            stale = by_rel[case["stale_release"]]
            status, headers, body = srv.request(
                "/compat-check",
                headers={
                    "X-UAD-Index-Release": stale["release_id"],
                    "X-UAD-Index-Config-Sha256": stale["config_sha256"],
                    "X-UAD-Index-Sha256": stale["index_sha256"],
                    "X-UAD-Index-Api-Compat": stale["api_compat_range"],
                    "X-UAD-API-Version": case["active_api_version"],
                },
            )
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            payload = json.loads(body)
            assert payload["status"] == "fallback"
            assert payload["reason"] == case["expected_reason"]
            assert payload["expose_assets"] is case["expected_expose_assets"]
            assert payload["reload_required"] is case["expected_reload_required"]
            return

        if sc == "stale_index_config_drift":
            active = by_rel[case["active_release"]]
            status, headers, body = srv.request(
                "/compat-check",
                headers={
                    "X-UAD-Index-Release": active["release_id"],
                    "X-UAD-Index-Config-Sha256": "sha256:" + "0" * 64,
                    "X-UAD-Index-Sha256": active["index_sha256"],
                    "X-UAD-Index-Api-Compat": active["api_compat_range"],
                    "X-UAD-API-Version": case["active_api_version"],
                },
            )
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            payload = json.loads(body)
            assert payload["status"] == "fallback"
            assert payload["reason"] == case["expected_reason"]
            assert payload["expose_assets"] is case["expected_expose_assets"]
            assert payload["reload_required"] is case["expected_reload_required"]
            return

        if sc == "incompatible_api_check":
            status, headers, body = srv.request(case["path"])
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            payload = json.loads(body)
            assert payload["status"] == "fallback"
            assert payload["reason"] == case["expected_reason"]
            assert payload["expose_assets"] is case["expected_expose_assets"]
            assert payload["reload_required"] is case["expected_reload_required"]
            return

        if sc == "injected_marker_chunk":
            cand_id = case["candidate_id"]
            rel, bdir = by_cand[cand_id]
            asset_path = rel["manifest"]["assets"][case["asset_key"]]["path"]
            disk_file = bdir / asset_path.lstrip("/")
            disk_file.write_text(
                disk_file.read_text(encoding="utf-8") + f"\n// {case['marker']}\n",
                encoding="utf-8",
            )
            status, headers, body = srv.request(f"/preview/{cand_id}{asset_path}")
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "injected_marker_runtime_config":
            cand_id = case["candidate_id"]
            _, bdir = by_cand[cand_id]
            cfg_file = bdir / "runtime-config.json"
            cfg_obj = json.loads(cfg_file.read_text(encoding="utf-8"))
            cfg_obj["environment"] = case["marker"]
            cfg_file.write_text(json.dumps(cfg_obj), encoding="utf-8")
            status, headers, body = srv.request(f"/preview/{cand_id}/runtime-config.json")
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "injected_marker_index_html":
            cand_id = case["candidate_id"]
            _, bdir = by_cand[cand_id]
            idx_file = bdir / "index.html"
            idx_file.write_text(
                idx_file.read_text(encoding="utf-8") + f"\n<!-- {case['marker']} -->\n",
                encoding="utf-8",
            )
            status, headers, body = srv.request(f"/preview/{cand_id}/")
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "wrong_route_asset":
            src_rel, _ = by_cand[case["source_candidate_id"]]
            src_asset = src_rel["manifest"]["assets"][case["asset_key"]]["path"]
            status, headers, body = srv.request(
                f"/preview/{case['request_candidate_id']}{src_asset}"
            )
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "tampered_chunk_bytes":
            cand_id = case["candidate_id"]
            rel, bdir = by_cand[cand_id]
            asset_path = rel["manifest"]["assets"][case["asset_key"]]["path"]
            disk_file = bdir / asset_path.lstrip("/")
            disk_file.write_text(
                disk_file.read_text(encoding="utf-8") + "\n/* synthetic-tamper */\n",
                encoding="utf-8",
            )
            status, headers, body = srv.request(f"/preview/{cand_id}{asset_path}")
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert json.loads(body)["error"] == case["expected_error"]
            return

        if sc == "forbidden_query_param":
            status, headers, body = srv.request(case["path"])
            assert status == case["expected_status"]
            assert headers["cache-control"] == case["expected_cache_control"]
            assert json.loads(body)["error"] == case["expected_error"]
            return

        raise AssertionError(f"unsupported server scenario: {sc}")


def test_st01_cli_validate_and_verify_roundtrip(tmp_path: Path) -> None:
    val = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "validate-rollout", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert val.returncode == 0, val.stderr
    assert json.loads(val.stdout)["status"] == "verified"

    out_dir = tmp_path / "bundles"
    build = subprocess.run(
        [sys.executable, "-B", str(MOD_PATH), "build-fixtures", "--out-dir", str(out_dir)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr

    ok = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "verify-bundle",
            "--bundle-dir",
            str(out_dir / "release-b"),
            "--api-version",
            "1.1.0",
            "--fail-incompatible",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr

    bad = subprocess.run(
        [
            sys.executable,
            "-B",
            str(MOD_PATH),
            "verify-bundle",
            "--bundle-dir",
            str(out_dir / "release-a"),
            "--api-version",
            "1.2.0",
            "--fail-incompatible",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
    assert "incompatible_api_version" in bad.stderr
