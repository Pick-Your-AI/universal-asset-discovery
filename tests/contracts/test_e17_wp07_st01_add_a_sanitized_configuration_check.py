"""Offline stdlib-only contract tests for UAD-E17-WP07-T01-ST01 (#1307).

Verifies sanitized configuration checks against the parent T01 validator
(``infrastructure/validate-environment-overlays-at-startup/e17_wp07_validate_environment_overlays_at_startup.py``)
and ``config/environment.schema.json``:
- Emits only field names and error codes, never resolved secret values or raw secret inputs.
- Keeps dev defaults explicit and production defaults fail-closed.
- Enforces PostgreSQL three-collection separation (user_data, hardware_catalog,
  software_catalog) and passive-discovery / compute-opt-in-false boundaries.
- Captures stdout/stderr for malformed inputs and failing validations containing a
  seeded synthetic secret marker and asserts the marker never appears in any output.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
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

SCHEMA_PATH = ROOT / "config" / "environment.schema.json"
VALIDATOR_PATH = (
    ROOT
    / "infrastructure"
    / "validate-environment-overlays-at-startup"
    / "e17_wp07_validate_environment_overlays_at_startup.py"
)
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "release"
    / "e17-wp07-st01"
    / "sanitized-configuration-check-cases.json"
)

SECRET_MATERIAL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a Python module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_module("e17_wp07_validate_environment_overlays_at_startup", VALIDATOR_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE = _load_fixture()
POSITIVE_SCENARIOS = FIXTURE["positive_scenarios"]
NEGATIVE_CONTROLS = FIXTURE["negative_controls"]


def _deep_merge(target: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(target)
    for key, val in patch.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _build_resolver(overlay: dict[str, Any], prefix: str) -> dict[str, str]:
    return {
        ref_val: f"{prefix}-{idx}"
        for idx, ref_val in enumerate(overlay["secret_refs"].values(), start=1)
        if isinstance(ref_val, str)
    }


def _dotted_get(mapping: dict[str, Any], dotted_key: str) -> Any:
    cur: Any = mapping
    for part in dotted_key.split("."):
        cur = cur[part]
    return cur


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(VALIDATOR_PATH), *args],
        capture_output=True,
        text=True,
    )


def _apply_marker(obj: Any, marker: str | None) -> Any:
    if marker is None:
        return obj
    if isinstance(obj, str):
        return obj.replace("{MARKER}", marker)
    if isinstance(obj, dict):
        return {k: _apply_marker(v, marker) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_apply_marker(item, marker) for item in obj]
    return obj


# ---------------------------------------------------------------------------
# Fixture metadata & schema contract checks
# ---------------------------------------------------------------------------


def test_st01_fixture_metadata_is_synthetic_and_free_of_real_secrets() -> None:
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_MATERIAL_PATTERNS:
        assert pattern.search(raw) is None, f"unexpected {label} in fixture"

    assert FIXTURE["work_item"] == "UAD-E17-WP07-T01-ST01"
    assert FIXTURE["parent_work_item"] == "UAD-E17-WP07-T01"
    assert FIXTURE["issue_number"] == 1307
    assert FIXTURE["parent_issue_number"] == 1284
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["collections_boundary"] == {
        "user_data_schema": "user_data",
        "hardware_catalog_schema": "hardware_catalog",
        "software_catalog_schema": "software_catalog",
        "passive_discovery_only": True,
        "compute_opt_in_default": False,
    }


def test_environment_schema_enforces_explicit_dev_and_fail_closed_production() -> None:
    schema = T01_MOD.load_schema(SCHEMA_PATH)
    assert schema["additionalProperties"] is False
    assert schema["properties"]["environment"]["enum"] == ["dev", "staging", "production"]
    assert schema["properties"]["collections"]["properties"] == {
        "user_data_schema": {"const": "user_data"},
        "hardware_catalog_schema": {"const": "hardware_catalog"},
        "software_catalog_schema": {"const": "software_catalog"},
    }
    prod_rule = next(
        rule["then"]["properties"]
        for rule in schema["allOf"]
        if rule["if"]["properties"]["environment"]["const"] == "production"
    )
    assert prod_rule["tls"]["properties"] == {
        "enabled": {"const": True},
        "min_version": {"const": "TLSv1.3"},
        "verify_certificates": {"const": True},
        "allow_self_signed": {"const": False},
        "require_mtls_for_collectors": {"const": True},
        "allow_insecure_fallback": {"const": False},
    }
    assert prod_rule["tenant_defaults"]["properties"] == {
        "isolation_mode": {"const": "strict"},
        "require_tenant_context": {"const": True},
        "allow_fallback_tenant": {"const": False},
        "default_tenant_id": {"type": "null"},
        "max_tenants_per_query": {"const": 1},
    }


# ---------------------------------------------------------------------------
# Positive scenarios: field names only, explicit dev, fail-closed production
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", POSITIVE_SCENARIOS, ids=lambda c: c["case_id"])
def test_positive_scenarios_emit_field_names_and_never_resolved_values(
    case: dict[str, Any], tmp_path: Path
) -> None:
    overlay = json.loads((ROOT / case["overlay_file"]).read_text(encoding="utf-8"))
    if "overlay_patch" in case:
        overlay = _deep_merge(overlay, case["overlay_patch"])

    for dotted_key, expected_val in case.get("expected_explicit_dev_flags", {}).items():
        assert _dotted_get(overlay, dotted_key) == expected_val
    for dotted_key, expected_val in case.get("expected_fail_closed_prod_flags", {}).items():
        assert _dotted_get(overlay, dotted_key) == expected_val

    resolver = _build_resolver(overlay, case["seeded_resolved_canary_prefix"])
    result = T01_MOD.validate_overlay(
        overlay,
        secret_resolver=resolver,
        require_resolver=True,
        schema=T01_MOD.load_schema(SCHEMA_PATH),
    )
    assert result.valid is True, result.issues
    assert result.environment == case["expected_environment"]
    assert list(result.checked_secret_refs) == case["expected_checked_secret_refs"]

    summary = T01_MOD.assert_startup_overlay_valid(
        overlay,
        secret_resolver=resolver,
        require_resolver=True,
    )
    assert summary["checked_secret_refs"] == case["expected_checked_secret_refs"]

    overlay_path = tmp_path / f"{case['case_id']}-overlay.json"
    manifest_path = tmp_path / f"{case['case_id']}-manifest.json"
    overlay_path.write_text(json.dumps(overlay), encoding="utf-8")
    manifest_path.write_text(json.dumps(resolver), encoding="utf-8")

    for cli_flags in ((), ("--json",)):
        proc = _run_cli(
            "--overlay",
            str(overlay_path),
            "--resolver-manifest",
            str(manifest_path),
            "--require-resolver",
            *cli_flags,
        )
        assert proc.returncode == 0, proc.stderr
        combined = proc.stdout + "\n" + proc.stderr + "\n" + json.dumps(summary)
        for resolved_secret in resolver.values():
            assert resolved_secret not in combined
        for secret_ref_uri in overlay["secret_refs"].values():
            assert secret_ref_uri not in combined


# ---------------------------------------------------------------------------
# Negative controls: fail closed, field/code only, zero marker leakage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", NEGATIVE_CONTROLS, ids=lambda c: c["case_id"])
def test_negative_controls_fail_closed_without_leaking_seeded_markers(
    case: dict[str, Any], tmp_path: Path
) -> None:
    marker = case.get("seeded_marker")
    category = case["category"]

    if category in {"malformed_json", "malformed_structure"}:
        raw_text = case["raw_text_template"].replace("{MARKER}", marker)
        overlay_path = tmp_path / f"{case['case_id']}.json"
        overlay_path.write_text(raw_text, encoding="utf-8")

        api_result = T01_MOD.validate_overlay_text(raw_text, require_resolver=False)
        assert api_result.valid is False
        assert any(
            issue.field == case["expected_field"] and issue.code == case["expected_code"]
            for issue in api_result.issues
        )
        assert marker not in json.dumps(api_result.to_dict())

        for extra_flags in ((), ("--json",)):
            proc = _run_cli("--overlay", str(overlay_path), *extra_flags)
            assert proc.returncode == case["expected_exit_code"]
            assert marker not in proc.stdout
            assert marker not in proc.stderr
            if "--json" in extra_flags:
                payload = json.loads(proc.stdout)
                assert payload["valid"] is False
                assert any(
                    i["field"] == case["expected_field"] and i["code"] == case["expected_code"]
                    for i in payload["issues"]
                )
            else:
                assert proc.stdout == ""
                assert case["expected_code"] in proc.stderr
                assert case["expected_field"] in proc.stderr
        return

    if category == "malformed_resolver_manifest":
        overlay_path = ROOT / case["base_overlay"]
        manifest_path = tmp_path / f"{case['case_id']}-manifest.json"
        manifest_path.write_text(
            case["raw_manifest_template"].replace("{MARKER}", marker),
            encoding="utf-8",
        )
        proc = _run_cli(
            "--overlay",
            str(overlay_path),
            "--resolver-manifest",
            str(manifest_path),
            "--require-resolver",
        )
        assert proc.returncode == case["expected_exit_code"]
        assert case["expected_stderr_fragment"] in proc.stderr
        assert marker not in proc.stdout
        assert marker not in proc.stderr
        return

    base_overlay = json.loads((ROOT / case["base_overlay"]).read_text(encoding="utf-8"))
    if "overlay_patch" in case:
        patch = _apply_marker(case["overlay_patch"], marker)
        overlay = _deep_merge(base_overlay, patch)
    else:
        overlay = base_overlay

    if case.get("require_resolver_without_manifest"):
        api_result = T01_MOD.validate_overlay(overlay, secret_resolver=None, require_resolver=True)
        assert api_result.valid is False
        assert any(
            issue.field == case["expected_field"] and issue.code == case["expected_code"]
            for issue in api_result.issues
        )
        overlay_path = tmp_path / f"{case['case_id']}-overlay.json"
        overlay_path.write_text(json.dumps(overlay), encoding="utf-8")
        proc = _run_cli("--overlay", str(overlay_path), "--require-resolver")
        assert proc.returncode == case["expected_exit_code"]
        assert case["expected_code"] in proc.stderr
        assert case["expected_field"] in proc.stderr
        return

    if category == "resolver_exception":
        failing_ref = overlay["secret_refs"][case["failing_resolver_field"]]

        def raising_resolver(ref_name: str) -> str:
            if ref_name == failing_ref:
                raise RuntimeError(f"synthetic resolver failure carrying {marker}")
            return f"synthetic-dummy-sibling-{marker}"

        with pytest.raises(T01_MOD.StartupValidationError) as exc_info:
            T01_MOD.assert_startup_overlay_valid(
                overlay, secret_resolver=raising_resolver, require_resolver=True
            )
        err_result = exc_info.value.result
        assert any(
            issue.field == case["expected_field"] and issue.code == case["expected_code"]
            for issue in err_result.issues
        )
        assert marker not in str(exc_info.value)
        assert marker not in json.dumps(err_result.to_dict())
        return

    resolver = _build_resolver(
        overlay,
        marker if marker is not None else "synthetic-dummy-example-canary",
    )
    if "drop_resolver_field" in case:
        dropped_ref = overlay["secret_refs"][case["drop_resolver_field"]]
        del resolver[dropped_ref]

    with pytest.raises(T01_MOD.StartupValidationError) as exc_info:
        T01_MOD.assert_startup_overlay_valid(
            overlay, secret_resolver=resolver, require_resolver=True
        )
    err_result = exc_info.value.result
    assert any(
        issue.field == case["expected_field"] and issue.code == case["expected_code"]
        for issue in err_result.issues
    )

    overlay_path = tmp_path / f"{case['case_id']}-overlay.json"
    manifest_path = tmp_path / f"{case['case_id']}-manifest.json"
    overlay_path.write_text(json.dumps(overlay), encoding="utf-8")
    manifest_path.write_text(json.dumps(resolver), encoding="utf-8")

    for extra_flags in ((), ("--json",)):
        proc = _run_cli(
            "--overlay",
            str(overlay_path),
            "--resolver-manifest",
            str(manifest_path),
            "--require-resolver",
            *extra_flags,
        )
        assert proc.returncode == case["expected_exit_code"]
        combined_outputs = (
            str(exc_info.value)
            + "\n"
            + json.dumps(err_result.to_dict())
            + "\n"
            + proc.stdout
            + "\n"
            + proc.stderr
        )
        assert case["expected_field"] in combined_outputs
        assert case["expected_code"] in combined_outputs
        if marker is not None:
            assert marker not in combined_outputs
        for resolved_val in resolver.values():
            assert resolved_val not in combined_outputs
