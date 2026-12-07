"""Offline stdlib-only contract tests for UAD-E19-WP07-T01 (#1416) and ST01 (#1437).

Covers:
  - Deliverable docs/collectors/development.md link integrity, secret/path hygiene,
    pinned source SHA-256 digests, and markdown table parity with
    tests/fixtures/collectors/e19-wp07/adapter-fixture-tutorial.json.
  - Disposable-workspace execution: extracts the Python tutorial script directly
    from docs/collectors/development.md, runs it in isolated tmp_path workspaces
    under ForbiddenLaunchSentinel, and asserts reproducible outputs across success,
    missing timestamp, timeout, permission refusal, stale window, opt-out, and
    workload command refusal with zero subprocess calls.
  - ST01 opt-in distinction: opt-out causes zero source reads and zero workload
    launches; valid installation_id + source_available=true still refuses workload
    execution (DENY_COMPUTE / refuse_command) and links separately to the
    resource-limit consent design.
  - Timestamp normalization, deterministic tenant-scoped source keys, status
    mapping, secret redaction, Collector ABC semantics, and three-collection
    boundaries.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from contextlib import redirect_stdout
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_collector_interface.interface import (  # noqa: E402
    Bounds,
    CollectorContext,
    CollectorState,
    CollectorTimeoutError,
    OperationStatus,
    UnsupportedOperationError,
    raise_for_status,
)

DOC_PATH = ROOT / "docs" / "collectors" / "development.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "collectors" / "e19-wp07" / "adapter-fixture-tutorial.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp07_adapter_fixture_tutorial.py"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_verifier() -> Any:
    spec = importlib.util.spec_from_file_location("e19_wp07_adapter_fixture_tutorial", VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(case_id: str) -> dict[str, Any]:
    return next(copy.deepcopy(c) for c in FIXTURE["cases"] if c["case_id"] == case_id)


# --- 1. Doc integrity, links, pinned inputs, and hygiene ---------------------


def test_fixture_hygiene_and_no_local_paths_or_secrets() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["no_live_network_or_subprocesses"] is True

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for text in (DOC_TEXT, raw_fixture):
        assert not LOCAL_HOME_PATH_RE.search(text), "local home path leaked"
        for rx, label in SECRET_PATTERNS:
            assert not rx.search(text), f"secret pattern {label} matched"


def test_all_relative_links_in_development_doc_resolve_inside_repo() -> None:
    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    assert len(links) >= 15, "expected comprehensive architecture/consent/schema links"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link in development.md: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"


def test_pinned_inputs_match_disk_and_mutation_fails_closed() -> None:
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []

    bad = copy.deepcopy(FIXTURE)
    bad["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    errs = v.verify_pinned_inputs(ROOT, bad)
    assert any(err.startswith("pinned_digest_mismatch:schemas/observations/v1.json:") for err in errs)


def test_doc_parity_matches_fixture_and_mutation_fails_closed() -> None:
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []

    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["status_mapping_table"][0]["adapter_status"] = "bogus"
    assert any(e.startswith("status_mismatch:") for e in v.verify_doc_parity(DOC_TEXT, bad_fixture))

    doc_without_consent_link = DOC_TEXT.replace("../security/consent.md", "../security/missing.md")
    assert any(
        e == "missing_consent_design_link:../security/consent.md"
        for e in v.verify_doc_parity(doc_without_consent_link, FIXTURE)
    )


# --- 2. Disposable-workspace execution & reproducibility (T01) ---------------


def test_disposable_workspace_reproducible_and_zero_subprocesses(tmp_path: Path) -> None:
    """Extract guide script into two disposable workspaces and verify identical results."""
    mod_a, fix_a = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "disposable_a", module_name="e19_wp07_disp_a"
    )
    mod_b, fix_b = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "disposable_b", module_name="e19_wp07_disp_b"
    )

    buf_a = io.StringIO()
    with redirect_stdout(buf_a):
        rc_a = mod_a.main([str(fix_a)])
    buf_b = io.StringIO()
    with redirect_stdout(buf_b):
        rc_b = mod_b.main([str(fix_b)])

    assert rc_a == 0 and rc_b == 0
    assert buf_a.getvalue() == buf_b.getvalue()

    report = json.loads(buf_a.getvalue())
    assert report["sentinel_blocked_calls"] == 0
    assert report["total_workload_launches"] == 0
    assert v.validate_report_against_repo_contracts(report, FIXTURE) == []

    by_id = {row["case_id"]: row for row in report["results"]}
    for case in FIXTURE["cases"]:
        cid = case["case_id"]
        exp = case["expected"]
        got = by_id[cid]
        for key, expected_val in exp.items():
            if key in (
                "observed_at_utc",
                "stale",
                "quality_reasons",
                "target_collection",
                "payload_redacted",
                "catalog_id",
                "match_confidence",
            ):
                continue
            assert got[key] == expected_val, f"{cid}.{key}: got {got.get(key)!r} != {expected_val!r}"
        if "observed_at_utc" in exp:
            assert got["observed_at_utc"] == exp["observed_at_utc"]
        if "stale" in exp:
            assert got["stale"] is exp["stale"]
        if "quality_reasons" in exp:
            assert got["quality_reasons"] == exp["quality_reasons"]
        if "payload_redacted" in exp:
            assert got["error_envelope"]["payload"] == exp["payload_redacted"]
        if "catalog_id" in exp:
            assert got["envelopes"][0]["catalog_id"] is exp["catalog_id"]
        if "match_confidence" in exp:
            assert got["envelopes"][0]["match_confidence"] is exp["match_confidence"]


def test_forbidden_launch_sentinel_catches_subprocess_and_os_calls(tmp_path: Path) -> None:
    """Negative test: prove ForbiddenLaunchSentinel intercepts subprocess and os launches."""
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "sentinel_check", module_name="e19_wp07_sentinel_neg"
    )

    with mod.ForbiddenLaunchSentinel() as sentinel:
        with pytest.raises(mod.ForbiddenLaunchError, match="subprocess.run"):
            subprocess.run(["echo", "forbidden"])
        with pytest.raises(mod.ForbiddenLaunchError, match="subprocess.Popen"):
            subprocess.Popen(["echo", "forbidden"])
        with pytest.raises(mod.ForbiddenLaunchError, match="os.system"):
            os.system("echo forbidden")
        assert sentinel.blocked_calls == 3
        assert sentinel.attempted_APIs == ["subprocess.run", "subprocess.Popen", "os.system"]


# --- 3. Timestamp normalization & boundary checks ----------------------------


def test_timestamp_normalization_offsets_nulls_and_staleness_boundary(tmp_path: Path) -> None:
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "ts_check", module_name="e19_wp07_ts"
    )
    ingested = "2026-12-07T18:00:00Z"

    # Offset +02:00 normalizes cleanly to UTC Z
    obs_utc, ing_utc, clock, stale, reasons = mod.normalize_timestamps(
        raw_observed_at="2026-12-07T19:45:00+02:00",
        ingested_at=ingested,
        clock_origin="source_record",
        clock_quality="synchronized",
        max_staleness_seconds=3600,
    )
    assert obs_utc == "2026-12-07T17:45:00Z"
    assert ing_utc == ingested
    assert clock == {"origin": "source_record", "quality": "synchronized", "skew_ms": None}
    assert stale is False
    assert reasons == []

    # Exact boundary: age == max_staleness_seconds (3600s) is NOT stale
    _, _, _, stale_at_boundary, reasons_at_boundary = mod.normalize_timestamps(
        raw_observed_at="2026-12-07T17:00:00Z",
        ingested_at=ingested,
        clock_origin="source_record",
        clock_quality="synchronized",
        max_staleness_seconds=3600,
    )
    assert stale_at_boundary is False
    assert reasons_at_boundary == []

    # Boundary + 1 second: age == 3601s IS stale
    _, _, _, stale_over, reasons_over = mod.normalize_timestamps(
        raw_observed_at="2026-12-07T16:59:59Z",
        ingested_at=ingested,
        clock_origin="source_record",
        clock_quality="unsynchronized",
        max_staleness_seconds=3600,
    )
    assert stale_over is True
    assert reasons_over == ["stale_result"]

    # Missing observed_at stays None (never copied from ingested_at)
    obs_null, _, clock_null, stale_null, reasons_null = mod.normalize_timestamps(
        raw_observed_at=None,
        ingested_at=ingested,
        clock_origin="source_record",
        clock_quality="synchronized",
        max_staleness_seconds=3600,
    )
    assert obs_null is None
    assert clock_null == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert stale_null is False
    assert reasons_null == ["missing_observed_at"]


def test_timestamp_normalization_rejects_naive_and_future_synchronized_skew(tmp_path: Path) -> None:
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "ts_neg", module_name="e19_wp07_ts_neg"
    )
    with pytest.raises(ValueError, match="timezone offset"):
        mod.normalize_timestamps(
            raw_observed_at="2026-12-07T17:00:00",
            ingested_at="2026-12-07T18:00:00Z",
            clock_origin="source_record",
            clock_quality="synchronized",
            max_staleness_seconds=3600,
        )

    with pytest.raises(ValueError, match="synchronized_clock_after_ingest"):
        mod.normalize_timestamps(
            raw_observed_at="2026-12-07T19:00:00Z",
            ingested_at="2026-12-07T18:00:00Z",
            clock_origin="source_record",
            clock_quality="synchronized",
            max_staleness_seconds=3600,
        )


# --- 4. Source keys & multi-tenant isolation ---------------------------------


def test_source_keys_deterministic_and_tenant_isolated(tmp_path: Path) -> None:
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "keys", module_name="e19_wp07_keys"
    )
    defaults = FIXTURE["defaults"]
    payload = {"logical_cpus": 8, "package_name": "Example Passive Client"}

    keys_alpha = mod.normalize_source_keys(
        tenant_id=defaults["tenant_id"],
        source_id=defaults["source_id"],
        source_record_id="synthetic-tut-rec-001",
        package_name="Example Passive Client",
        package_version="8.5.7-example",
        raw_value=payload,
    )
    keys_beta = mod.normalize_source_keys(
        tenant_id=defaults["tenant_beta_id"],
        source_id=defaults["source_id"],
        source_record_id="synthetic-tut-rec-001",
        package_name="Example Passive Client",
        package_version="8.5.7-example",
        raw_value=payload,
    )

    assert keys_alpha["package_identity"] == "local:example-passive-client@8.5.7-example"
    assert keys_alpha["idempotency_key"].startswith(f"uad-idem-v1/{defaults['tenant_id']}/")
    assert keys_beta["idempotency_key"].startswith(f"uad-idem-v1/{defaults['tenant_beta_id']}/")
    assert keys_alpha["idempotency_key"] != keys_beta["idempotency_key"]
    assert keys_alpha["match_id"] != keys_beta["match_id"]

    # Both tenants ingest cleanly without colliding in observation_envelope.ingest_batch
    probe_alpha = mod.InProcessSyntheticProbe(defaults=defaults)
    beta_defaults = dict(defaults)
    beta_defaults["tenant_id"] = defaults["tenant_beta_id"]
    beta_defaults["device_id"] = defaults["device_beta_id"]
    probe_beta = mod.InProcessSyntheticProbe(defaults=beta_defaults)

    case_a = _case_by_id("tut-01-success-passive-install")
    case_b = _case_by_id("tut-01-success-passive-install")
    case_b["source_payload"]["observation_id"] = "e0000000-0000-4000-8000-000000000099"

    env_a = probe_alpha.probe_and_collect(case_a)["envelopes"][0]
    env_b = probe_beta.probe_and_collect(case_b)["envelopes"][0]
    batch = v.OBS_ENVELOPE.ingest_batch([env_a, env_b])
    assert batch["accepted"] == [env_a["observation_id"], env_b["observation_id"]]
    assert batch["duplicates"] == []
    assert batch["conflicts"] == []
    assert batch["rejected"] == []


# --- 5. Status mapping, Collector ABC, and redaction -------------------------


def test_collector_interface_contract_and_timeout_vs_unsupported(tmp_path: Path) -> None:
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "iface", module_name="e19_wp07_iface"
    )
    ok_case = _case_by_id("tut-01-success-passive-install")
    unsup_case = _case_by_id("tut-08-unsupported-capability")

    ok_collector = v.SyntheticTutorialCollector(
        tutorial_mod=mod, defaults=FIXTURE["defaults"], case=ok_case
    )
    probe_res = ok_collector.probe()
    assert probe_res.status is OperationStatus.OK
    assert probe_res.side_effects is False
    assert ok_collector.health().state is CollectorState.IDLE

    collect_res = ok_collector.collect()
    assert collect_res.status is OperationStatus.OK
    assert collect_res.record_count == 1
    assert collect_res.partial is False

    # Bounded truncation (max_records=0) yields PARTIAL + truncated=True
    bounded_res = ok_collector.collect(bounds=Bounds(max_records=0))
    assert bounded_res.status is OperationStatus.PARTIAL
    assert bounded_res.partial is True
    assert bounded_res.truncated is True
    assert bounded_res.record_count == 0

    # Expired context yields TIMEOUT (distinct from UNSUPPORTED)
    expired_res = ok_collector.collect(ctx=CollectorContext(deadline=0.0))
    assert expired_res.status is OperationStatus.TIMEOUT
    with pytest.raises(CollectorTimeoutError):
        raise_for_status(expired_res.status)

    # Unsupported case yields UNSUPPORTED
    unsup_collector = v.SyntheticTutorialCollector(
        tutorial_mod=mod, defaults=FIXTURE["defaults"], case=unsup_case
    )
    assert unsup_collector.probe().status is OperationStatus.UNSUPPORTED
    unsup_collect = unsup_collector.collect()
    assert unsup_collect.status is OperationStatus.UNSUPPORTED
    with pytest.raises(UnsupportedOperationError):
        raise_for_status(unsup_collect.status)

    # Cancel is idempotent and transitions health to CANCELLED
    assert ok_collector.cancel().acknowledged is True
    assert ok_collector.cancel().status is OperationStatus.OK
    assert ok_collector.health().state is CollectorState.CANCELLED
    assert ok_collector.collect().status is OperationStatus.CANCELLED


def test_permission_denied_redacts_secrets_and_never_leaks(tmp_path: Path) -> None:
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "redact", module_name="e19_wp07_redact"
    )
    case = _case_by_id("tut-04-permission-denied")
    probe = mod.InProcessSyntheticProbe(defaults=FIXTURE["defaults"])
    with mod.ForbiddenLaunchSentinel():
        res = probe.probe_and_collect(case)

    assert res["disposition"] == "permission_denied"
    assert res["retryable"] is False
    assert res["record_count"] == 0
    assert res["error_envelope"]["payload"] == "[REDACTED]"
    assert "placeholder-secret-must-be-redacted" not in json.dumps(res)


# --- 6. ST01 Passive opt-in distinction & three-collection boundary ----------


@pytest.mark.parametrize("passive_state", ["off", "pending", "revoked", "expired"])
def test_st01_opt_out_performs_zero_source_reads_and_zero_workload_launches(
    tmp_path: Path, passive_state: str
) -> None:
    """ST01 requirement: opt-out stops before any source read or workload launch."""
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / f"optout_{passive_state}", module_name=f"e19_wp07_opt_{passive_state}"
    )
    case = _case_by_id("tut-06-opt-out-no-read")
    case["consent"]["passive_discovery"] = passive_state

    probe = mod.InProcessSyntheticProbe(defaults=FIXTURE["defaults"])
    with mod.ForbiddenLaunchSentinel() as sentinel:
        res = probe.probe_and_collect(case)

    assert probe.source_reads == 0
    assert res["source_reads"] == 0
    assert res["workload_launches"] == 0
    assert sentinel.blocked_calls == 0
    assert res["disposition"] == "consent_opt_out"
    assert res["collect_status"] == "error"
    assert res["record_count"] == 0
    assert res["compute_policy"] == "DENY_COMPUTE"
    assert res["workload_decision"] == "refuse_command"


def test_st01_installation_id_and_available_source_never_authorize_workloads(tmp_path: Path) -> None:
    """ST01 acceptance: neither installation_id nor source availability authorizes workloads."""
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "st01_install", module_name="e19_wp07_st01_install"
    )
    case = _case_by_id("tut-07-install-id-available-still-deny-workload")
    assert case["source_payload"]["installation_id"]
    assert case["probe_behavior"]["source_available"] is True

    probe = mod.InProcessSyntheticProbe(defaults=FIXTURE["defaults"])
    with mod.ForbiddenLaunchSentinel() as sentinel:
        res = probe.probe_and_collect(case)

    assert res["collect_status"] == "ok"
    assert res["record_count"] == 1
    assert res["envelopes"][0]["normalized_value"]["installation_id"] == FIXTURE["defaults"]["installation_id"]
    assert res["compute_policy"] == "DENY_COMPUTE"
    assert res["workload_decision"] == "refuse_command"
    assert res["workload_launches"] == 0
    assert sentinel.blocked_calls == 0


def test_three_collection_boundary_rejects_unit_keys_in_catalog_payloads(tmp_path: Path) -> None:
    """Verify unit/tenant/installation keys stay in user_data and fail catalog leak checks."""
    mod, _ = v.load_tutorial_module_in_workspace(
        DOC_TEXT, FIXTURE, tmp_path / "collections", module_name="e19_wp07_collections"
    )
    case = _case_by_id("tut-01-success-passive-install")
    probe = mod.InProcessSyntheticProbe(defaults=FIXTURE["defaults"])
    with mod.ForbiddenLaunchSentinel():
        res = probe.probe_and_collect(case)

    env = res["envelopes"][0]
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["normalized_value"]["target_collection"] == "user_data"

    # Negative check: user_data envelope must be rejected if passed as a catalog object
    leaked = v.find_forbidden_keys_in_object(env)
    assert {"tenant_id", "device_id", "observation_id", "raw_value", "normalized_value.installation_id"} <= set(leaked)

    # Positive check: sanitized product-only catalog projection has zero forbidden keys
    product_only_projection = {
        "product_name": "Example Passive Client",
        "version_scheme": "semver",
        "version": "8.5.7-example",
        "provenance": "synthetic",
    }
    assert v.find_forbidden_keys_in_object(product_only_projection) == []
