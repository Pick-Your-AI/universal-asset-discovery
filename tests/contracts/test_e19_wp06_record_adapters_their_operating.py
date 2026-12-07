"""Offline stdlib-only contract tests for UAD-E19-WP06-T01 (#1415) and ST01 (#1436).

Verifies ``docs/sources/integration-matrix.md`` against the synthetic capability
fixture ``tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json``, the
executable verifier ``tests/contracts/e19_wp06_record_adapters_their_operating.py``,
and the repository's pinned BOINC, Folding@home, Fleet, and osquery contracts:

  - Strict adapter ordering (BOINC -> Folding@home -> Fleet -> osquery) listing
    source version, read surface, per-platform permission, privacy, and fallback.
  - Every adapter row distinguishes ``supported``, ``denied``, and ``unknown``
    outcomes; missing evidence, unlisted platforms, or drifted versions stay
    explicitly ``unknown`` (never coerced to ``supported``).
  - Zero passive workload execution described, zero undocumented permission
    bypasses claimed, and zero production verification claimed (ST01).
  - All pinned SHA-256 digests, relative markdown links, synthetic v1
    observation envelopes (``user_data`` only), and upstream adapter policies
    align offline with zero network calls or local path leaks.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_PATH = ROOT / "docs" / "sources" / "integration-matrix.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "sources" / "e19-wp06-adapter-capability-matrix.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp06_record_adapters_their_operating.py"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier():
    mod_name = "e19_wp06_record_adapters_their_operating"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


# --- 1. Positive contract, doc parity, pins, links, and vendor alignment -----


def test_integration_matrix_doc_parity_and_ordered_adapters() -> None:
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_no_passive_workload_execution(DOC_TEXT, FIXTURE) == []
    assert v.verify_no_bypass_or_production_claims(DOC_TEXT, FIXTURE) == []


def test_pinned_input_sha256_digests_and_relative_links_resolve() -> None:
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []
    assert v.verify_relative_links(DOC_PATH, ROOT) == []


def test_vendor_schemas_and_adapter_implementations_align_with_matrix() -> None:
    assert v.verify_vendor_and_adapter_alignment(ROOT, FIXTURE) == []


def test_synthetic_observation_examples_conform_to_v1_schema_in_user_data() -> None:
    assert v.verify_three_collections_and_examples(FIXTURE, OBS_SCHEMA) == []


# --- 2. Adapter capability fixture evaluation & missing-evidence -> unknown --


@pytest.mark.parametrize(
    "case",
    FIXTURE["capability_eval_cases"],
    ids=[c["case_id"] for c in FIXTURE["capability_eval_cases"]],
)
def test_capability_eval_cases_distinguish_supported_denied_and_unknown(case: dict) -> None:
    outcome = v.evaluate_adapter_capability(FIXTURE, case)
    assert outcome == case["expected_outcome"], case["case_id"]


def test_every_adapter_row_and_platform_treats_missing_evidence_as_unknown() -> None:
    for row in FIXTURE["adapter_rows"]:
        surface = (
            row["allowlisted_reads"][0]
            if row["allowlisted_reads"]
            else row["denied_writes"][0]
        )
        missing_ev_query = {
            "adapter_id": row["adapter_id"],
            "pinned_source_version": row["pinned_source_version"],
            "platform": "linux-x86_64",
            "surface": surface,
            "permission_state": "granted_readonly",
            "evidence_present": False,
        }
        assert v.evaluate_adapter_capability(FIXTURE, missing_ev_query) == "unknown", row["row_id"]

    # Unlisted platform or unlisted adapter always evaluates to unknown.
    assert (
        v.evaluate_adapter_capability(
            FIXTURE,
            {
                "adapter_id": "osquery",
                "source_version": "5.14.1",
                "platform": "plan9-unlisted",
                "surface": "system_info",
                "permission_state": "granted_readonly",
                "evidence_present": True,
            },
        )
        == "unknown"
    )
    assert (
        v.evaluate_adapter_capability(
            FIXTURE,
            {
                "adapter_id": "unknown-adapter",
                "source_version": "0.0.0",
                "platform": "linux-x86_64",
                "surface": "anything",
                "permission_state": "granted_readonly",
                "evidence_present": True,
            },
        )
        == "unknown"
    )


# --- 3. Negative controls & fail-closed boundary mutations -------------------


def test_negative_passive_workload_execution_fails_closed() -> None:
    bad_doc = DOC_TEXT + '\n```json\n{"cmd": "state", "action": "fold"}\n```\n'
    errors = v.verify_no_passive_workload_execution(bad_doc, copy.deepcopy(FIXTURE))
    assert any(err.startswith("forbidden_workload_in_example_block:") for err in errors)

    with pytest.raises(v.IntegrationMatrixError) as exc_info:
        v.evaluate_adapter_capability(
            FIXTURE,
            {
                "adapter_id": "boinc",
                "source_version": "2feb97963f86a2e483d399adbf627696b8b05b82",
                "platform": "linux-x86_64",
                "surface": "get_host_info",
                "evidence_present": True,
                "claim_workload_execution": True,
            },
        )
    assert exc_info.value.code == "policy_violation"


def test_negative_undocumented_bypass_and_production_verification_fail_closed() -> None:
    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["production_verified"] = True
    bad_fixture["adapter_rows"][0]["undocumented_bypass_claimed"] = True
    errors = v.verify_no_bypass_or_production_claims(
        DOC_TEXT + "\nWe edit config.xml to bypass origin checks.\n",
        bad_fixture,
    )
    assert any(err.startswith("production_verification_claimed:") for err in errors)
    assert any(err.startswith("row_claims_bypass:") for err in errors)
    assert any("edit config.xml to bypass" in err for err in errors)

    with pytest.raises(v.IntegrationMatrixError) as exc_info:
        v.evaluate_adapter_capability(
            FIXTURE,
            {
                "adapter_id": "foldingathome",
                "source_version": "bastet-v8.5 (7c4363ae7981ece320047e26200fc244442a91bf)",
                "platform": "linux-x86_64",
                "surface": "info",
                "evidence_present": True,
                "claim_undocumented_bypass": True,
            },
        )
    assert exc_info.value.code == "policy_violation"


def test_negative_catalog_unit_leak_and_schema_drift_fail_closed() -> None:
    with pytest.raises(v.IntegrationMatrixError) as exc_info:
        v.evaluate_adapter_capability(
            FIXTURE,
            {
                "adapter_id": "osquery",
                "source_version": "5.14.1",
                "platform": "linux-x86_64",
                "surface": "system_info",
                "evidence_present": True,
                "target_collection": "hardware_catalog",
                "projected_keys": ["hardware_model", "hardware_serial"],
            },
        )
    assert exc_info.value.code == "three_collections_violation"

    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["synthetic_examples"][0]["envelope"]["catalog_id"] = "40000000-0000-4000-8000-000000000001"
    bad_fixture["synthetic_examples"][0]["envelope"]["match_confidence"] = 0.9
    ex_errors = v.verify_three_collections_and_examples(bad_fixture, OBS_SCHEMA)
    assert any(err.startswith("unverified_catalog_match_claimed:") for err in ex_errors)


def test_negative_pinned_digest_drift_broken_link_and_missing_outcome_fail_closed(tmp_path: Path) -> None:
    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_fixture)
    assert any(err.startswith("pinned_digest_mismatch:schemas/observations/v1.json:") for err in pin_errors)

    bad_fixture_2 = copy.deepcopy(FIXTURE)
    del bad_fixture_2["adapter_rows"][0]["outcomes"]["unknown"]
    parity_errors = v.verify_doc_parity(DOC_TEXT, bad_fixture_2)
    assert any(err.startswith("row_missing_outcome_keys:") for err in parity_errors)

    fake_doc = tmp_path / "integration-matrix.md"
    fake_doc.write_text("[broken](../../does/not/exist.md)\n", encoding="utf-8")
    link_errors = v.verify_relative_links(fake_doc, ROOT)
    assert any(err.startswith("broken_relative_link:") for err in link_errors)


def test_delivered_artifacts_contain_no_secrets_or_local_home_paths() -> None:
    for artifact in (DOC_PATH, FIXTURE_PATH, VERIFIER_PATH, Path(__file__)):
        text = artifact.read_text(encoding="utf-8")
        assert not LOCAL_HOME_PATH_RE.search(text), f"local path leak in {artifact}"
        for pat in SECRET_PATTERNS:
            assert not pat.search(text), f"secret-like pattern {pat.pattern} in {artifact}"
