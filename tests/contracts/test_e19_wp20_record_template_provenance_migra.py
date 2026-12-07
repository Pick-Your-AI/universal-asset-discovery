"""Offline stdlib-only contract tests for UAD-E19-WP20-T01 (#1466) & ST01 (#1483).

Verifies docs/agents/prompt-versions.md against
tests/fixtures/agents/e19-wp20-prompt-versions.json and the executable verifier
tests/contracts/e19_wp20_record_template_provenance_migra.py:

  - Doc-to-fixture parity across all six normative markdown tables and the
    Mermaid provenance/rollback/stale-detection lifecycle diagram.
  - All relative markdown links resolve inside the repository with zero local
    home paths or secrets, and all pinned SHA-256 source inputs match disk.
  - Template provenance record validation (semver, exact UTF-8 byte digest,
    byte length, compatible role schema, prior versions, unverified_fields).
  - Deterministic non-executing rendering of old (1.0.0) and new (1.1.0, 2.0.0)
    synthetic templates and exact-digest handoff pinning.
  - Compatible rollback (1.1.0 -> 1.0.0) without rewriting old evidence, and
    fail-closed refusal for breaking cross-schema rollback and evidence mutation.
  - ST01 stale-template detection & golden replay: matching manifests pass, and
    any substituted bytes or manifest drift invalidate saved digests before use
    while surfacing structured diffs.
  - Three-collection (user_data vs hardware_catalog / software_catalog), source
    lineage, and passive-only (compute_opt_in: false) boundaries.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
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

DOC_PATH = ROOT / "docs" / "agents" / "prompt-versions.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "agents" / "e19-wp20-prompt-versions.json"
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e19_wp20_record_template_provenance_migra.py"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "e19_wp20_record_template_provenance_migra",
        VERIFIER_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE = json.loads(FIXTURE_TEXT)
DUAL_SOURCE = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


# --- 1. Doc parity, links, pinned inputs, and repo hygiene -------------------


def test_doc_parity_diagram_labels_and_pinned_inputs() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert v.verify_doc_parity(DOC_TEXT, FIXTURE) == []
    assert v.verify_pinned_inputs(ROOT, FIXTURE) == []


def test_all_relative_links_resolve_inside_repo_and_hygiene_holds() -> None:
    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not match.group(1).strip().startswith(("http://", "https://"))
    ]
    assert links, "expected relative links in docs/agents/prompt-versions.md"
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert resolved.is_relative_to(ROOT.resolve()), f"link escapes repo root: {target}"

    for text in (DOC_TEXT, FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


def test_diagram_and_pinned_digest_negative_mutations_fail_closed() -> None:
    stripped = DOC_TEXT.replace("INVALIDATED_BEFORE_USE", "ACCEPTED_ANYWAY")
    violations = v.verify_diagram_labels(stripped, FIXTURE["diagram_required_labels"])
    assert any(item.startswith("missing_diagram_label:stale_detected:") for item in violations)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_inputs"][0]["sha256"] = "sha256:" + "0" * 64
    pin_errors = v.verify_pinned_inputs(ROOT, bad_pin)
    assert any(item.startswith("pinned_digest_mismatch:") for item in pin_errors)


# --- 2. Provenance schema & template rendering (PV-01) -----------------------


def test_pv01_render_old_and_new_templates_and_verify_provenance_records() -> None:
    store = v.PromptVersionStore.from_fixture(FIXTURE)
    assert store.validate_all_records() == []

    for entry in FIXTURE["template_registry"]:
        rendered_a = v.render_template(entry["template_text"], entry["render_context"])
        rendered_b = v.render_template(entry["template_text"], entry["render_context"])
        assert rendered_a == rendered_b
        assert len(rendered_a) == entry["expected_rendered_byte_length"]
        assert v.sha256_bytes(rendered_a) == entry["expected_rendered_sha256"]


@pytest.mark.parametrize(
    ("mutator", "expected_prefix"),
    [
        (lambda r: r.pop("content_sha256"), "missing_field:content_sha256"),
        (lambda r: r.__setitem__("semver", "latest"), "invalid_semver:latest"),
        (
            lambda r: r.__setitem__("template_text", r["template_text"] + " "),
            "content_digest_mismatch:",
        ),
        (lambda r: r.__setitem__("byte_length", 1), "byte_length_mismatch:"),
        (
            lambda r: r.__setitem__("handoff_digest_pin", "sha256:" + "f" * 64),
            "handoff_pin_content_mismatch",
        ),
        (
            lambda r: r.__setitem__("role_schema_version", "role-schema/99.0"),
            "unknown_role_schema:role-schema/99.0",
        ),
        (lambda r: r.__setitem__("compatible_roles", ["UNKNOWN_ROLE"]), "invalid_compatible_roles"),
        (
            lambda r: r["prior_versions"][0].__setitem__("semver", "1.1.0"),
            "prior_version_not_older:1.1.0",
        ),
        (
            lambda r: r["prior_versions"][0].__setitem__("compatibility", "magic"),
            "unknown_compatibility_mode:magic",
        ),
        (lambda r: r.__setitem__("unverified_fields", "none"), "invalid_unverified_fields"),
    ],
)
def test_provenance_negative_mutations_fail_closed(mutator, expected_prefix: str) -> None:
    record = copy.deepcopy(FIXTURE["template_registry"][1])  # 1.1.0
    mutator(record)
    errors = v.validate_provenance_record(record, FIXTURE["provenance_schema_spec"])
    assert any(err.startswith(expected_prefix) for err in errors)


def test_render_template_rejects_missing_and_nested_placeholder_inputs() -> None:
    tmpl = FIXTURE["template_registry"][1]["template_text"]
    ctx = copy.deepcopy(FIXTURE["template_registry"][1]["render_context"])

    bad_ctx = copy.deepcopy(ctx)
    bad_ctx.pop("owned_artifact")
    with pytest.raises(KeyError, match="missing_template_variable:owned_artifact"):
        v.render_template(tmpl, bad_ctx)

    nested_ctx = copy.deepcopy(ctx)
    nested_ctx["owned_artifact"] = "{{injected}}"
    with pytest.raises(ValueError, match="nested_placeholder_forbidden"):
        v.render_template(tmpl, nested_ctx)


# --- 3. Handoff exact-digest pinning (PV-02) ---------------------------------


def test_pv02_handoff_pin_exact_digest_accepted_and_mutable_or_tampered_refused() -> None:
    store = v.PromptVersionStore.from_fixture(FIXTURE)
    rec_110 = FIXTURE["template_registry"][1]
    rendered = v.render_template(rec_110["template_text"], rec_110["render_context"])

    pin = v.create_handoff_pin(
        rec_110,
        commit_sha="c" * 40,
        rendered_bytes=rendered,
        manifest_digest=rec_110["expected_rendered_sha256"],
    )
    assert v.verify_handoff_pin(pin, store.registry) == {
        "disposition": "accepted",
        "reason": "exact_digest_verified",
        "template_id": "tmpl-task-agent-synthetic",
        "semver": "1.1.0",
        "content_sha256": rec_110["content_sha256"],
    }

    mutable_pin = copy.deepcopy(pin)
    mutable_pin["template_content_sha256"] = "latest"
    assert v.verify_handoff_pin(mutable_pin, store.registry) == {
        "disposition": "refused",
        "reason": "mutable_reference_forbidden",
    }

    wrong_digest = copy.deepcopy(pin)
    wrong_digest["template_content_sha256"] = "sha256:" + "a" * 64
    assert v.verify_handoff_pin(wrong_digest, store.registry) == {
        "disposition": "refused",
        "reason": "template_digest_mismatch",
    }

    wrong_schema = copy.deepcopy(pin)
    wrong_schema["role_schema_version"] = "role-schema/2.0"
    assert v.verify_handoff_pin(wrong_schema, store.registry) == {
        "disposition": "refused",
        "reason": "role_schema_mismatch",
    }

    with pytest.raises(ValueError, match="manifest_digest_mismatch"):
        v.create_handoff_pin(
            rec_110,
            commit_sha="c" * 40,
            rendered_bytes=rendered,
            manifest_digest="sha256:" + "0" * 64,
        )


# --- 4. Migration and evidence-preserving rollback (PV-03 & PV-04) -----------


def test_pv03_compatible_rollback_selects_prior_template_without_rewriting_old_evidence() -> None:
    store = v.PromptVersionStore.from_fixture(FIXTURE)
    before_ledger = copy.deepcopy(store.evidence_ledger)

    result = store.rollback("tmpl-task-agent-synthetic")
    assert result["disposition"] == "accepted"
    assert result["from_version"] == "1.1.0"
    assert result["to_version"] == "1.0.0"
    assert result["selected_digest"] == FIXTURE["template_registry"][0]["content_sha256"]
    assert result["old_evidence_rewritten"] is False
    assert result["preserved_evidence_ids"] == ["EV-SYN-100", "EV-SYN-110"]

    assert store.active_versions["tmpl-task-agent-synthetic"] == "1.0.0"
    assert store.evidence_ledger == before_ledger
    assert len(store.migration_log) == 1


def test_pv04_cross_schema_rollback_and_evidence_mutation_fail_closed() -> None:
    store = v.PromptVersionStore.from_fixture(FIXTURE)
    # Attempt to rewrite historical evidence during/after rollback must fail closed.
    rewrite = store.attempt_rewrite_evidence("EV-SYN-110", {"outcome": "overwritten"})
    assert rewrite == {
        "disposition": "refused",
        "reason": "evidence_mutation_forbidden",
        "evidence_id": "EV-SYN-110",
        "old_evidence_rewritten": False,
    }

    # Breaking major version 2.0.0 cannot silently roll back to 1.1.0 (role-schema/1.0).
    store.active_versions["tmpl-task-agent-synthetic"] = "2.0.0"
    breaking_rollback = store.rollback("tmpl-task-agent-synthetic", target_version="1.1.0")
    assert breaking_rollback == {
        "disposition": "refused",
        "reason": "incompatible_rollback_refused",
        "from_version": "2.0.0",
        "target_version": "1.1.0",
        "old_evidence_rewritten": False,
    }
    assert store.active_versions["tmpl-task-agent-synthetic"] == "2.0.0"

    # Tampered prior template bytes on disk/registry must fail closed during rollback.
    tampered_store = v.PromptVersionStore.from_fixture(FIXTURE)
    tampered_store.registry[("tmpl-task-agent-synthetic", "1.0.0")]["template_text"] += "X"
    tampered = tampered_store.rollback("tmpl-task-agent-synthetic")
    assert tampered["disposition"] == "refused"
    assert tampered["reason"] == "rollback_digest_mismatch"


# --- 5. Stale-template detection & golden replay (ST01: PV-05 & PV-06) -------


@pytest.mark.parametrize(
    "case",
    FIXTURE["golden_validation_cases"],
    ids=[c["case_id"] for c in FIXTURE["golden_validation_cases"]],
)
def test_pv05_pv06_golden_replay_and_stale_template_detection(case: dict) -> None:
    outcome = v.replay_golden_case(FIXTURE, case["case_id"])
    assert outcome["status"] == case["expected_status"]
    assert outcome["saved_digest_valid"] is case["expected_saved_digest_valid"]
    assert outcome["usable"] is case["expected_usable"]
    assert outcome["golden_match"] is case["expected_golden_match"]

    if not case["expected_saved_digest_valid"]:
        assert outcome["reasons"], "expected explicit invalidation reasons"
    if not case["expected_golden_match"]:
        assert "--- " in outcome["unified_diff"]
        assert "+++ " in outcome["unified_diff"]


def test_st01_single_byte_substitution_invalidates_saved_digest_before_use() -> None:
    rec_110 = FIXTURE["template_registry"][1]
    golden_bytes = v.render_template(rec_110["template_text"], rec_110["render_context"])
    substituted = golden_bytes[:-1] + b"!"  # 1-byte substitution at EOF

    outcome = v.detect_stale_template(
        requested_version="1.1.0",
        requested_digest=rec_110["content_sha256"],
        saved_manifest_digest=rec_110["expected_rendered_sha256"],
        rendered_bytes=substituted,
        expected_golden_bytes=golden_bytes,
    )
    assert outcome["status"] == "invalidated_before_use"
    assert outcome["saved_digest_valid"] is False
    assert outcome["usable"] is False
    assert outcome["golden_match"] is False
    assert outcome["actual_digest"] != outcome["golden_digest"]
    assert "rendered_bytes_differ_from_golden" in outcome["reasons"]
    assert "saved_manifest_digest_mismatch" in outcome["reasons"]
    assert outcome["unified_diff"] != ""


# --- 6. Three-collection, lineage & passive-only boundaries (PV-07) ----------


def test_pv07_three_collection_lineage_and_passive_only_boundaries() -> None:
    sample = copy.deepcopy(DUAL_SOURCE[0])
    assert set(OBS_SCHEMA["required"]) <= set(sample.keys())
    assert sample["catalog_id"] is None and sample["match_confidence"] is None

    assert v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=False) == {
        "disposition": "accepted",
        "reason": "ok",
        "target_collection": "user_data",
    }

    for catalog in ("hardware_catalog", "software_catalog"):
        refused = v.validate_collection_and_compute_boundary(catalog, sample, compute_opt_in=False)
        assert refused["disposition"] == "refused"
        assert refused["reason"] == "catalog_unit_leak_refused"

    workload = copy.deepcopy(sample)
    workload["raw_value"]["start_workload"] = True
    assert v.validate_collection_and_compute_boundary("user_data", workload, compute_opt_in=False) == {
        "disposition": "refused",
        "reason": "compute_opt_in_required",
    }
    assert v.validate_collection_and_compute_boundary("user_data", sample, compute_opt_in=True) == {
        "disposition": "refused",
        "reason": "compute_opt_in_required",
    }
