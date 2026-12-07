"""Offline stdlib-only contract tests for UAD-E19-WP04-T01 (#1413) and ST01 (#1434).

Verifies ``docs/catalog/hardware.md`` against the source-pinned synthetic fixture at
``tests/fixtures/catalog/e19-wp04/hardware-model-revision-resolution.json`` and the
repository's merged hardware catalog, matching, alias, revision confidence,
specification, and provenance contracts:

  - Every documented path and markdown link in ``docs/catalog/hardware.md`` resolves
    inside the repository with zero local home paths or secrets.
  - All pinned source SHA-256 digests match the repository files on disk.
  - Exact, ambiguous, unmatched, family-alias, and unknown-revision synthetic
    hardware samples replay through ``HardwareCatalogMatcher``,
    ``RevisionConfidenceEngine``, ``HardwareIngestMatcher``, and ``AliasStore``
    and produce distinct product/revision references without auto-merging ties or
    inventing catalog entries.
  - Every populated sample specification cites source, revision, confidence, and
    rights-cleared/synthetic evidence; unsupported specifications stay explicit
    ``unknown`` with ``null`` values and ``family_average_used: false``.
  - Fixture keys conform to the ``hardware_catalog`` allowlist (zero unit serials,
    device UUIDs, or tenant keys) and the ``user_data`` provenance envelope schema
    (``schemas/observations/v1.json``).
  - Fail-closed negative controls reject unit serials, wrong collections,
    unapproved source bytes, guessed unknown specs, family-average fill attempts,
    leaked serials in product strings, missing spec evidence, and drifted source pins.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

DOC_DIR = ROOT / "docs" / "catalog"
DOC_PATH = DOC_DIR / "hardware.md"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "catalog"
    / "e19-wp04"
    / "hardware-model-revision-resolution.json"
)

UUID_RE = re.compile(r"[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}")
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
LOCAL_PATH_RE = re.compile(r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)")
PATH_PREFIXES = (
    "../",
    "./",
    "docs/",
    "schemas/",
    "packages/",
    "services/",
    "database/",
    "scripts/",
    "tests/",
    "prompts/",
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# Ensure packages/ is importable for package modules.
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

HW_CATALOG_MODEL = _load_module(
    "uad_e19_wp04_hw_catalog_model",
    ROOT / "schemas" / "hardware-catalog" / "universal-hardware-catalog-model" / "hardware_catalog.py",
)
HW_ALIASES = _load_module(
    "uad_e19_wp04_hw_aliases",
    ROOT / "schemas" / "hardware-catalog" / "hardware-aliases" / "hardware_aliases.py",
)
HW_SPECS = _load_module(
    "uad_e19_wp04_hw_specs",
    ROOT / "schemas" / "hardware-catalog" / "hardware-specifications" / "e08_wp20_hardware_specifications.py",
)
HW_MATCHING = _load_module(
    "uad_e19_wp04_hw_matching",
    ROOT / "packages" / "uad_hardware_catalog_matching" / "hardware_catalog_matching.py",
)
REV_CONFIDENCE = _load_module(
    "uad_e19_wp04_rev_confidence",
    ROOT / "packages" / "uad_hardware_revision_confidence" / "e08_wp23_revision_confidence.py",
)
INGEST_MATCHING = _load_module(
    "uad_e19_wp04_ingest_matching",
    ROOT / "services" / "ingest" / "matching" / "hardware" / "matching_hardware.py",
)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


class HardwareDocValidationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _build_matcher_and_ingest() -> tuple[Any, Any]:
    matcher = HW_MATCHING.HardwareCatalogMatcher()
    for model in FIXTURE["matcher_setup"]["models"]:
        res = matcher.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "model": copy.deepcopy(model),
        })
        assert res["disposition"] == "accepted", res
    for alias in FIXTURE["matcher_setup"]["aliases"]:
        res = matcher.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_alias",
            "alias": copy.deepcopy(alias),
        })
        assert res["disposition"] == "accepted", res
    revisions = {
        mid: INGEST_MATCHING.Revision(
            model_id=mid,
            product_id=meta["product_id"],
            product_name=meta["product_name"],
            board_revision=meta["board_revision"],
        )
        for mid, meta in FIXTURE["matcher_setup"]["ingest_revisions"].items()
    }
    ingest = INGEST_MATCHING.HardwareIngestMatcher(matcher, revisions)
    return matcher, ingest


def _build_revision_engine() -> Any:
    engine = REV_CONFIDENCE.RevisionConfidenceEngine()
    for model in FIXTURE["revision_confidence_setup"]["models"]:
        res = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "model": copy.deepcopy(model),
        })
        assert res["disposition"] == "accepted", res
    for rev in FIXTURE["revision_confidence_setup"]["revisions"]:
        res = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_revision",
            "revision": copy.deepcopy(rev),
        })
        assert res["disposition"] == "accepted", res
    for claim in FIXTURE["revision_confidence_setup"]["provenance"]:
        res = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_provenance",
            "claim": copy.deepcopy(claim),
        })
        assert res["disposition"] == "accepted", res
    return engine


def _validate_spec_review_rows(rows: list[dict[str, Any]], allowlist: dict[str, Any]) -> None:
    forbidden = set(allowlist["forbidden_keys"])
    substrings = tuple(allowlist["forbidden_substrings"])
    required = tuple(FIXTURE["spec_review_evidence"]["required_template_fields"])

    def _scan_forbidden(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                low = str(k).lower()
                if k in forbidden or any(sub in low for sub in substrings):
                    raise HardwareDocValidationError(
                        "forbidden_unit_or_tenant_identifier",
                        f"forbidden key {k!r} in hardware_catalog spec template",
                    )
                _scan_forbidden(v)
        elif isinstance(node, list):
            for item in node:
                _scan_forbidden(item)

    _scan_forbidden(rows)

    for row in rows:
        for field in required:
            if field not in row:
                raise HardwareDocValidationError(
                    "missing_spec_evidence",
                    f"missing required template field {field!r}",
                )
        if not row.get("source_id") or not row.get("source_revision"):
            raise HardwareDocValidationError(
                "missing_spec_evidence",
                f"{row.get('spec_name')} missing source_id or source_revision",
            )
        evidence = row.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            raise HardwareDocValidationError(
                "missing_spec_evidence",
                f"{row.get('spec_name')} must cite non-empty evidence[]",
            )
        if row["status"] == "unknown":
            if row["raw_value"] is not None or row["normalized_value"] is not None:
                raise HardwareDocValidationError(
                    "unknown_claim_must_have_null_value",
                    f"{row['spec_name']} unknown spec must keep null values",
                )
            if row["confidence"] != 0.0:
                raise HardwareDocValidationError(
                    "unknown_claim_must_have_null_value",
                    f"{row['spec_name']} unknown spec confidence must be 0.0",
                )
        else:
            if row["raw_value"] is None or row["normalized_value"] is None:
                raise HardwareDocValidationError(
                    "missing_spec_evidence",
                    f"{row['spec_name']} populated spec must carry non-null value",
                )
            if not isinstance(row["confidence"], (int, float)) or row["confidence"] <= 0:
                raise HardwareDocValidationError(
                    "missing_spec_evidence",
                    f"{row['spec_name']} populated spec requires positive confidence",
                )


def _validate_source_pins(pins: dict[str, dict[str, str]]) -> None:
    for rel_path, meta in pins.items():
        path = ROOT / rel_path
        if not path.is_file():
            raise HardwareDocValidationError("source_pin_missing", rel_path)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != meta["sha256"]:
            raise HardwareDocValidationError(
                "source_pin_digest_mismatch",
                f"{rel_path}: {actual} != {meta['sha256']}",
            )


# ---------------------------------------------------------------------------
# 1. Deliverables, hygiene, links, and source pins
# ---------------------------------------------------------------------------


def test_e19_wp04_deliverables_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "db").exists()

    for directory in (
        ROOT / "docs",
        DOC_DIR,
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
        ROOT / "tests" / "contracts",
    ):
        assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["work_item"] == "UAD-E19-WP04-T01"
    assert FIXTURE["issue_number"] == 1413
    assert FIXTURE["subtask_work_item"] == "UAD-E19-WP04-T01-ST01"
    assert FIXTURE["subtask_issue_number"] == 1434
    assert FIXTURE["deliverables"] == ["docs/catalog/hardware.md"]
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_real_device_values"] is False

    boundary = FIXTURE["collections_boundary"]
    assert boundary["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["unit_records_schema"] == "user_data"
    assert boundary["catalog_schema"] == "hardware_catalog"
    assert boundary["preserve_source_payload_lineage"] is True
    assert boundary["keep_unverified_fields_explicit"] is True
    assert boundary["passive_discovery_only"] is True
    assert boundary["separate_opt_in_required_for_compute"] is True
    assert boundary["compute_opt_in_default"] == "off"
    assert boundary["run_permission_implied"] is False


def test_documented_paths_resolve_and_doc_is_secret_and_local_path_free() -> None:
    doc_text = _doc()
    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")

    for surface in (doc_text, raw_fixture):
        for pattern, label in SECRET_PATTERNS:
            assert not pattern.search(surface), label
        assert not LOCAL_PATH_RE.search(surface), "local home path leaked"

    candidates: set[str] = set()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip().split("#", 1)[0]
        if target and not target.startswith(("http://", "https://")):
            candidates.add(target)

    for match in re.finditer(r"`([^`]+)`", doc_text):
        token = match.group(1).strip()
        if (
            token.startswith(PATH_PREFIXES)
            and "://" not in token
            and " " not in token
            and "*" not in token
        ):
            candidates.add(token)

    assert candidates, "docs/catalog/hardware.md references no repo paths"
    for candidate in sorted(candidates):
        from_doc = (DOC_DIR / candidate).resolve()
        from_root = (ROOT / candidate).resolve()
        assert from_doc.exists() or from_root.exists(), candidate
        resolved = from_doc if from_doc.exists() else from_root
        assert str(resolved).startswith(str(ROOT)), candidate


def test_source_pins_match_repository_sha256_digests() -> None:
    _validate_source_pins(FIXTURE["source_pins"])


# ---------------------------------------------------------------------------
# 2. Universal hardware catalog model and allowlist checks
# ---------------------------------------------------------------------------


def test_catalog_dataset_validates_with_zero_unit_serials() -> None:
    dataset = FIXTURE["catalog_dataset"]
    errors = HW_CATALOG_MODEL.validate(dataset)
    assert errors == [], errors

    assert HW_MATCHING.find_forbidden_keys(dataset) == []
    assert REV_CONFIDENCE.find_forbidden_keys(dataset) == []

    # Verify explicit unresolved revision and explicit unknown specifications exist.
    unresolved_revs = [r for r in dataset["revisions"] if r["revision_status"] == "unresolved"]
    assert len(unresolved_revs) == 1
    assert unresolved_revs[0]["revision_label"] is None

    unknown_specs = [s for s in dataset["specifications"] if s["value_status"] == "unknown"]
    assert unknown_specs
    for spec in unknown_specs:
        assert spec["value"] is None
        assert spec["evidence"]


# ---------------------------------------------------------------------------
# 3. Replay exact, ambiguous, unmatched, family alias, and unknown revision
# ---------------------------------------------------------------------------


def test_exact_ambiguous_and_unmatched_samples_show_distinct_outputs() -> None:
    matcher, ingest = _build_matcher_and_ingest()
    rev_engine = _build_revision_engine()

    models_before = copy.deepcopy(matcher.models)
    aliases_before = list(matcher.alias_store.records())

    outcomes_seen: dict[str, tuple[str, str | None, tuple[str, ...], str]] = {}
    doc_text = _doc()
    summary_table = _block(doc_text, "resolution-summary")

    for sample in FIXTURE["resolution_samples"]:
        sid = sample["sample_id"]
        assert sid in summary_table

        # Verify docs/catalog/hardware.md JSON block matches fixture observation when linked.
        if sample["doc_block"] in (
            "sample-exact-match",
            "sample-ambiguous-match",
            "sample-unmatched",
            "sample-family-alias",
        ):
            block_json = json.loads(_block(doc_text, sample["doc_block"]).strip("`json\n"))
            assert block_json == sample["matcher_observation"], sid

        # 3a. Replay through HardwareCatalogMatcher (#600).
        res = matcher.apply({
            "target_collection": "hardware_catalog",
            "operation": "resolve_observation",
            "observation": copy.deepcopy(sample["matcher_observation"]),
        })
        assert res["disposition"] == "accepted", sid
        m = res["match"]
        exp_m = sample["expected_matcher"]
        assert m["outcome"] == exp_m["outcome"], sid
        assert m["subject_id"] == exp_m["subject_id"], sid
        assert m["candidates"] == exp_m["candidates"], sid
        assert m["method"] == exp_m["method"], sid
        assert m["confidence"] == exp_m["confidence"], sid

        if sample["category"] in ("exact", "ambiguous", "unmatched"):
            outcomes_seen[sample["category"]] = (
                m["outcome"],
                m["subject_id"],
                tuple(m["candidates"]),
                m["method"],
            )

        # 3b. Replay through RevisionConfidenceEngine (#601) where present.
        if "revision_observation" in sample:
            rev_res = rev_engine.apply({
                "target_collection": "hardware_catalog",
                "operation": "evaluate_revision_confidence",
                "observation": copy.deepcopy(sample["revision_observation"]),
            })
            assert rev_res["disposition"] == "accepted", sid
            exp_r = sample["expected_revision_confidence"]
            mm = rev_res["model_match"]
            rm = rev_res["revision_match"]
            assert mm["model_id"] == exp_r["model_id"], sid
            assert mm["outcome"] == exp_r["model_outcome"], sid
            assert mm["confidence"] == exp_r["model_confidence"], sid
            assert rm["outcome"] == exp_r["revision_outcome"], sid
            assert rm["revision_id"] == exp_r["revision_id"], sid
            assert rm["revision_label"] == exp_r["revision_label"], sid
            assert rm["confidence"] == exp_r["revision_confidence"], sid
            assert rm["confidence_tier"] == exp_r["confidence_tier"], sid
            if "tied_labels" in exp_r:
                labels = sorted(item["revision_label"] for item in rm["tied_candidates"])
                assert labels == exp_r["tied_labels"], sid
                assert rm["auto_merge_allowed"] is False

        # 3c. Replay through HardwareIngestMatcher (#901) where present.
        if "ingest_observation" in sample:
            ing_res = ingest.match(copy.deepcopy(sample["ingest_observation"]))
            exp_i = sample["expected_ingest"]
            assert ing_res["catalog_id"] == exp_i["catalog_id"], sid
            assert ing_res["match_confidence"] == exp_i["match_confidence"], sid
            assert ing_res["quality_state"] == exp_i["quality_state"], sid
            if "quality_reasons" in exp_i:
                assert ing_res["quality_reasons"] == exp_i["quality_reasons"], sid
            # Ensure unit serials from ingest_observation never leaked into catalog queries.
            for q in ingest.queries:
                assert HW_MATCHING.find_forbidden_keys(q) == []

        # 3d. Replay AliasStore directly for family-alias verification.
        if "expected_alias_lookup" in sample:
            lookup = matcher.alias_store.lookup(
                sample["matcher_observation"]["name"],
                now=sample["matcher_observation"]["now"],
            )
            exp_a = sample["expected_alias_lookup"]
            assert lookup.disposition == exp_a["disposition"]
            assert lookup.candidates[0].target_entity_type == exp_a["target_entity_type"]
            assert lookup.candidates[0].target_id == exp_a["target_id"]

    # Acceptance criterion: exact, ambiguous, and unmatched show distinct outputs.
    assert set(outcomes_seen) == {"exact", "ambiguous", "unmatched"}
    assert len(set(outcomes_seen.values())) == 3

    # Read-only invariant: matching never mutated catalog models or aliases.
    assert matcher.models == models_before
    assert matcher.alias_store.records() == aliases_before


# ---------------------------------------------------------------------------
# 4. ST01: Review evidence template, allowlist, and provenance schema
# ---------------------------------------------------------------------------


def test_spec_review_evidence_template_and_allowlist_and_provenance() -> None:
    doc_text = _doc()
    template_block = _block(doc_text, "spec-review-template")

    # Verify doc template matches fixture rows.
    rows = FIXTURE["spec_review_evidence"]["template_rows"]
    allowlist = FIXTURE["spec_review_evidence"]["hardware_catalog_allowlist"]
    assert HW_SPECS.find_forbidden_keys(rows) == []
    _validate_spec_review_rows(rows, allowlist)
    for row in rows:
        assert f"`{row['spec_name']}`" in template_block
        assert f"`{row['source_revision']}`" in template_block
        assert f"`{row['status']}`" in template_block
        assert "Absent (`false`)" in template_block

    # Replay through HardwareSpecificationStore (#598).
    store = HW_SPECS.HardwareSpecificationStore()
    reg_res = store.apply(copy.deepcopy(FIXTURE["spec_review_evidence"]["subject_registration"]))
    assert reg_res["disposition"] == "accepted", reg_res
    record = reg_res["record"]
    assert record["collection"] == "hardware_catalog"
    assert record["subject"]["source_bytes_published"] is False
    assert record["subject"]["has_contradictory_specs"] is False

    # Check allowlisted keys on subject, claims, and evidence.
    subj = record["subject"]
    for claim in FIXTURE["spec_review_evidence"]["subject_registration"]["spec_claims"]:
        assert set(claim) <= set(allowlist["spec_claim_keys"])
    for ev in subj["evidence"]:
        assert set(ev) <= set(allowlist["evidence_keys"])

    resolved = store.apply({
        "operation": "resolve_specifications",
        "subject_id": subj["subject_id"],
    })
    assert resolved["disposition"] == "accepted"
    assert resolved["resolution"]["family_average_used"] is False
    by_name = {item["spec_name"]: item for item in resolved["resolution"]["resolutions"]}
    assert by_name["cores"]["consensus_status"] == "verified"
    assert by_name["cores"]["resolved_value"] == 8
    assert by_name["base_frequency"]["consensus_status"] == "unknown"
    assert by_name["base_frequency"]["resolved_value"] is None

    # Validate user_data provenance envelope against schemas/observations/v1.json.
    obs_schema = json.loads((ROOT / "schemas" / "observations" / "v1.json").read_text(encoding="utf-8"))
    env = FIXTURE["user_data_provenance_envelope"]
    assert set(obs_schema["required"]) <= set(env)
    assert set(env) <= set(obs_schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id", "catalog_id"):
        assert UUID_RE.fullmatch(env[uuid_field]), uuid_field
    assert 0.0 <= env["match_confidence"] <= 1.0
    assert env["quality"]["state"] in obs_schema["properties"]["quality"]["properties"]["state"]["enum"]


# ---------------------------------------------------------------------------
# 5. Negative controls (fail-closed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["negative_controls"],
    ids=[item["case_id"] for item in FIXTURE["negative_controls"]],
)
def test_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    cid = control["case_id"]
    expected = control["expected_error_code"]

    if cid == "neg-unit-serial-in-catalog":
        matcher, _ = _build_matcher_and_ingest()
        res = matcher.apply({
            "target_collection": "hardware_catalog",
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-neg-serial",
                "name": "Model X200",
                "unit_serial": "SYNTHETIC-UNIT-SERIAL-TEST",
            },
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

        # Also rejected by universal hardware catalog model validator.
        bad_dataset = copy.deepcopy(FIXTURE["catalog_dataset"])
        bad_dataset["revisions"][0]["unit_serial"] = "SYNTHETIC-UNIT-SERIAL-TEST"
        errors = HW_CATALOG_MODEL.validate(bad_dataset)
        assert any(err.startswith("leak:") for err in errors)

    elif cid == "neg-wrong-collection-target":
        matcher, _ = _build_matcher_and_ingest()
        res = matcher.apply({
            "target_collection": "user_data",
            "operation": "resolve_observation",
            "observation": {"observation_id": "obs-neg-col", "name": "Model X200"},
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-unapproved-source-bytes":
        engine = _build_revision_engine()
        res = engine.apply({
            "target_collection": "hardware_catalog",
            "operation": "record_provenance",
            "claim": {
                "model_id": "uad-hw-prod:example-silicon/model-x200",
                "scope": "board",
                "revision_label": "1.0",
                "source_id": "synthetic:raw-leak-source",
                "source_claim_id": "claim-neg-bytes",
                "evidence": "Synthetic test claim with raw bytes.",
                "raw_source_bytes": "SYNTHETIC-RAW-BYTES",
            },
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-unknown-spec-with-numeric-value":
        store = HW_SPECS.HardwareSpecificationStore()
        bad_reg = copy.deepcopy(FIXTURE["spec_review_evidence"]["subject_registration"])
        bad_reg["spec_claims"][1]["value"] = 3500000000
        res = store.apply(bad_reg)
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-family-average-fill-attempt":
        store = HW_SPECS.HardwareSpecificationStore()
        store.apply(copy.deepcopy(FIXTURE["spec_review_evidence"]["subject_registration"]))
        res = store.apply({
            "operation": "resolve_specifications",
            "subject_id": "uad-hw-rev:example-silicon/model-x200/1.0",
            "fill_from_family_average": True,
        })
        assert res["disposition"] == "refused"
        assert res["reason"] == expected

    elif cid == "neg-unit-serial-leaked-in-smbios-product":
        _, ingest = _build_matcher_and_ingest()
        obs = copy.deepcopy(FIXTURE["resolution_samples"][0]["ingest_observation"])
        obs["product"]["smbios"]["product"] = "Model X200 SYNTHETIC-UNIT-SERIAL-NOT-IN-CATALOG"
        res = ingest.match(obs)
        assert res["catalog_id"] is None
        assert res["quality_state"] == "unknown"
        assert res["quality_reasons"] == [expected]

    elif cid == "neg-populated-spec-missing-evidence":
        rows = copy.deepcopy(FIXTURE["spec_review_evidence"]["template_rows"])
        rows[0]["evidence"] = []
        with pytest.raises(HardwareDocValidationError) as exc_info:
            _validate_spec_review_rows(
                rows, FIXTURE["spec_review_evidence"]["hardware_catalog_allowlist"]
            )
        assert exc_info.value.code == expected

    elif cid == "neg-source-pin-digest-mismatch":
        pins = copy.deepcopy(FIXTURE["source_pins"])
        first_key = next(iter(pins))
        pins[first_key]["sha256"] = "0" * 64
        with pytest.raises(HardwareDocValidationError) as exc_info:
            _validate_source_pins(pins)
        assert exc_info.value.code == expected

    else:
        raise AssertionError(f"unhandled negative control {cid!r}")
