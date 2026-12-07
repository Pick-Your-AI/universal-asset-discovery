"""Offline stdlib-only contract tests for UAD-E19-WP01-T01-ST01 (#1431).

Verifies quickstart claims in ``docs/product/quickstart.md`` against the synthetic
fixture UI verification manifest at
``tests/fixtures/product/e19-wp01-st01/quickstart-fixture-ui-verification.json``
and the parent T01 walkthrough verification module
(``docs/product/test_quickstart_walkthrough.py``):

  - All three states (``installed``, ``absent``, ``unknown``) for both
    Folding@home and BOINC record checked screenshot identifiers, exact fixture
    build revision, checked screenshot text, and resolving synthetic evidence
    markdown links.
  - Zero real device values, zero secrets, and zero implied run permissions
    (workload compute opt-in stays ``off``; ``workload_executed`` stays ``False``).
  - Unit-specific observations remain scoped to ``user_data`` with source
    lineage preserved and unverified fields kept explicit (``None`` / unknown).
  - Negative controls fail closed on implied run permission, real-device value
    leaks, fixture revision drift, missing state claims, broken evidence links,
    forbidden bash compute commands, three-collections boundary violations, and
    inferred unknown fields.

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

GUIDE_DIR = ROOT / "docs" / "product"
GUIDE_PATH = GUIDE_DIR / "quickstart.md"
PARENT_T01_PATH = GUIDE_DIR / "test_quickstart_walkthrough.py"
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "product"
    / "e19-wp01-st01"
    / "quickstart-fixture-ui-verification.json"
)
FAH_CLIENT_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
FAH_CONSENT_PATH = (
    ROOT / "collectors" / "foldingathome" / "explicit-workload-opt-in" / "workload_consent.py"
)
BOINC_CPU_PATH = ROOT / "collectors" / "boinc" / "cpu-discovery" / "cpu.py"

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

REQUIRED_STATES = ("installed", "absent", "unknown")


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


PARENT_T01 = _load_module("uad_e19_wp01_t01_quickstart_walkthrough", PARENT_T01_PATH)
FAH_CLIENT = _load_module("uad_e19_wp01_st01_fah_client", FAH_CLIENT_PATH)
FAH_CONSENT = _load_module("uad_e19_wp01_st01_fah_workload_consent", FAH_CONSENT_PATH)
BOINC_CPU = _load_module("uad_e19_wp01_st01_boinc_cpu", BOINC_CPU_PATH)

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
FORBIDDEN_MARKERS = tuple(FIXTURE["synthetic_forbidden_markers"])


class QuickstartClaimValidationError(ValueError):
    """Fail-closed error carrying a machine-checkable disposition code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _validate_quickstart_claims(
    guide_text: str,
    fixture_doc: dict[str, Any],
    *,
    forbidden_markers: tuple[str, ...] = FORBIDDEN_MARKERS,
) -> None:
    """Fail-closed validator for quickstart fixture UI evidence and negative controls."""
    # 1. Bash blocks must never invoke compute-control commands.
    for block in re.findall(r"```bash\n(.*?)```", guide_text, flags=re.DOTALL):
        for line in block.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "cd ")):
                continue
            for word in PARENT_T01.FORBIDDEN_COMMAND_WORDS:
                if re.search(rf"\b{word}\b", stripped):
                    raise QuickstartClaimValidationError(
                        "forbidden_compute_command",
                        f"forbidden command {word!r} in bash snippet {stripped!r}",
                    )

    # 2. Top-level synthetic hygiene checks.
    if (
        fixture_doc.get("synthetic_only") is not True
        or fixture_doc.get("contains_real_pii_or_serials") is not False
        or fixture_doc.get("contains_real_device_values") is not False
    ):
        raise QuickstartClaimValidationError(
            "non_synthetic_or_real_device_value_forbidden",
            "fixture metadata must remain strictly synthetic without real device values",
        )

    boundary = fixture_doc.get("collections_boundary", {})
    if boundary.get("run_permission_implied") is not False:
        raise QuickstartClaimValidationError(
            "implied_run_permission_forbidden",
            "collections_boundary.run_permission_implied must be False",
        )
    if boundary.get("compute_opt_in_default") != "off":
        raise QuickstartClaimValidationError(
            "implied_run_permission_forbidden",
            "collections_boundary.compute_opt_in_default must remain 'off'",
        )

    pinned_rev = fixture_doc["fixture_build"]["fixture_revision"]
    shots = fixture_doc.get("checked_screenshots", [])

    # 3. All three states must be present for both collectors.
    by_collector: dict[str, set[str]] = {"foldingathome": set(), "boinc": set()}
    for shot in shots:
        collector = shot.get("collector")
        state = shot.get("state")
        if collector in by_collector and isinstance(state, str):
            by_collector[collector].add(state)
    for collector, seen_states in by_collector.items():
        if set(REQUIRED_STATES) - seen_states:
            raise QuickstartClaimValidationError(
                "incomplete_state_coverage",
                f"{collector} missing states {sorted(set(REQUIRED_STATES) - seen_states)}",
            )

    # 4. Validate each checked screenshot record.
    for shot in shots:
        shot_id = shot.get("screenshot_id", "<unknown>")
        text = shot.get("screenshot_text", "")
        if shot.get("synthetic_only") is not True:
            raise QuickstartClaimValidationError(
                "non_synthetic_or_real_device_value_forbidden",
                f"{shot_id} has synthetic_only={shot.get('synthetic_only')!r}",
            )
        for marker in forbidden_markers:
            if marker in text or marker in guide_text:
                raise QuickstartClaimValidationError(
                    "non_synthetic_or_real_device_value_forbidden",
                    f"{shot_id} leaked forbidden marker {marker!r}",
                )

        if (
            shot.get("run_permission_implied") is not False
            or shot.get("workload_executed") is not False
            or shot.get("compute_opt_in_state") != "off"
            or "compute authorized" in text.lower()
        ):
            raise QuickstartClaimValidationError(
                "implied_run_permission_forbidden",
                f"{shot_id} implies run permission or compute authorization",
            )

        if shot.get("target_schema") != "user_data":
            raise QuickstartClaimValidationError(
                "three_collections_boundary_violation",
                f"{shot_id} routed unit record to {shot.get('target_schema')!r}",
            )

        if shot.get("fixture_revision") != pinned_rev:
            raise QuickstartClaimValidationError(
                "fixture_revision_mismatch",
                f"{shot_id} revision {shot.get('fixture_revision')!r} != {pinned_rev!r}",
            )

        evidence_link = shot.get("evidence_link", "")
        resolved = (GUIDE_DIR / evidence_link).resolve()
        if not evidence_link or not resolved.exists() or not str(resolved).startswith(str(ROOT)):
            raise QuickstartClaimValidationError(
                "broken_evidence_link",
                f"{shot_id} evidence_link {evidence_link!r} does not resolve",
            )

        if shot.get("state") == "unknown" and shot.get("collector") == "boinc":
            observed = shot.get("expected_observed_result", {})
            if (
                observed.get("vendor") is not None
                or observed.get("model") is not None
                or observed.get("logical_processors") is not None
                or observed.get("physical_cores") is not None
                or observed.get("sku") is not None
            ):
                raise QuickstartClaimValidationError(
                    "inferred_unknown_field_forbidden",
                    f"{shot_id} inferred fields on unknown BOINC host_info",
                )


# ---------------------------------------------------------------------------
# 1. Deliverables, hygiene, and parent T01 module verification
# ---------------------------------------------------------------------------


def test_st01_deliverables_and_repo_hygiene() -> None:
    assert GUIDE_PATH.is_file(), GUIDE_PATH
    assert PARENT_T01_PATH.is_file(), PARENT_T01_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "db").exists()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["work_item"] == "UAD-E19-WP01-T01-ST01"
    assert FIXTURE["issue_number"] == 1431
    assert FIXTURE["parent_work_item"] == "UAD-E19-WP01-T01"
    assert FIXTURE["parent_issue_number"] == 1410
    assert FIXTURE["epic_work_item"] == "UAD-E19-WP01"
    assert FIXTURE["epic_issue_number"] == 1388
    assert FIXTURE["deliverables"] == ["docs/product/quickstart.md"]
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_real_device_values"] is False


def test_parent_t01_walkthrough_suite_passes() -> None:
    """Exercise every check in the parent T01 walkthrough verification module."""
    PARENT_T01.test_all_documented_paths_resolve()
    PARENT_T01.test_bash_blocks_only_run_read_only_verification()
    PARENT_T01.test_foldingathome_three_states_replay()
    PARENT_T01.test_boinc_three_states_replay()
    PARENT_T01.test_guide_states_no_workload_starts_during_inventory()
    PARENT_T01.test_guide_documents_opt_out_and_retention()
    PARENT_T01.test_guide_documents_phased_availability()
    PARENT_T01.test_guide_is_synthetic_and_secret_free()
    PARENT_T01.test_cited_fixture_directories_exist_and_are_synthetic()


# ---------------------------------------------------------------------------
# 2. Fixture build revision, upstream pins, and source digests
# ---------------------------------------------------------------------------


def test_fixture_build_revision_and_source_digests_match_repo() -> None:
    build = FIXTURE["fixture_build"]
    assert build["fixture_build_id"] == "uad-fixture-ui-build-synthetic-2026-12-07-r1"
    assert re.fullmatch(r"[0-9a-f]{40}", build["fixture_revision"])

    guide = PARENT_T01._guide()
    assert build["fixture_build_id"] in guide
    assert build["fixture_revision"] in guide
    assert "UAD-E19-WP01-T01-ST01" in guide

    # Cross-check upstream pins against docs/planning/e04/upstream.md and e05/upstream.md.
    boinc_upstream = (ROOT / "docs" / "planning" / "e04" / "upstream.md").read_text(encoding="utf-8")
    fah_upstream = (ROOT / "docs" / "planning" / "e05" / "upstream.md").read_text(encoding="utf-8")
    assert build["upstream_pins"]["boinc_revision"] in boinc_upstream
    assert build["upstream_pins"]["foldingathome_bastet_revision"] in fah_upstream
    assert build["upstream_pins"]["foldingathome_cbang_revision"] in fah_upstream

    # Verify exact SHA-256 digests of every referenced fixture source.
    for rel_path, meta in build["fixture_sources"].items():
        path = ROOT / rel_path
        assert path.is_file(), rel_path
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        assert actual == meta["sha256"], (rel_path, actual, meta["sha256"])


# ---------------------------------------------------------------------------
# 3. Checked screenshot identifiers, markdown links, and replay against contracts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "shot",
    FIXTURE["checked_screenshots"],
    ids=[item["screenshot_id"] for item in FIXTURE["checked_screenshots"]],
)
def test_checked_screenshot_links_text_and_contract_replay(shot: dict[str, Any]) -> None:
    guide = PARENT_T01._guide()
    verification_block = PARENT_T01._block(guide, "fixture-ui-verification")

    # Checked screenshot ID, state, and exact checked screenshot text appear in quickstart.md.
    assert shot["screenshot_id"] in verification_block
    assert f"`{shot['state']}`" in verification_block
    assert f"`{shot['collector']}`" in verification_block
    escaped_text = shot["screenshot_text"].replace("|", "\\|")
    assert escaped_text in verification_block

    # Exact fixture build and revision match.
    build = FIXTURE["fixture_build"]
    assert shot["fixture_revision"] == build["fixture_revision"]
    assert shot["fixture_build_id"] == build["fixture_build_id"]

    # Boundary and no-run-permission invariants.
    assert shot["run_permission_implied"] is False
    assert shot["workload_executed"] is False
    assert shot["compute_opt_in_state"] == "off"
    assert shot["target_schema"] == "user_data"
    assert shot["unverified_fields_explicit"] is True
    assert shot["synthetic_only"] is True

    # Evidence link resolves to a real synthetic fixture containing the cited case IDs.
    evidence_path = (GUIDE_DIR / shot["evidence_link"]).resolve()
    assert evidence_path.is_file(), shot["evidence_link"]
    assert str(evidence_path).startswith(str(ROOT)), shot["evidence_link"]
    evidence_doc = json.loads(evidence_path.read_text(encoding="utf-8"))
    case_ids = {case["case_id"] for case in evidence_doc.get("cases", [])}
    for cited_id in shot["evidence_case_ids"]:
        assert cited_id in case_ids, (shot["screenshot_id"], cited_id)

    # Sample payload in quickstart.md matches raw_payload and replays cleanly.
    sample_block = PARENT_T01._block(guide, shot["quickstart_block"])
    if shot["collector"] == "foldingathome":
        parsed = json.loads(sample_block.strip("`json\n"))
        assert parsed == shot["raw_payload"]
        decision = FAH_CLIENT.assess_client(parsed)
        assert decision.state.value == shot["expected_contract_state"]
        assert decision.side_effects == ()
        # Explicit workload consent remains OFF / DENY_COMPUTE during passive discovery.
        consent = FAH_CONSENT.WorkloadConsent()
        assert consent.policy(shot["synthetic_device_id"]) is FAH_CONSENT.WorkloadPolicy.DENY_COMPUTE
        assert consent.control_plane_calls == 0
    else:
        assert shot["collector"] == "boinc"
        xml_text = sample_block.strip("`xml\n")
        assert xml_text == shot["raw_payload"]
        if "expected_parse_error" in shot:
            with pytest.raises(ValueError):
                BOINC_CPU.discover_cpu(xml_text)
        else:
            observed = BOINC_CPU.discover_cpu(xml_text)
            expected = shot["expected_observed_result"]
            assert observed.vendor == expected["vendor"]
            assert observed.vendor_raw == expected["vendor_raw"]
            assert observed.model == expected["model"]
            assert observed.logical_processors == expected["logical_processors"]
            assert observed.physical_cores is None
            assert observed.sku is None
            assert observed.workload_executed is False


def test_quickstart_claim_bundle_passes_and_is_secret_free() -> None:
    guide = PARENT_T01._guide()
    _validate_quickstart_claims(guide, FIXTURE)

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    checked_shots_json = json.dumps(FIXTURE["checked_screenshots"])
    for text in (guide, raw_fixture):
        for pattern, label in SECRET_PATTERNS:
            assert not pattern.search(text), label
    for surface in (guide, checked_shots_json):
        for marker in FORBIDDEN_MARKERS:
            assert marker not in surface, marker


# ---------------------------------------------------------------------------
# 4. Negative controls (fail-closed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["negative_controls"],
    ids=[item["case_id"] for item in FIXTURE["negative_controls"]],
)
def test_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    guide = PARENT_T01._guide()
    mutated_fixture = copy.deepcopy(FIXTURE)
    mutation = control["mutation"]

    if "bash_snippet" in mutation:
        guide = f"{guide}\n```bash\n{mutation['bash_snippet']}\n```\n"
    elif "drop_state" in mutation:
        drop_state = mutation["drop_state"]
        mutated_fixture["checked_screenshots"] = [
            shot
            for shot in mutated_fixture["checked_screenshots"]
            if shot["state"] != drop_state
        ]
    else:
        target_id = mutation["target_screenshot_id"]
        matched = False
        for shot in mutated_fixture["checked_screenshots"]:
            if shot["screenshot_id"] == target_id:
                shot.update(mutation["patch"])
                matched = True
        assert matched, target_id

    with pytest.raises(QuickstartClaimValidationError) as exc_info:
        _validate_quickstart_claims(guide, mutated_fixture)
    assert exc_info.value.code == control["expected_error_code"]
