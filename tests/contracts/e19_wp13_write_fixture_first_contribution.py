"""Executable verifier for fixture-first contribution workflow (UAD-E19-WP13-T01 / #1422).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table and JSON block extraction and doc-to-fixture parity
    for CONTRIBUTING.md against tests/fixtures/docs/e19-wp13-t01/contribution-workflow.json.
  - Markdown link and repo-relative path linting (no broken links, no escapes
    outside repo root, no local home paths).
  - Pinned SHA-256 verification for upstream policy and schema inputs.
  - ST01 change checklist validation ensuring source_provenance,
    optional_native_checks, hosted_ci_status, independent_review_status, and
    publication_permission remain separate fields and fail closed on implied
    approval, implied native acceptance, implied hosted CI pass, unrecorded skips,
    mutable pins, publication bypass, sensitive leaks, or architecture violations.
  - Disposable checkout walkthrough runner executing offline checks and
    scripts/test-all against a synthetic disposable workspace.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

SHA_40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

REQUIRED_SEPARATE_FIELDS = (
    "issue_and_scope",
    "tested_commit_sha",
    "source_provenance",
    "local_checks_runs_vs_skips",
    "optional_native_checks",
    "hosted_ci_status",
    "independent_review_status",
    "publication_permission",
    "synthetic_data_and_privacy_attestation",
)

PROTECTED_WORKFLOW_PATHS = (
    ".github/workflows/validate.yml",
    ".github/workflows/verify-planning.yml",
    "dev/compose.yaml",
    "dev/README.md",
)

FORBIDDEN_UNIT_OR_SERIAL_KEYS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "physical_serial",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "installation_id",
        "raw_payload",
    }
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\\\?Users\\\\?([A-Za-z0-9._-]+)\\\\?)"
)

SAFE_PLACEHOLDER_USERS = frozenset(
    {"example", "example-alice", "example-bob", "synthetic", "user", "placeholder", "test", "sample"}
)

AI_TRAILER_RE = re.compile(
    r"(?im)^\s*(?:co[- ]authored[- ]by|coauthored[- ]by|generated[- ]by|"
    r"generated[- ]with|ai[- ]generated[- ]by)\s*:"
)

SECRET_MATERIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)


def _extract_marked_block(markdown_text: str, marker: str) -> str:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    if markdown_text.count(begin) != 1 or markdown_text.count(end) != 1:
        raise ValueError(f"Expected exactly one BEGIN/END block for '{marker}'")
    return markdown_text.split(begin, 1)[1].split(end, 1)[0].strip()


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of normalized row dicts."""
    block = _extract_marked_block(markdown_text, marker)
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError(f"Markdown table '{marker}' must have header, separator, and data rows")

    def split_row(row_line: str) -> list[str]:
        cells = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = split_row(data_line)
        if len(values) != len(headers):
            raise ValueError(f"Row width mismatch in '{marker}': expected {len(headers)}, got {len(values)}")
        rows.append(dict(zip(headers, values)))
    return rows


def parse_json_block(markdown_text: str, marker: str) -> dict[str, Any]:
    """Extract a JSON object from a marker-delimited fenced json code block."""
    block = _extract_marked_block(markdown_text, marker)
    match = re.search(r"```json\s*(.*?)\s*```", block, flags=re.DOTALL)
    if match is None:
        raise ValueError(f"Missing fenced json block inside '{marker}'")
    parsed = json.loads(match.group(1))
    if not isinstance(parsed, dict):
        raise ValueError(f"JSON block '{marker}' must decode to an object")
    return parsed


def _strip_md(text: str) -> str:
    """Strip inline backticks and markdown link syntax to compare plain cell values."""
    unlinked = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return unlinked.replace("`", "").strip()


def verify_markdown_links(markdown_text: str, doc_path: Path, repo_root: Path) -> list[str]:
    """Lint all relative markdown links and repo-relative path references inside markdown_text."""
    violations: list[str] = []
    root_resolved = repo_root.resolve()
    doc_dir = doc_path.resolve().parent

    links = [
        match.group(1).strip()
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", markdown_text)
        if not match.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    if not links:
        violations.append("no_relative_links_found")
        return violations

    for target in links:
        target_no_frag = target.split("#", 1)[0]
        if not target_no_frag:
            continue
        candidate_doc = (doc_dir / target_no_frag).resolve()
        candidate_root = (root_resolved / target_no_frag).resolve()
        resolved = candidate_doc if candidate_doc.exists() else candidate_root
        if not resolved.exists():
            violations.append(f"broken_relative_link:{target}")
            continue
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            violations.append(f"link_escapes_repo_root:{target}")

    for match in LOCAL_HOME_PATH_RE.finditer(markdown_text):
        user_part = next((grp for grp in match.groups() if grp), "").lower()
        if user_part not in SAFE_PLACEHOLDER_USERS:
            violations.append(f"local_home_path_exposed:{match.group(0)}")

    return violations


def verify_pinned_inputs(repo_root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify SHA-256 digests of all pinned_inputs in fixture against repo_root files."""
    violations: list[str] = []
    pinned = fixture.get("pinned_inputs")
    if not isinstance(pinned, list) or not pinned:
        return ["missing_pinned_inputs"]
    for entry in pinned:
        rel_path = str(entry.get("path", ""))
        expected = str(entry.get("sha256", ""))
        target = repo_root / rel_path
        if not target.is_file():
            violations.append(f"pinned_input_missing:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            violations.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return violations


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify marker-delimited tables and synthetic JSON example in CONTRIBUTING.md match fixture."""
    violations: list[str] = []

    table_specs = (
        ("scoped-branch-rules", "scoped_branch_rules", "Rule ID", "rule_id"),
        ("local-checks-matrix", "local_checks_matrix", "Check ID", "check_id"),
        ("review-and-protection-boundaries", "review_and_protection_boundaries", "Boundary ID", "boundary_id"),
        ("change-checklist-fields", "change_checklist_fields", "Field", "field"),
        ("checklist-rejection-rules", "checklist_rejection_rules", "Rejection Code", "code"),
    )
    for marker, key, doc_col, fix_key in table_specs:
        try:
            rows = parse_markdown_table(markdown_text, marker)
        except ValueError as exc:
            violations.append(f"table_parse_error:{marker}:{exc}")
            continue
        expected_rows = fixture.get(key, [])
        doc_ids = [_strip_md(r.get(doc_col, "")) for r in rows]
        fix_ids = [str(item.get(fix_key, "")) for item in expected_rows]
        if doc_ids != fix_ids:
            violations.append(f"table_parity_mismatch:{marker}:{doc_ids}!={fix_ids}")

    # Verify detailed row fields for local_checks_matrix and change_checklist_fields
    try:
        local_rows = { _strip_md(r["Check ID"]): r for r in parse_markdown_table(markdown_text, "local-checks-matrix") }
        for item in fixture.get("local_checks_matrix", []):
            row = local_rows.get(item["check_id"])
            if row is None:
                continue
            if _strip_md(row["Command"]) != item["command"]:
                violations.append(f"command_mismatch:{item['check_id']}")
            if _strip_md(row["Required Offline"]).lower() != str(item["required_offline"]).lower():
                violations.append(f"required_offline_mismatch:{item['check_id']}")
            if _strip_md(row["Unrun Disposition"]) != item["unrun_disposition"]:
                violations.append(f"unrun_disposition_mismatch:{item['check_id']}")
    except (ValueError, KeyError) as exc:
        violations.append(f"local_checks_detail_error:{exc}")

    try:
        doc_example = parse_json_block(markdown_text, "synthetic-checklist-example")
    except (ValueError, json.JSONDecodeError) as exc:
        violations.append(f"synthetic_checklist_example_error:{exc}")
    else:
        if doc_example != fixture.get("synthetic_checklist_example"):
            violations.append("synthetic_checklist_example_mismatch")

    return violations


def _scan_sensitive_text(obj: Any, violations: list[str]) -> None:
    """Scan nested JSON structures for secrets, real-data flags, AI trailers, or local paths."""
    serialized = json.dumps(obj, sort_keys=True)
    for pattern in SECRET_MATERIAL_PATTERNS:
        if pattern.search(serialized):
            violations.append("sensitive_or_local_path_leak:secret_pattern")
            break
    for match in LOCAL_HOME_PATH_RE.finditer(serialized):
        user_part = next((grp for grp in match.groups() if grp), "").lower()
        if user_part not in SAFE_PLACEHOLDER_USERS:
            violations.append(f"sensitive_or_local_path_leak:local_home_path:{match.group(0)}")
            break
    if AI_TRAILER_RE.search(serialized):
        violations.append("sensitive_or_local_path_leak:ai_trailer")


def _scan_forbidden_keys(obj: Any, path: str = "") -> str | None:
    """Detect unit/serial keys if placed inside catalog-scoped payloads."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_lower = str(key).lower()
            if key_lower in FORBIDDEN_UNIT_OR_SERIAL_KEYS or "serial" in key_lower:
                return f"{path}.{key}" if path else str(key)
            nested = _scan_forbidden_keys(val, f"{path}.{key}" if path else str(key))
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            nested = _scan_forbidden_keys(item, f"{path}[{idx}]")
            if nested is not None:
                return nested
    return None


def validate_change_checklist(
    checklist: dict[str, Any],
    *,
    actual_head_sha: str | None = None,
) -> list[str]:
    """Fail-closed validator enforcing T01 and ST01 contribution checklist invariants."""
    violations: list[str] = []
    if not isinstance(checklist, dict) or not checklist:
        return ["missing_separate_checklist_field:empty_checklist"]

    for field in REQUIRED_SEPARATE_FIELDS:
        val = checklist.get(field)
        if val is None or (isinstance(val, dict) and not val) or (isinstance(val, str) and not val.strip()):
            violations.append(f"missing_separate_checklist_field:{field}")
    if violations:
        return violations

    # 1. Exact source commit pin
    tested_sha = str(checklist.get("tested_commit_sha", ""))
    if not SHA_40_RE.fullmatch(tested_sha):
        violations.append(f"mutable_source_provenance_pin:tested_commit_sha:{tested_sha}")
    elif actual_head_sha is not None and tested_sha != actual_head_sha.lower():
        violations.append(f"tested_commit_sha_mismatch:{tested_sha}!={actual_head_sha.lower()}")

    # 2. Scope & protected workflow boundaries
    scope = checklist["issue_and_scope"]
    if scope.get("single_writer_confirmed") is not True:
        violations.append("missing_single_writer_confirmation")
    changed_paths = scope.get("changed_paths", [])
    if not isinstance(changed_paths, list) or not changed_paths:
        violations.append("missing_changed_paths")
    else:
        for path in changed_paths:
            if path in PROTECTED_WORKFLOW_PATHS or str(path).startswith("db/"):
                violations.append(f"protected_path_modified:{path}")

    # 3. Source provenance (separate field)
    prov = checklist["source_provenance"]
    src_sha = str(prov.get("source_commit_sha", ""))
    if not SHA_40_RE.fullmatch(src_sha):
        violations.append(f"mutable_source_provenance_pin:source_commit_sha:{src_sha}")
    for pin in prov.get("pinned_inputs", []):
        if not SHA256_PREFIX_RE.fullmatch(str(pin.get("sha256", ""))):
            violations.append(f"mutable_source_provenance_pin:pinned_input:{pin.get('path')}")
    if prov.get("rights") not in {"synthetic", "cleared"}:
        violations.append(f"invalid_source_rights:{prov.get('rights')}")
    if prov.get("source_bytes_published") is not False:
        violations.append("source_bytes_published_forbidden")
    if prov.get("lineage_preserved_in") != "user_data":
        violations.append(f"architecture_boundary_violation:lineage_store:{prov.get('lineage_preserved_in')}")

    # 4. Runs vs skips (no silent/promoted skips)
    checks = checklist["local_checks_runs_vs_skips"]
    executed = checks.get("executed", [])
    skipped = checks.get("skipped", [])
    if not isinstance(executed, list) or not executed:
        violations.append("unrecorded_or_promoted_skip:no_executed_checks")
    else:
        for item in executed:
            if item.get("disposition") != "observed_pass" or item.get("exit_code") != 0:
                violations.append(f"unrecorded_or_promoted_skip:invalid_executed:{item.get('check_id')}")
    if isinstance(skipped, list):
        for item in skipped:
            disp = item.get("disposition")
            if disp not in {"not_run", "skipped_unsupported", "not_supported"}:
                violations.append(f"unrecorded_or_promoted_skip:invalid_skip_disposition:{disp}")
            if not str(item.get("reason", "")).strip() or not str(item.get("next_action", "")).strip():
                violations.append(f"unrecorded_or_promoted_skip:missing_reason_or_next_action:{item.get('check_id')}")
    if checks.get("passed_count") != (len(executed) if isinstance(executed, list) else -1):
        violations.append("unrecorded_or_promoted_skip:passed_count_mismatch")
    if checks.get("skipped_count") != (len(skipped) if isinstance(skipped, list) else -1):
        violations.append("unrecorded_or_promoted_skip:skipped_count_mismatch")

    # 5. Optional native checks (separate field; never imply native acceptance)
    native = checklist["optional_native_checks"]
    if native.get("native_acceptance_implied") is True:
        violations.append("implied_native_acceptance_rejected:native_acceptance_implied")
    if native.get("status") == "observed_pass_f3" and native.get("environment") != "approved-native-host":
        violations.append("implied_native_acceptance_rejected:non_native_environment")
    if native.get("status") in {"not_run", "not_supported"}:
        if not str(native.get("reason", "")).strip() or not str(native.get("next_action", "")).strip():
            violations.append("unrecorded_or_promoted_skip:optional_native_checks_missing_reason")

    # 6. Hosted CI status (separate field; never imply hosted pass)
    hosted = checklist["hosted_ci_status"]
    if hosted.get("hosted_pass_implied") is True:
        violations.append("implied_hosted_pass_rejected:hosted_pass_implied")
    if hosted.get("status") == "observed_pass_hosted":
        run_ref = str(hosted.get("run_ref") or "")
        if not run_ref.startswith("https://") or hosted.get("verified_commit_sha") != tested_sha:
            violations.append("implied_hosted_pass_rejected:missing_run_ref_or_sha")

    # 7. Independent review status (never imply approval or self-approve)
    review = checklist["independent_review_status"]
    author_id = str(review.get("author_id", "")).strip()
    reviewer_id = review.get("reviewer_id")
    if review.get("ai_attribution_trailers_present") is True:
        violations.append("sensitive_or_local_path_leak:ai_attribution_trailer_flagged")
    if review.get("approval_implied") is True:
        violations.append("implied_approval_rejected:approval_implied")
    if reviewer_id is not None and str(reviewer_id).strip() == author_id:
        violations.append("implied_approval_rejected:self_approval")
    if review.get("review_state") == "approved":
        if not reviewer_id or review.get("advisory_checks_only") is True:
            violations.append("implied_approval_rejected:advisory_or_missing_human_reviewer")

    # 8. Publication permission (separate field; fail closed for contributor PRs)
    pub = checklist["publication_permission"]
    if pub.get("publish_allowed") is True or pub.get("operational_approval_granted") is True:
        if pub.get("six_a_gates_satisfied") is not True:
            violations.append("publication_permission_bypass:publish_without_6a_gates")
        else:
            violations.append("publication_permission_bypass:contributor_pr_cannot_publish")

    # 9. Synthetic data, privacy, and three-collection attestation
    att = checklist["synthetic_data_and_privacy_attestation"]
    if checklist.get("synthetic_only") is not True or att.get("no_real_user_or_device_data") is not True:
        violations.append("sensitive_or_local_path_leak:real_data_not_excluded")
    if att.get("no_secrets_or_local_paths") is not True:
        violations.append("sensitive_or_local_path_leak:secret_or_path_attestation_false")
    if att.get("passive_discovery_only") is not True or att.get("compute_opt_in") is not False:
        violations.append("architecture_boundary_violation:compute_opt_in_must_be_false")
    if att.get("catalog_unit_keys_present") is not False:
        violations.append("architecture_boundary_violation:catalog_unit_keys_present")
    catalog_sample = checklist.get("catalog_payload_sample")
    if catalog_sample is not None:
        bad_key = _scan_forbidden_keys(catalog_sample)
        if bad_key is not None:
            violations.append(f"architecture_boundary_violation:forbidden_catalog_key:{bad_key}")

    _scan_sensitive_text(checklist, violations)
    return violations


def run_disposable_checkout_walkthrough(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Execute a real offline first-contribution walkthrough in a disposable checkout."""
    unit_dir = work_dir / "tests" / "unit"
    unit_dir.mkdir(parents=True, exist_ok=True)
    (unit_dir / "test_synthetic_contribution.py").write_text(
        "def test_synthetic_fixture_first_check() -> None:\n"
        "    assert {'collection': 'user_data', 'compute_opt_in': False}['compute_opt_in'] is False\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "init", "-q"], cwd=str(work_dir), check=True)
    subprocess.run(["git", "config", "user.name", "example-contributor"], cwd=str(work_dir), check=True)
    subprocess.run(["git", "config", "user.email", "example@example.invalid"], cwd=str(work_dir), check=True)
    subprocess.run(["git", "add", "tests/unit/test_synthetic_contribution.py"], cwd=str(work_dir), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "Add synthetic first contribution check"], cwd=str(work_dir), check=True)

    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    diff_check = subprocess.run(
        ["git", "diff", "--check"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        check=False,
    )

    validate_proc = subprocess.run(
        [sys.executable, "-B", str(repo_root / "scripts" / "validation" / "validate_artifacts.py")],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )

    junit_path = work_dir / "walkthrough-junit.xml"
    reconcile_path = work_dir / "walkthrough-reconcile.json"
    env = os.environ.copy()
    env.pop("UAD_TEST_PG_CONTAINER", None)
    env.pop("UAD_TEST_PG_DSN", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    test_all_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(repo_root / "scripts" / "test-all"),
            "--work-dir",
            str(work_dir),
            "--suite",
            "unit",
            "--with-postgres",
            "--platform",
            "linux",
            "--junit-xml",
            str(junit_path),
            "--reconcile-json",
            str(reconcile_path),
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    machine_result: dict[str, Any] = {}
    for line in test_all_proc.stdout.splitlines():
        if line.startswith("TEST_ALL_RESULT "):
            machine_result = json.loads(line[len("TEST_ALL_RESULT "):])
            break

    return {
        "head_sha": head_sha,
        "diff_check_exit": diff_check.returncode,
        "validate_artifacts_exit": validate_proc.returncode,
        "validate_artifacts_stdout": validate_proc.stdout.strip(),
        "test_all_exit": test_all_proc.returncode,
        "test_all_result": machine_result,
        "reconcile_json": json.loads(reconcile_path.read_text(encoding="utf-8")) if reconcile_path.is_file() else {},
    }
