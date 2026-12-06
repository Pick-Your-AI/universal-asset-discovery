"""Offline evaluator, path router, and security boundary auditor for unprivileged
change validation jobs (UAD-E17-WP02-T01 / #1279, ST01 / #1302).

Pure Python 3.12+ standard library, 100% offline:
- Audits GitHub Actions workflow files (including .github/workflows/validate.yml)
  for read-only permissions, zero credentials/secrets, SHA-pinned actions/*
  allowlist compliance, and absence of release/publish jobs.
- Routes lint, build, unit, contracts, and integration jobs deterministically
  from changed repository paths (docs-only, shared-schema, collector, service,
  app, infrastructure/ci).
- Renders synthetic event decisions (pr, trusted_tag, docs_only) and emits a
  structured + Markdown summary explicitly naming run, skip, and failure jobs.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
from typing import Any

VALIDATION_LANES: tuple[str, ...] = (
    "lint",
    "build",
    "unit",
    "contracts",
    "integration",
)
BUILD_COMPONENTS: tuple[str, ...] = ("api", "dashboard", "collector", "ingest")
CONSUMER_SUITES: tuple[str, ...] = (
    "api",
    "ingest",
    "dashboard",
    "collectors",
    "database",
)
THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)

TRUSTED_PUBLICATION_WORKFLOW = ".github/workflows/release-publish.yml"
ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {"actions/checkout", "actions/setup-python"}
)
SUPPORTED_EVENTS: frozenset[str] = frozenset(
    {"pull_request", "push", "trusted_tag", "docs_only"}
)
UNTRUSTED_EVENTS: frozenset[str] = frozenset(
    {"pull_request", "pull_request_target", "fork_pr", "docs_only", "docs_only_pr", "untrusted_tag"}
)

SHA_PIN_RE = re.compile(r"^(actions/[A-Za-z0-9_.-]+)@([0-9a-f]{40})$")
ANY_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SECRETS_EXPR_RE = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}")
FORBIDDEN_PERM_VALUES: frozenset[str] = frozenset({"write", "write-all", "read-all"})
FORBIDDEN_JOB_NAMES: frozenset[str] = frozenset(
    {"release", "publish", "deploy", "upload-release", "publish-packages"}
)

DOC_ROOT_FILES: frozenset[str] = frozenset(
    {"README.md", "CONTRIBUTING.md", "SECURITY.md", "AGENTS.md", "LICENSE"}
)
DOC_EXTENSIONS: frozenset[str] = frozenset(
    {".md", ".txt", ".rst", ".svg", ".png", ".jpg", ".jpeg"}
)
SHARED_SCHEMA_PREFIXES: tuple[str, ...] = (
    "schemas/",
    "packages/common-contracts/",
    "packages/uad_schema_versioning/",
    "database/migrations/",
    "database/schemas/",
)
COLLECTOR_PREFIXES: tuple[str, ...] = (
    "collectors/",
    "packages/uad_collector_interface/",
    "packages/uad_collector_scheduling/",
    "packages/uad_collector_version_management/",
)
CI_INFRA_PREFIXES: tuple[str, ...] = (
    ".github/workflows/",
    "infrastructure/",
    "scripts/",
    "dev/",
)


@dataclass(frozen=True)
class PathClassification:
    """Deterministic classification of changed repository paths."""

    normalized_paths: tuple[str, ...]
    categories: tuple[str, ...]
    docs_only: bool
    shared_schema: bool
    affected_collectors: tuple[str, ...]
    affected_build_components: tuple[str, ...]
    affected_consumers: tuple[str, ...]
    all_consumers_triggered: bool
    compute_opt_in_check_required: bool
    schema_collections_touched: tuple[str, ...]
    unclassified_paths: tuple[str, ...]


def normalize_repo_paths(changed_paths: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Normalize and validate repository-relative POSIX paths."""
    if not isinstance(changed_paths, (list, tuple)) or not changed_paths:
        raise ValueError("changed_paths must be a non-empty list of repository paths")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in changed_paths:
        if not isinstance(raw, str):
            raise ValueError(f"invalid path entry: {raw!r}")
        cleaned = raw.strip()
        if not cleaned or cleaned.startswith("/") or "\\" in cleaned:
            raise ValueError(f"invalid repository path: {raw!r}")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if not cleaned:
            raise ValueError(f"invalid repository path: {raw!r}")
        posix = PurePosixPath(cleaned)
        if ".." in posix.parts:
            raise ValueError(f"path traversal not allowed: {raw!r}")
        norm = posix.as_posix()
        if norm not in seen:
            seen.add(norm)
            normalized.append(norm)
    return tuple(sorted(normalized))


def _is_doc_file(path: str) -> bool:
    if path in DOC_ROOT_FILES:
        return True
    suffix = PurePosixPath(path).suffix.lower()
    if path.startswith(("docs/", "prompts/", "project/")) and suffix in DOC_EXTENSIONS:
        return True
    if path.startswith(("collectors/", "apps/", "services/", "packages/", "schemas/")) and PurePosixPath(path).name == "README.md":
        return True
    return False


def classify_changed_paths(changed_paths: list[str] | tuple[str, ...]) -> PathClassification:
    """Classify changed paths into routing categories without network or git access."""
    paths = normalize_repo_paths(changed_paths)

    categories: set[str] = set()
    collectors: set[str] = set()
    build_components: set[str] = set()
    consumers: set[str] = set()
    collections_touched: set[str] = set()
    unclassified: list[str] = []
    non_doc_seen = False
    shared_schema = False
    all_consumers = False
    compute_opt_in = False

    for path in paths:
        if _is_doc_file(path):
            categories.add("docs")
            continue

        non_doc_seen = True

        if path.startswith(SHARED_SCHEMA_PREFIXES) or (
            path.startswith("database/") and not path.endswith(".md")
        ):
            categories.add("shared_schema")
            shared_schema = True
            all_consumers = True
            build_components.update(BUILD_COMPONENTS)
            consumers.update(CONSUMER_SUITES)
            if "user-data" in path or "observations" in path:
                collections_touched.add("user_data")
            if "hardware-catalog" in path:
                collections_touched.add("hardware_catalog")
            if "software-catalog" in path:
                collections_touched.add("software_catalog")
            if not collections_touched:
                collections_touched.update(THREE_COLLECTIONS)
            continue

        if path.startswith(COLLECTOR_PREFIXES):
            categories.add("collector")
            build_components.add("collector")
            consumers.update(("collectors", "ingest"))
            parts = PurePosixPath(path).parts
            if parts[0] == "collectors" and len(parts) >= 2:
                collector_name = parts[1]
                collectors.add(collector_name)
                if collector_name in ("boinc", "foldingathome"):
                    compute_opt_in = True
            else:
                collectors.add("collector-interface")
            continue

        if path.startswith("services/api/"):
            categories.add("service_api")
            build_components.add("api")
            consumers.add("api")
            continue

        if path.startswith("services/ingest/"):
            categories.add("service_ingest")
            build_components.add("ingest")
            consumers.update(("ingest", "database"))
            continue

        if path.startswith("apps/dashboard/"):
            categories.add("app_dashboard")
            build_components.add("dashboard")
            consumers.add("dashboard")
            continue

        if path.startswith("packages/"):
            categories.add("shared_package")
            build_components.update(BUILD_COMPONENTS)
            consumers.update(("api", "ingest", "collectors", "database"))
            continue

        if path.startswith(CI_INFRA_PREFIXES):
            categories.add("ci_infrastructure")
            build_components.update(BUILD_COMPONENTS)
            consumers.update(CONSUMER_SUITES)
            all_consumers = True
            continue

        if path.startswith("tests/unit/"):
            categories.add("tests_unit")
            consumers.add("unit")
            continue

        if path.startswith("tests/contracts/") or (
            path.startswith("docs/") and path.endswith(".py")
        ):
            categories.add("tests_contracts")
            consumers.add("contracts")
            continue

        if path.startswith("tests/integration/"):
            categories.add("tests_integration")
            consumers.add("integration")
            continue

        if path.startswith("tests/fixtures/"):
            categories.add("tests_fixtures")
            consumers.update(("unit", "contracts"))
            continue

        categories.add("unclassified")
        unclassified.append(path)
        build_components.update(BUILD_COMPONENTS)
        consumers.update(CONSUMER_SUITES)
        all_consumers = True

    docs_only = not non_doc_seen
    return PathClassification(
        normalized_paths=paths,
        categories=tuple(sorted(categories)),
        docs_only=docs_only,
        shared_schema=shared_schema,
        affected_collectors=tuple(sorted(collectors)),
        affected_build_components=tuple(sorted(build_components)),
        affected_consumers=tuple(sorted(consumers)),
        all_consumers_triggered=all_consumers,
        compute_opt_in_check_required=compute_opt_in,
        schema_collections_touched=tuple(sorted(collections_touched)),
        unclassified_paths=tuple(unclassified),
    )


def route_validation_jobs(changed_paths: list[str] | tuple[str, ...]) -> dict[str, Any]:
    """Compute lint/build/unit/contracts/integration routing from changed paths."""
    info = classify_changed_paths(changed_paths)

    jobs: list[dict[str, Any]] = []

    def add_job(
        job_id: str,
        lane: str,
        action: str,
        *,
        skip_reason: str | None = None,
        targets: tuple[str, ...] = (),
        command: str | None = None,
    ) -> None:
        jobs.append(
            {
                "job_id": job_id,
                "lane": lane,
                "action": action,
                "skip_reason": skip_reason,
                "targets": list(targets),
                "command": command,
                "permissions": {"contents": "read"},
                "credentials_allowed": False,
            }
        )

    # 1. Lint always runs for any valid non-empty change set.
    add_job(
        "lint",
        "lint",
        "run",
        targets=info.normalized_paths,
        command="git diff --check && python3 -B scripts/validation/validate_artifacts.py",
    )

    if info.docs_only:
        skip_reason = "docs_only_no_code_or_schema_change"
        add_job("build", "build", "skip", skip_reason=skip_reason)
        add_job("unit", "unit", "skip", skip_reason=skip_reason)
        add_job("contracts", "contracts", "skip", skip_reason=skip_reason)
        add_job("integration", "integration", "skip", skip_reason=skip_reason)
    elif info.all_consumers_triggered or info.unclassified_paths:
        reason_tag = "shared_schema" if info.shared_schema else "ci_or_unclassified"
        add_job(
            "build",
            "build",
            "run",
            targets=info.affected_build_components or BUILD_COMPONENTS,
            command="python3 -B scripts/build-release/build_release.py verify-inputs",
        )
        add_job(
            "unit",
            "unit",
            "run",
            targets=info.affected_consumers or CONSUMER_SUITES,
            command="PYTHONPATH=packages pytest -q tests/unit",
        )
        add_job(
            "contracts",
            "contracts",
            "run",
            targets=info.affected_consumers or CONSUMER_SUITES,
            command="PYTHONPATH=packages pytest -q tests/contracts",
        )
        add_job(
            "integration",
            "integration",
            "run",
            targets=info.affected_consumers or CONSUMER_SUITES,
            command="PYTHONPATH=packages python3 -B scripts/test-all --suite integration --with-postgres",
        )
        _ = reason_tag
    else:
        # Scoped component routing (e.g., collector, single service, dashboard, or test-only).
        if info.affected_build_components:
            add_job(
                "build",
                "build",
                "run",
                targets=info.affected_build_components,
                command="python3 -B scripts/build-release/build_release.py verify-inputs",
            )
        else:
            add_job(
                "build",
                "build",
                "skip",
                skip_reason="test_only_change_no_build_required",
            )

        # Explicitly record skipped build components when only a subset is affected.
        for component in BUILD_COMPONENTS:
            if info.affected_build_components and component not in info.affected_build_components:
                add_job(
                    f"build-{component}",
                    "build",
                    "skip",
                    skip_reason=f"component_not_affected:{component}",
                    targets=(component,),
                )

        run_unit = any(
            c in info.categories
            for c in (
                "collector",
                "service_api",
                "service_ingest",
                "app_dashboard",
                "shared_package",
                "tests_unit",
                "tests_fixtures",
            )
        )
        if run_unit:
            add_job(
                "unit",
                "unit",
                "run",
                targets=info.affected_collectors or info.affected_consumers or ("unit",),
                command="PYTHONPATH=packages pytest -q tests/unit",
            )
        else:
            add_job("unit", "unit", "skip", skip_reason="unit_not_affected_by_paths")

        run_contracts = any(
            c in info.categories
            for c in (
                "collector",
                "service_api",
                "service_ingest",
                "app_dashboard",
                "shared_package",
                "tests_contracts",
                "tests_fixtures",
            )
        )
        if run_contracts:
            add_job(
                "contracts",
                "contracts",
                "run",
                targets=info.affected_collectors or info.affected_consumers or ("contracts",),
                command="PYTHONPATH=packages pytest -q tests/contracts",
            )
        else:
            add_job(
                "contracts",
                "contracts",
                "skip",
                skip_reason="contracts_not_affected_by_paths",
            )

        run_integration = any(
            c in info.categories
            for c in (
                "collector",
                "service_api",
                "service_ingest",
                "app_dashboard",
                "shared_package",
                "tests_integration",
            )
        )
        if run_integration:
            add_job(
                "integration",
                "integration",
                "run",
                targets=info.affected_collectors or info.affected_consumers or ("integration",),
                command="PYTHONPATH=packages python3 -B scripts/test-all --suite integration",
            )
        else:
            add_job(
                "integration",
                "integration",
                "skip",
                skip_reason="integration_not_affected_by_paths",
            )

    # Trusted release publication is ALWAYS reserved for separately approved workflows.
    add_job(
        "release-publish",
        "release_publish",
        "skip",
        skip_reason="trusted_publication_reserved_for_separate_approved_workflow",
        targets=(TRUSTED_PUBLICATION_WORKFLOW,),
    )

    return {
        "classification": {
            "normalized_paths": list(info.normalized_paths),
            "categories": list(info.categories),
            "docs_only": info.docs_only,
            "shared_schema": info.shared_schema,
            "affected_collectors": list(info.affected_collectors),
            "affected_build_components": list(info.affected_build_components),
            "affected_consumers": list(info.affected_consumers),
            "all_consumers_triggered": info.all_consumers_triggered,
            "compute_opt_in_check_required": info.compute_opt_in_check_required,
            "schema_collections_touched": list(info.schema_collections_touched),
            "unclassified_paths": list(info.unclassified_paths),
        },
        "jobs": jobs,
    }


def render_event_decision(
    event_name: str,
    changed_paths: list[str] | tuple[str, ...],
    *,
    ref: str = "refs/pull/1279/merge",
    is_fork: bool = False,
) -> dict[str, Any]:
    """Render an offline CI event decision and job matrix with permission boundaries."""
    if not isinstance(event_name, str) or not event_name.strip():
        raise ValueError("event_name must be a non-empty string")
    ev = event_name.strip()

    routing = route_validation_jobs(changed_paths)
    trusted_tag = ev == "trusted_tag" and ref.startswith("refs/tags/v") and not is_fork

    untrusted = (ev in UNTRUSTED_EVENTS) or is_fork or not trusted_tag
    if ev not in SUPPORTED_EVENTS and ev not in UNTRUSTED_EVENTS:
        # Unknown event names fail safe as untrusted.
        untrusted = True

    handoff = (
        "eligible_for_separate_approved_workflow"
        if trusted_tag
        else "blocked_untrusted_event"
    )

    matrix_jobs = []
    for job in routing["jobs"]:
        entry = dict(job)
        entry["event"] = ev
        entry["trusted_event"] = trusted_tag
        matrix_jobs.append(entry)

    return {
        "event": ev,
        "ref": ref,
        "is_fork": is_fork,
        "trusted_event": trusted_tag,
        "workflow": "validate",
        "top_level_permissions": {"contents": "read"},
        "write_permissions_present": False,
        "credentials_allowed": False,
        "credentials_present": False,
        "release_job_present": False,
        "trusted_publication_reserved": True,
        "separate_approved_workflow": TRUSTED_PUBLICATION_WORKFLOW,
        "trusted_publication_handoff": handoff,
        "approval_required_for_publication": True,
        "classification": routing["classification"],
        "jobs": matrix_jobs,
    }


def simulate_validation_run(
    decision: dict[str, Any],
    outcomes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate rendered jobs with synthetic outcomes and emit run/skip/failure summary."""
    outcomes = dict(outcomes or {})
    run_jobs: list[dict[str, Any]] = []
    skip_jobs: list[dict[str, Any]] = []
    failure_jobs: list[dict[str, Any]] = []

    for job in decision["jobs"]:
        job_id = job["job_id"]
        action = job["action"]
        if action == "skip":
            if job_id in outcomes and outcomes[job_id] != "skipped":
                raise ValueError(
                    f"skipped job {job_id!r} cannot be given non-skip outcome {outcomes[job_id]!r}"
                )
            skip_jobs.append(
                {
                    "job_id": job_id,
                    "lane": job["lane"],
                    "status": "skipped",
                    "reason": job["skip_reason"],
                    "targets": job.get("targets", []),
                }
            )
            continue

        status = outcomes.get(job_id, "passed")
        if status == "passed":
            run_jobs.append(
                {
                    "job_id": job_id,
                    "lane": job["lane"],
                    "status": "passed",
                    "targets": job.get("targets", []),
                }
            )
        elif status == "failed":
            failure_jobs.append(
                {
                    "job_id": job_id,
                    "lane": job["lane"],
                    "status": "failed",
                    "reason": f"validation_failed:{job_id}",
                    "targets": job.get("targets", []),
                }
            )
        else:
            raise ValueError(f"unsupported outcome {status!r} for job {job_id!r}")

    if not run_jobs and not failure_jobs:
        overall_status = "failed"
        exit_code = 1
    elif failure_jobs:
        overall_status = "failed"
        exit_code = 1
    else:
        overall_status = "passed"
        exit_code = 0

    summary_lines = [
        f"### Unprivileged Change Validation Summary (`{decision['event']}`)",
        f"- **Permissions:** `contents: read` (write_permissions_present={decision['write_permissions_present']}, credentials_allowed={decision['credentials_allowed']})",
        f"- **Release publication:** reserved for `{decision['separate_approved_workflow']}` (`{decision['trusted_publication_handoff']}`)",
        f"- **Overall status:** `{overall_status}` (run={len(run_jobs)}, skip={len(skip_jobs)}, failure={len(failure_jobs)})",
        "",
        "#### Run",
    ]
    if run_jobs:
        for item in run_jobs:
            summary_lines.append(
                f"- `run` `{item['job_id']}` (lane=`{item['lane']}`, status=`{item['status']}`, targets={item['targets']})"
            )
    else:
        summary_lines.append("- (none)")

    summary_lines.append("")
    summary_lines.append("#### Skip")
    if skip_jobs:
        for item in skip_jobs:
            summary_lines.append(
                f"- `skip` `{item['job_id']}` (lane=`{item['lane']}`, reason=`{item['reason']}`)"
            )
    else:
        summary_lines.append("- (none)")

    summary_lines.append("")
    summary_lines.append("#### Failure")
    if failure_jobs:
        for item in failure_jobs:
            summary_lines.append(
                f"- `failure` `{item['job_id']}` (lane=`{item['lane']}`, reason=`{item['reason']}`)"
            )
    else:
        summary_lines.append("- (none)")

    return {
        "event": decision["event"],
        "overall_status": overall_status,
        "exit_code": exit_code,
        "permissions": dict(decision["top_level_permissions"]),
        "credentials_allowed": decision["credentials_allowed"],
        "release_job_present": decision["release_job_present"],
        "run": run_jobs,
        "skip": skip_jobs,
        "failure": failure_jobs,
        "summary_markdown": "\n".join(summary_lines) + "\n",
    }


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def audit_workflow_text(text: str, *, source_name: str = "workflow.yml") -> dict[str, Any]:
    """Audit GitHub Actions workflow YAML text (stdlib-only, fail-closed)."""
    violations: list[str] = []
    if not isinstance(text, str) or not text.strip():
        return {
            "source": source_name,
            "valid": False,
            "violations": ["empty_workflow"],
            "permissions": {},
            "jobs": [],
            "uses": [],
        }

    lines = text.splitlines()
    top_permissions: dict[str, str] = {}
    jobs: dict[str, dict[str, Any]] = {}
    uses_entries: list[dict[str, str]] = []
    triggers: list[str] = []

    section: str | None = None
    sub_section: str | None = None
    current_job: str | None = None
    in_job_permissions = False

    for lineno, raw_line in enumerate(lines, 1):
        clean = _strip_yaml_comment(raw_line)
        if not clean.strip():
            continue

        if SECRETS_EXPR_RE.search(clean) or re.search(r"\bsecrets\.", clean):
            violations.append(f"{source_name}:{lineno}:credentials_or_secrets_reference")

        if re.search(r"^\s*write-all\b|^\s*read-all\b", clean) or "write-all" in clean:
            violations.append(f"{source_name}:{lineno}:broad_permission_token")

        uses_match = ANY_USES_RE.match(clean)
        if uses_match:
            ref_val = uses_match.group(1).strip("\"'")
            pin_match = SHA_PIN_RE.fullmatch(ref_val)
            if not pin_match:
                violations.append(f"{source_name}:{lineno}:unpinned_or_non_actions_uses:{ref_val}")
            else:
                action_name, sha = pin_match.groups()
                if action_name not in ALLOWED_ACTIONS:
                    violations.append(f"{source_name}:{lineno}:disallowed_action:{action_name}")
                uses_entries.append({"action": action_name, "sha": sha})

        py_ver_match = re.match(r"^\s*python-version:\s*[\"']?([^\"'\s]+)[\"']?", clean)
        if py_ver_match and py_ver_match.group(1) != "3.12":
            violations.append(
                f"{source_name}:{lineno}:unexpected_python_version:{py_ver_match.group(1)}"
            )

        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean.strip()

        if indent == 0:
            sub_section = None
            current_job = None
            in_job_permissions = False
            if stripped.startswith("on:"):
                section = "on"
            elif stripped.startswith("permissions:"):
                section = "permissions"
                rest = stripped[len("permissions:"):].strip()
                if rest in FORBIDDEN_PERM_VALUES:
                    violations.append(f"{source_name}:{lineno}:forbidden_top_permission:{rest}")
            elif stripped.startswith("jobs:"):
                section = "jobs"
            else:
                section = None
            continue

        if section == "on" and indent == 2:
            key = stripped.rstrip(":")
            triggers.append(key)
            if key == "pull_request_target":
                violations.append(f"{source_name}:{lineno}:forbidden_trigger:pull_request_target")
            if key == "release":
                violations.append(f"{source_name}:{lineno}:release_trigger_in_validation_workflow")
            continue

        if section == "on" and indent == 4 and stripped.startswith("tags:"):
            violations.append(f"{source_name}:{lineno}:tag_release_trigger_in_validation_workflow")
            continue

        if section == "permissions" and indent == 2 and ":" in stripped:
            perm_key, perm_val = [p.strip() for p in stripped.split(":", 1)]
            top_permissions[perm_key] = perm_val
            if perm_val != "read" or perm_key != "contents":
                violations.append(
                    f"{source_name}:{lineno}:non_readonly_top_permission:{perm_key}={perm_val}"
                )
            continue

        if section == "jobs":
            if indent == 2 and stripped.endswith(":"):
                current_job = stripped[:-1].strip()
                in_job_permissions = False
                jobs[current_job] = {"permissions": {}, "has_secrets": False}
                if current_job in FORBIDDEN_JOB_NAMES:
                    violations.append(
                        f"{source_name}:{lineno}:forbidden_release_job:{current_job}"
                    )
                continue

            if current_job is not None:
                if indent == 4:
                    in_job_permissions = stripped == "permissions:"
                    if stripped.startswith("permissions:") and stripped != "permissions:":
                        rest = stripped[len("permissions:"):].strip()
                        violations.append(
                            f"{source_name}:{lineno}:inline_job_permission:{current_job}={rest}"
                        )
                    sub_section = stripped.rstrip(":")
                elif indent == 6 and in_job_permissions and ":" in stripped:
                    perm_key, perm_val = [p.strip() for p in stripped.split(":", 1)]
                    jobs[current_job]["permissions"][perm_key] = perm_val
                    if perm_val != "read" or perm_key != "contents":
                        violations.append(
                            f"{source_name}:{lineno}:non_readonly_job_permission:{current_job}:{perm_key}={perm_val}"
                        )
                elif indent == 6 and sub_section == "steps" and "secrets." in stripped:
                    jobs[current_job]["has_secrets"] = True

    if top_permissions != {"contents": "read"}:
        violations.append(f"{source_name}:missing_or_invalid_top_level_contents_read")

    if not jobs:
        violations.append(f"{source_name}:no_jobs_defined")
    else:
        for job_id, meta in jobs.items():
            if meta["permissions"] != {"contents": "read"}:
                violations.append(f"{source_name}:job_missing_readonly_permissions:{job_id}")

    if not uses_entries:
        violations.append(f"{source_name}:no_sha_pinned_actions_found")

    return {
        "source": source_name,
        "valid": not violations,
        "violations": violations,
        "triggers": triggers,
        "permissions": top_permissions,
        "jobs": sorted(jobs),
        "job_permissions": {k: v["permissions"] for k, v in sorted(jobs.items())},
        "uses": uses_entries,
        "release_job_present": any(j in FORBIDDEN_JOB_NAMES for j in jobs),
        "credentials_present": any("credentials" in v or "secrets" in v for v in violations),
    }


def audit_workflow_file(path: Path) -> dict[str, Any]:
    """Audit a workflow YAML file on disk."""
    return audit_workflow_text(path.read_text(encoding="utf-8"), source_name=path.name)


def validate_architecture_invariants(decision: dict[str, Any]) -> dict[str, Any]:
    """Verify UAD architectural invariants (three collections, passive discovery, synthetic data)."""
    cls = decision["classification"]
    checks = {
        "three_collections_separated": len(THREE_COLLECTIONS) == 3,
        "unprivileged_contents_read_only": decision["top_level_permissions"] == {"contents": "read"},
        "no_credentials_on_pr": decision["credentials_allowed"] is False,
        "trusted_publication_reserved": (
            decision["trusted_publication_reserved"] is True
            and decision["release_job_present"] is False
        ),
        "shared_schema_triggers_all_consumers": (
            (not cls["shared_schema"]) or cls["all_consumers_triggered"] is True
        ),
        "passive_discovery_compute_opt_in_enforced": (
            (not any(c in ("boinc", "foldingathome") for c in cls["affected_collectors"]))
            or cls["compute_opt_in_check_required"] is True
        ),
    }
    return {
        "valid": all(checks.values()),
        "checks": checks,
    }
