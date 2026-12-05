"""Resolve and validate the canonical hierarchy and issue content."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import re

from project_config import REPOSITORY

ROOT = Path(__file__).resolve().parents[2]
KEY = re.compile(r"^(UAD-(?:000|E\d{2}(?:-WP\d{2}(?:-T\d{2}(?:-ST\d{2})?)?)?))\b")
PROMPT_KEY = re.compile(
    r"^## Agent role and prompt\n[^\n]+? · Prompt ID `([^`]+)` · \[Work-item prompt\]", re.MULTILINE
)
ARCHITECTURE = "docs/architecture/three-collections.md"
ROLE_PATH = "prompts/roles"
SOURCES = {
    "boinc": "https://github.com/BOINC/boinc",
    "foldingathome": "https://github.com/FoldingAtHome/fah-client-bastet",
    "fleet": "https://github.com/fleetdm/fleet",
    "osquery": "https://github.com/osquery/osquery",
    "cbang": "https://github.com/CauldronDevelopmentLLC/cbang",
}
CONSTRAINTS = ("PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep "
               "unit-specific records inside user_data. Preserve source payload lineage and keep "
               "unverified fields explicit. Passive discovery requires a separate opt-in before "
               "compute participation. Use synthetic or sanitized fixtures.")


def title_key(title):
    match = KEY.match(title)
    return match.group(1) if match else None


def issue_key(title, description):
    from_title = title_key(title)
    match = PROMPT_KEY.search(description or "")
    from_body = match.group(1) if match and KEY.fullmatch(match.group(1)) else None
    if from_title and from_body and from_title != from_body:
        raise RuntimeError(f"Issue stable key disagrees with its prompt ID: {from_title} / {from_body}")
    return from_title or from_body


def load_plan(root=ROOT):
    content = json.loads((root / "project/issue-plan.yaml").read_text())
    nodes = content["issues"]
    by_key = {}
    children = defaultdict(list)
    for item in nodes:
        key = item["key"]
        if title_key(key) != key or key in by_key:
            raise ValueError(f"Malformed or duplicate stable key {key}")
        expected_parent = (None if key == "UAD-000" else "UAD-000" if key.count("-") == 1
                           else key.rsplit("-", 1)[0])
        if item["parent"] != expected_parent or expected_parent is not None and expected_parent not in by_key:
            raise ValueError(f"Invalid or out-of-order parent at {key}")
        if not all(item.get(name) for name in ("title", "scope", "role", "paths", "acceptance", "tests", "labels", "milestone")):
            raise ValueError(f"Incomplete issue content at {key}")
        if len(item["depends_on"]) != len(set(item["depends_on"])):
            raise ValueError(f"Repeated dependency at {key}")
        by_key[key] = item
        if expected_parent:
            children[expected_parent].append(key)
    if "UAD-000" not in by_key:
        raise ValueError("Canonical project root is missing")
    for key, descendants in children.items():
        if len(descendants) > 100:
            raise ValueError(f"Native sub-issue limit exceeded at {key}")
    active = set()
    complete = set()

    def visit(key):
        if key in active:
            raise ValueError(f"Dependency cycle at {key}")
        if key in complete:
            return
        active.add(key)
        for parent in by_key[key]["depends_on"]:
            if parent not in by_key:
                raise ValueError(f"Missing dependency {parent} of {key}")
            if key.startswith(parent + "-") or parent.startswith(key + "-"):
                raise ValueError(f"Dependency between ancestor and descendant: {key} and {parent}")
            visit(parent)
        active.remove(key)
        complete.add(key)

    for key in by_key:
        visit(key)
    return by_key, children


def summary(nodes):
    return dict(Counter(item["kind"] for item in nodes.values()))


def prompt_path(key):
    return f"prompts/work-items/{key}.md"


def body(item, children, live, branch, *, prompt=False):
    key = item["key"]
    base = f"https://github.com/{REPOSITORY}"
    title = f"{key} — {item['title']}"
    issue = live.get(key, {}).get("html_url", "") if prompt else ""
    role = item["role"]

    def link(stable):
        if not stable:
            return "Root program."
        url = live.get(stable, {}).get("html_url")
        return f"[{stable}]({url})" if url else stable

    def bullet_list(values, *, check=False):
        marker = "- [ ] " if check else "- "
        return "\n".join(marker + value for value in values)

    dependencies = [link(blocker) for blocker in item["depends_on"]]
    references = [f"[{source}]({SOURCES[source]})" for source in item.get("sources", []) if source in SOURCES]
    prompt_url = f"{base}/blob/{branch}/{prompt_path(key)}"
    invocation = (f"Execute {issue or f'{REPOSITORY} issue {key}'} as {role}. Read the live issue, parent, native children, "
                  f"blocking issues and {ARCHITECTURE}. Read the role and work-item prompts. "
                  "Implement the scoped deliverables, run the listed checks, and open or update a "
                  "PR linking this issue. Report evidence and failures before requesting closure.")
    return f"""# {title}

## Description
{item['scope']}

## Context
[{REPOSITORY}]({base}) · [Three collections]({base}/blob/{branch}/{ARCHITECTURE})
{f' · [Live issue]({issue})' if issue else ''}

## Parent
{link(item['parent'])}

## Objective and scope
{item.get('objective', item['scope'])}

## Non-goals
{item.get('non_goals', 'Work owned by adjacent issues, live user or device data, and unrelated interface changes.')}

## Requirements and implementation guidance
{item.get('guidance', item['scope'])}

## Architectural constraints
{CONSTRAINTS}

## Upstream references
{bullet_list(references) if references else 'Read the upstream contracts linked by the parent issue.'}

## Dependencies
{bullet_list(dependencies) if dependencies else 'No required blocking issue.'}

## Task breakdown
{bullet_list([link(child) for child in children]) if children else 'This issue is the independently executable unit.'}

## Acceptance criteria
{bullet_list(item['acceptance'], check=True)}

## Testing requirements
{bullet_list(item['tests'])}

## Deliverables
{bullet_list([f"`{path}`" for path in item['paths']])}

## Agent role and prompt
[{role}]({base}/blob/{branch}/{ROLE_PATH}/{role}.md) · Prompt ID `{key}` · [Work-item prompt]({prompt_url})

## Agent execution prompt
```text
{invocation}
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
"""
