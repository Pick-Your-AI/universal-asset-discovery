#!/usr/bin/env python3
"""Dry-run, apply, verify and export the canonical UAD GitHub project."""
import argparse
from collections import defaultdict
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

from github_client import GitHub, GitHubError
from issue_plan import ROOT, body, load_plan, prompt_path, summary, title_key
from project_config import (DESCRIPTION, OWNER, REPOSITORY, blueprint, ensure_project,
                            project, reconcile_fields, reconcile_views, save, view_values)
from taxonomy import LABELS, MILESTONES, ensure_taxonomy, inventory

REPO = f"repos/{REPOSITORY}"
REPOSITORY_DESCRIPTION = ("Cross-platform hardware, software, and compute asset discovery "
                          "using BOINC, Folding@home, Fleet, osquery and native collectors.")
ITEM_SELECTION = ("id fullDatabaseId content{... on Issue{number repository{nameWithOwner}}} "
                  "fieldValues(first:25){nodes{... on ProjectV2ItemFieldSingleSelectValue"
                  "{name field{... on ProjectV2FieldCommon{name}}}}}")


def repository(api, apply=False):
    try:
        repo = api.rest("GET", REPO)
    except GitHubError as error:
        if error.status != 404:
            raise
        if not apply:
            return None
        membership = api.rest("GET", f"user/memberships/orgs/{OWNER}")
        organization = api.rest("GET", f"orgs/{OWNER}")
        if membership["state"] != "active" or (
            membership["role"] != "admin" and not organization.get("members_can_create_repositories")
        ):
            raise RuntimeError(f"The existing authenticated account cannot create repositories in {OWNER}")
        repo = api.rest("POST", f"orgs/{OWNER}/repos", {
            "name": REPOSITORY.split("/")[1], "private": True, "auto_init": True,
            "has_issues": True, "description": REPOSITORY_DESCRIPTION,
        }, replay=False)
    if apply and repo.get("description") in {"Universal asset discovery for Pick Your AI.", "", None}:
        api.rest("PATCH", REPO, {"description": REPOSITORY_DESCRIPTION})
        repo = api.rest("GET", REPO)
    return repo


def grouped_issues(api):
    found = defaultdict(list)
    observed_numbers = set()
    for item in api.pages(f"{REPO}/issues?state=all&sort=created&direction=asc"):
        if item["number"] in observed_numbers:
            continue
        observed_numbers.add(item["number"])
        if "pull_request" in item or item["state_reason"] == "duplicate":
            continue
        key = title_key(item["title"])
        if key:
            found[key].append(item)
    return found


def canonical_issues(groups):
    duplicates = [key for key, matches in groups.items() if len(matches) > 1]
    if duplicates:
        raise RuntimeError(f"Duplicate stable keys require reconciliation: {duplicates}")
    return {key: matches[0] for key, matches in groups.items()}


def relationship_readback(api, live):
    graph = {}
    keys_by_id = {issue["node_id"]: key for key, issue in live.items()}
    ids = list(keys_by_id)
    fields = ("id parent{id} subIssuesSummary{total}"
              " blockedBy(first:100){nodes{id} pageInfo{hasNextPage endCursor}}")
    for index in range(0, len(ids), 15):
        result = api.graphql(f"query($ids:[ID!]!){{nodes(ids:$ids){{... on Issue{{{fields}}}}}}}",
                             {"ids": ids[index:index + 15]})["nodes"]
        for node in result:
            if not node:
                raise RuntimeError("A live issue was unavailable in relationship readback")
            parent = (node["parent"] or {}).get("id")
            blocked = node["blockedBy"]
            requirements = [dep["id"] for dep in blocked["nodes"]]
            while blocked["pageInfo"]["hasNextPage"]:
                blocked = api.graphql(
                    "query($id:ID!,$cursor:String!){node(id:$id){... on Issue"
                    "{blockedBy(first:100, after:$cursor){nodes{id} pageInfo{hasNextPage endCursor}}}}}",
                    {"id": node["id"], "cursor": blocked["pageInfo"]["endCursor"]}
                )["node"]["blockedBy"]
                requirements.extend(dep["id"] for dep in blocked["nodes"])
            graph[keys_by_id[node["id"]]] = {
                "parent": keys_by_id.get(parent, parent),
                "depends_on": set(keys_by_id.get(dep, dep) for dep in requirements),
                "child_count": (node["subIssuesSummary"] or {}).get("total", 0),
            }
    return graph


def read_items(api, project_id):
    cursor = None
    items = {}
    while True:
        query = (f"query($id:ID!,$cursor:String){{node(id:$id){{... on ProjectV2{{"
                 f"items(first:50,after:$cursor){{pageInfo{{endCursor hasNextPage}} nodes{{{ITEM_SELECTION}}}}}"
                 "}}}")
        page = api.graphql(query, {"id": project_id, "cursor": cursor})["node"]["items"]
        for item in page["nodes"]:
            issue = item.get("content") or {}
            if issue.get("repository", {}).get("nameWithOwner") != REPOSITORY:
                continue
            number = issue["number"]
            if number in items:
                raise RuntimeError(f"Duplicate Project V2 item for issue #{number}")
            values = {value["field"]["name"]: value["name"] for value in item["fieldValues"]["nodes"] if value}
            items[number] = {"id": item["id"], "database_id": item["fullDatabaseId"], "values": values}
        if not page["pageInfo"]["hasNextPage"]:
            return items
        cursor = page["pageInfo"]["endCursor"]


def bulk_mutations(api, operation, changes, selection, size=5):
    results = []
    input_type = operation[0].upper() + operation[1:] + "Input"
    for start in range(0, len(changes), size):
        block = changes[start:start + size]
        params = ", ".join(f"$v{i}:{input_type}!" for i in range(len(block)))
        fields = " ".join(f"i{i}:{operation}(input:$v{i}){{{selection}}}" for i in range(len(block)))
        data = api.graphql(f"mutation({params}){{{fields}}}",
                           {f"v{i}": item for i, item in enumerate(block)}, replay=False)
        results.extend(data[f"i{i}"] for i in range(len(block)))
    return results


def apply_issues(api, nodes, children, live, labels, milestones, types, repo_id, branch, issue_limit=None):
    pending = [key for key in nodes if key not in live]
    if issue_limit is not None:
        pending = pending[:issue_limit]
    for depth in range(1, 5):
        batch = [key for key in pending if key.count("-") == depth]
        def arguments(key):
            spec = nodes[key]
            inputs = {"repositoryId": repo_id, "title": f"{key} — {spec['title']}",
                      "body": body(spec, children[key], live, branch),
                      "labelIds": [labels[name]["node_id"] for name in spec["labels"]],
                      "milestoneId": milestones[spec["milestone"]]["node_id"]}
            if spec.get("native_type") in types:
                inputs["issueTypeId"] = types[spec["native_type"]]["node_id"]
            return inputs
        def create(keys):
            failure = None
            try:
                results = bulk_mutations(api, "createIssue", [arguments(key) for key in keys],
                                         "issue{id number url}", size=4)
            except GitHubError as error:
                if error.status not in {500, 502, 503, 504, "connection", "GraphQL"}:
                    raise
                failure = error
            else:
                for key, result in zip(keys, results, strict=True):
                    issue = (result or {}).get("issue")
                    if issue:
                        live[key] = {"html_url": issue["url"], "number": issue["number"], "node_id": issue["id"]}

            missing = [key for key in keys if key not in live]
            if not missing:
                return
            reason = failure.status if failure else "empty mutation result"
            print(f"Readback after an ambiguous create of {', '.join(missing)}: {reason}", flush=True)
            for wait in (2, 4, 8):
                time.sleep(wait)
                discovered = canonical_issues(grouped_issues(api))
                live.update({key: discovered[key] for key in missing if key in discovered})
                missing = [key for key in missing if key not in live]
                if not missing:
                    return
            if len(keys) == 1:
                if failure:
                    raise failure
                raise GitHubError(503, f"Issue creation temporarily unavailable for {missing[0]}: {reason}")
            for key in missing:
                create([key])
        for start in range(0, len(batch), 4):
            keys = batch[start:start + 4]
            create(keys)
            print(f"Verified creation of {keys[0]}–{keys[-1]} ({len(keys)} issues)", flush=True)
    for attempt in range(4):
        canonical = canonical_issues(grouped_issues(api))
        if live.keys() <= canonical.keys():
            break
        time.sleep(2**attempt)
    if live.keys() - canonical.keys():
        raise RuntimeError("Issue REST readback is temporarily unavailable for a completed create batch")
    live.update({key: canonical[key] for key in nodes if key in canonical})


def reconcile_issue_bodies(api, nodes, children, live, labels, milestones, types, branch):
    updates = []
    for key, issue in live.items():
        spec = nodes[key]
        desired = body(spec, children[key], live, branch)
        required_labels = {label["name"] for label in issue["labels"]} | set(spec["labels"])
        milestone = milestones[spec["milestone"]]["number"]
        changes = {}
        if issue["body"] != desired:
            changes["body"] = desired
        if required_labels != {label["name"] for label in issue["labels"]}:
            changes["labelIds"] = [labels[name]["node_id"] for name in sorted(required_labels)]
        if not issue["milestone"] or issue["milestone"]["number"] != milestone:
            changes["milestoneId"] = milestones[spec["milestone"]]["node_id"]
        native = spec.get("native_type")
        if native in types and (issue.get("type") or {}).get("name") != native:
            changes["issueTypeId"] = types[native]["node_id"]
        if changes:
            updates.append({"id": issue["node_id"], **changes})
    bulk_mutations(api, "updateIssue", updates, "issue{id}", size=6)
    print(f"Reconciled {len(updates)} issue descriptions and taxonomy", flush=True)
    return live


def apply_relationships(api, nodes, live):
    graph = relationship_readback(api, live)
    hierarchy = []
    dependencies = []
    for key, issue in live.items():
        spec = nodes[key]
        node_id = issue["node_id"]
        observed = graph[key]
        parent = spec["parent"]
        if observed["parent"] and observed["parent"] != parent:
            raise RuntimeError(f"{key} has an existing unexpected parent: {observed['parent']}")
        if parent and not observed["parent"]:
            hierarchy.append({"issueId": live[parent]["node_id"], "subIssueId": node_id})
        for blocker in (set(spec["depends_on"]) & live.keys()) - observed["depends_on"]:
            dependencies.append({"issueId": node_id, "blockingIssueId": live[blocker]["node_id"]})
    bulk_mutations(api, "addSubIssue", hierarchy, "issue{id} subIssue{id}")
    bulk_mutations(api, "addBlockedBy", dependencies, "issue{id}")
    print(f"Applied {len(hierarchy)} native parent links and {len(dependencies)} blocking edges", flush=True)
    return relationship_readback(api, live)


def populate(api, project_data, nodes, live):
    project_id = project_data["id"]
    items = read_items(api, project_id)
    expected = {issue["number"]: issue["node_id"] for key, issue in live.items() if key in nodes}
    added = 0
    for attempt in range(6):
        missing = expected.keys() - items.keys()
        if not missing:
            break
        if attempt in (0, 4):
            additions = [{"projectId": project_id, "contentId": expected[number]} for number in sorted(missing)]
            bulk_mutations(api, "addProjectV2ItemById", additions, "item{id}")
            added += len(additions)
        time.sleep(min(20, 2**attempt))
        items = read_items(api, project_id)
    if expected.keys() - items.keys():
        raise RuntimeError(f"Missing readback for Project V2 issues {sorted(expected.keys() - items.keys())}")
    print(f"Verified {len(expected)} Project V2 items after {added} addition requests", flush=True)
    fields = {field["name"]: field for field in project_data["fields"]["nodes"]}
    pending = []
    for key, issue in live.items():
        spec = nodes[key]
        item = items[issue["number"]]
        chosen = []
        for name, value in spec["fields"].items():
            current = item["values"].get(name)
            if current == value or current and name == "Status" and current not in {"Todo", "Backlog"}:
                continue
            field = fields[name]
            option = next((option for option in field["options"] if option["name"] == value), None)
            if not option:
                raise RuntimeError(f"Unknown destination option {name}: {value}")
            chosen.append((field, option["id"]))
        if chosen:
            pending.append((item, chosen))
    if pending:
        endpoint = f"orgs/{OWNER}/projectsV2/{project_data['number']}/items"
        previous_interval = api.write_interval
        api.write_interval = min(1, previous_interval)
        try:
            while pending:
                item, chosen = pending[0]
                if not item["database_id"]:
                    break
                changes = [{"id": int(field["databaseId"]), "value": option} for field, option in chosen]
                try:
                    api.rest("PATCH", f"{endpoint}/{item['database_id']}", {"fields": changes})
                except GitHubError as error:
                    if error.status not in {403, 404}:
                        raise
                    print(f"REST item fields unavailable ({error.status}); continuing through GraphQL", flush=True)
                    break
                pending.pop(0)
        finally:
            api.write_interval = previous_interval
        updates = [{"projectId": project_id, "itemId": item["id"], "fieldId": field["id"],
                    "value": {"singleSelectOptionId": option}}
                   for item, chosen in pending for field, option in chosen]
        bulk_mutations(api, "updateProjectV2ItemFieldValue", updates, "projectV2Item{id}", size=12)
    print(f"Applied missing item field values", flush=True)
    return read_items(api, project_id)


def export(root, nodes, children, live, graph, items, project_data):
    manifest = {}
    actual_children = defaultdict(list)
    for key, observed in graph.items():
        if observed["parent"]:
            actual_children[observed["parent"]].append(key)
    for key, spec in nodes.items():
        issue = live.get(key)
        if not issue:
            continue
        item = items.get(issue["number"], {})
        manifest[key] = {
            "number": issue["number"], "node_id": issue["node_id"], "url": issue["html_url"],
            "parent": graph[key]["parent"], "children": actual_children[key],
            "dependencies": sorted(graph[key]["depends_on"]), "project_item_id": item.get("id"),
            "project_fields": item.get("values", {}), "labels": [label["name"] for label in issue["labels"]],
            "milestone": (issue.get("milestone") or {}).get("title"),
            "agent_prompt": prompt_path(key),
        }
    project_info = {field: project_data[field] for field in ("title", "url", "id", "number")}
    complete = len(manifest) == len(nodes) and all(
        key in graph and graph[key]["parent"] == spec["parent"]
        and graph[key]["depends_on"] == set(spec["depends_on"])
        and manifest[key]["project_item_id"]
        and all(manifest[key]["project_fields"].get(field) == value for field, value in spec["fields"].items())
        for key, spec in nodes.items()
    )
    save(root, "project/manifest.yaml", {"repository": REPOSITORY, "project": project_info,
         "provisioning_state": "verified" if complete else "in-progress",
         "planned_issue_count": len(nodes), "issues": manifest})
    save(root, "project/dependency-map.yaml", {"edges": {key: item["depends_on"] for key, item in nodes.items()
                                                        if item["depends_on"]}})
    return manifest


def generate_prompts(root, nodes, children, live, branch):
    for key, spec in nodes.items():
        if key not in live:
            continue
        path = root / prompt_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body(spec, children[key], live, branch, prompt=True))


def verify(nodes, children, live, graph, items, root, branch, partial=False):
    failures = []
    for key, spec in nodes.items():
        issue = live.get(key)
        if not issue:
            if not partial:
                failures.append(f"{key}: missing issue")
            continue
        edges = graph[key]
        visible_children = set(children[key]) & live.keys()
        if edges["parent"] != spec["parent"] or edges["child_count"] != len(visible_children):
            failures.append(f"{key}: native hierarchy drift")
        if edges["depends_on"] != set(spec["depends_on"]) & live.keys():
            failures.append(f"{key}: native blocking dependencies differ")
        item = items.get(issue["number"])
        if not item:
            failures.append(f"{key}: missing Project V2 membership")
        elif any(item["values"].get(field) != value for field, value in spec["fields"].items()):
            failures.append(f"{key}: Project V2 field value drift")
        if set(spec["labels"]) - {label["name"] for label in issue["labels"]}:
            failures.append(f"{key}: missing required labels")
        if (issue["milestone"] or {}).get("title") != spec["milestone"]:
            failures.append(f"{key}: milestone drift")
        path = root / prompt_path(key)
        if not path.is_file() or issue["html_url"] not in path.read_text():
            failures.append(f"{key}: missing or unbound local prompt")
        if issue["body"] != body(spec, children[key], live, branch):
            failures.append(f"{key}: issue content differs from plan")
    return failures


def verify_published_files(api, branch, nodes):
    head = api.rest("GET", f"{REPO}/git/ref/heads/{branch}")["object"]["sha"]
    tree = api.rest("GET", f"{REPO}/git/trees/{head}?recursive=1")
    if tree["truncated"]:
        return ["Published Git tree verification was truncated"]
    recorded = {entry["path"] for entry in tree["tree"] if entry["type"] == "blob"}
    expected = {prompt_path(key) for key in nodes}
    expected.update({
        "README.md", "AGENTS.md", "SECURITY.md", "CONTRIBUTING.md", "LICENSE", "project/manifest.yaml",
        "docs/architecture/three-collections.md", "docs/release/roadmap.md",
        "scripts/github/bootstrap_project.py", "scripts/github/verify_project.py",
        "scripts/github/export_project.py", ".github/workflows/verify-planning.yml",
    })
    if expected - recorded:
        return [f"Published branch {branch} has {len(expected - recorded)} missing planning files"]
    return []


def run(mode, root, branch, issue_limit=None):
    nodes, children = load_plan(root)
    if mode == "dry-run":
        print(json.dumps({"planned_counts": summary(nodes), "total": len(nodes),
                          "blocking_edges": sum(len(n["depends_on"]) for n in nodes.values())}))
        return
    api = GitHub()
    applying = mode == "apply"
    repo = repository(api, applying)
    if not repo:
        raise RuntimeError("Canonical repository unavailable")
    current = ensure_project(api, repo["node_id"], apply=applying)
    if not current:
        raise RuntimeError("Canonical Project V2 unavailable")
    plan_fields = json.loads((root / "project/project-fields.yaml").read_text())["fields"]
    view_data = json.loads((root / "project/project-views.yaml").read_text())
    plan_views = view_data["views"]
    groups = grouped_issues(api)
    existing = canonical_issues(groups)
    live = {key: existing[key] for key in nodes if key in existing}
    if applying:
        current = reconcile_fields(api, plan_fields, current)
        current, view_findings = reconcile_views(api, plan_views, current)
        for view in view_findings:
            print(f"View drift: {view}", flush=True)
        labels, milestones, types = ensure_taxonomy(api)
        apply_issues(api, nodes, children, live, labels, milestones, types, repo["node_id"], branch, issue_limit)
        apply_relationships(api, nodes, live)
        populate(api, current, nodes, live)
        reconcile_issue_bodies(api, nodes, children, live, labels, milestones, types, branch)
        generate_prompts(root, nodes, children, live, branch)
    groups = grouped_issues(api)
    existing = canonical_issues(groups)
    live = {key: existing[key] for key in nodes if key in existing}
    graph = relationship_readback(api, live)
    items = read_items(api, current["id"])
    if applying:
        for attempt in range(5):
            if all(issue["number"] in items and
                   all(items[issue["number"]]["values"].get(field) == value
                       for field, value in nodes[key]["fields"].items())
                   for key, issue in live.items()):
                break
            time.sleep(2**attempt)
            items = read_items(api, current["id"])
    if mode in {"apply", "export"}:
        generate_prompts(root, nodes, children, live, branch)
        export(root, nodes, children, live, graph, items, current)
    partial = applying and issue_limit is not None
    failures = verify(nodes, children, live, graph, items, root, branch, partial) if mode != "export" else []
    if mode == "verify":
        failures.extend(verify_published_files(api, branch, nodes))
    if mode != "export":
        current = project(api, current["number"])
        labels, milestones, _ = inventory(api)
        if set(LABELS) - labels.keys() or {title for title, _ in MILESTONES} - milestones.keys():
            failures.append("Repository taxonomy differs from the plan")
        captured_fields, live_views = blueprint(current)
        if captured_fields != plan_fields or live_views != plan_views:
            failures.append("Saved Project V2 field or view configuration differs from reference")
    print(json.dumps({"repository": repo["html_url"], "project": current["url"],
                      "counts": summary({key: nodes[key] for key in live}), "planned": len(nodes),
                      "relationships": sum(bool(item["parent"]) for item in graph.values()),
                      "dependencies": sum(len(item["depends_on"]) for item in graph.values()),
                      "project_items": sum(issue["number"] in items for issue in live.values()),
                      "failures": failures}, indent=2), flush=True)
    if failures:
        raise SystemExit(1)


def main(default_mode="dry-run"):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("dry-run", "apply", "verify", "export"), default=default_mode)
    parser.add_argument("--root", type=type(ROOT), default=ROOT)
    parser.add_argument("--prompt-branch", default="main")
    parser.add_argument("--issue-limit", type=int,
                        help="Apply a bounded wave, then verify and export the issues created so far")
    args = parser.parse_args()
    if args.issue_limit is not None and (args.issue_limit < 0 or args.mode != "apply"):
        parser.error("--issue-limit requires apply mode and a nonnegative value")
    if args.mode != "apply":
        run(args.mode, args.root.resolve(), args.prompt_branch, args.issue_limit)
        return
    lock_file = Path(tempfile.gettempdir()) / f"uad-github-provision-{os.getuid()}.lock"
    descriptor = os.open(lock_file, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another local UAD provisioner is applying the canonical plan")
        run(args.mode, args.root.resolve(), args.prompt_branch, args.issue_limit)


if __name__ == "__main__":
    main()
