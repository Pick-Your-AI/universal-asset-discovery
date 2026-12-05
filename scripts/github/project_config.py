"""Capture Project V2 configuration and reconcile it by field and view name."""
import json
from pathlib import Path

from github_client import GitHubError

OWNER = "Pick-Your-AI"
REPOSITORY = f"{OWNER}/universal-asset-discovery"
TITLE = "Universal Asset & Computational Discovery"
DESCRIPTION = ("Cross-platform asset discovery with BOINC, Folding@home, Fleet, osquery, "
               "mobile and future collectors, organized into three independent data collections.")
FIELD = "... on ProjectV2FieldCommon{id databaseId name dataType}"
FIELDS = f"fields(first:100){{nodes{{{FIELD} ... on ProjectV2SingleSelectField{{options{{id name color description}}}}}}}}"
NAMES = "nodes{... on ProjectV2FieldCommon{name}}"
VIEWS = ("views(first:100){nodes{id number name layout filter "
         f"configuration{{visibleFields(first:50){{{NAMES}}}}}"
         f"groupByFields(first:10){{{NAMES}}} verticalGroupByFields(first:10){{{NAMES}}}"
         "sortByFields(first:10){nodes{direction field{... on ProjectV2FieldCommon{name}}}}}}")
PROJECT = ("id number title url public closed shortDescription readme viewerCanUpdate "
           "workflows(first:50){nodes{name enabled}} repositories(first:50){nodes{nameWithOwner}} "
           f"{FIELDS} {VIEWS}")


def project(api, number):
    data = api.graphql(
        f"query($owner:String!,$number:Int!){{organization(login:$owner)"
        f"{{projectV2(number:$number){{{PROJECT}}}}}}}",
        {"owner": OWNER, "number": number}
    )
    return data["organization"]["projectV2"]


def discovery(api):
    cursor = None
    matches = []
    while True:
        connection = api.graphql(
            "query($owner:String!,$cursor:String){organization(login:$owner)"
            "{id projectsV2(first:100, after:$cursor){pageInfo{hasNextPage endCursor}"
            "nodes{number title closed}}}}",
            {"owner": OWNER, "cursor": cursor}
        )["organization"]
        if not connection:
            raise RuntimeError(f"Organization {OWNER} is unavailable")
        page = connection["projectsV2"]
        matches.extend(node for node in page["nodes"] if node["title"] == TITLE and not node["closed"])
        if not page["pageInfo"]["hasNextPage"]:
            break
        cursor = page["pageInfo"]["endCursor"]
    if len(matches) > 1:
        raise RuntimeError(f"Multiple active destination projects: {matches}")
    return connection["id"], matches[0]["number"] if matches else None


def names(connection):
    return [field["name"] for field in (connection or {}).get("nodes", [])]


def view_values(view):
    return {
        "name": view["name"],
        "layout": view["layout"],
        "filter": view["filter"] or "",
        "visible_fields": names(view["configuration"]["visibleFields"]),
        "sort_by": [[item["field"]["name"], item["direction"].lower()]
                    for item in (view["sortByFields"] or {}).get("nodes", [])],
        "group_by": names(view["groupByFields"]),
        "vertical_group_by": names(view["verticalGroupByFields"]),
    }


def field_options(field):
    return [{key: option[key] for key in ("name", "color", "description")}
            for option in field.get("options", [])]


def blueprint(source):
    fields = [{"name": field["name"], "type": field["dataType"], "options": field_options(field)}
              for field in source["fields"]["nodes"]]
    return fields, [view_values(view) for view in source["views"]["nodes"]]


def save(root, name, data):
    path = Path(root) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    temporary.replace(path)


def ensure_project(api, repo_id, *, apply):
    org_id, number = discovery(api)
    if number is None:
        if not apply:
            return None
        result = api.mutation("createProjectV2", {"ownerId": org_id, "title": TITLE},
                              "projectV2{number}")
        number = result["projectV2"]["number"]
    current = project(api, number)
    if apply:
        if not current["viewerCanUpdate"]:
            raise RuntimeError(f"No write permission on {current['url']}")
        if current["shortDescription"] != DESCRIPTION:
            api.mutation("updateProjectV2", {"projectId": current["id"],
                         "shortDescription": DESCRIPTION}, "projectV2{id}")
        if REPOSITORY not in names_of_repos(current):
            api.mutation("linkProjectV2ToRepository", {"projectId": current["id"],
                         "repositoryId": repo_id}, "repository{id}")
        current = project(api, number)
        if REPOSITORY not in names_of_repos(current) or current["shortDescription"] != DESCRIPTION:
            raise RuntimeError("Project description or repository link failed readback")
    return current


def names_of_repos(current):
    return [repo["nameWithOwner"] for repo in current["repositories"]["nodes"]]


def reconcile_fields(api, desired, current):
    fields = {field["name"]: field for field in current["fields"]["nodes"]}
    for spec in desired:
        name = spec["name"]
        options = spec["options"]
        live = fields.get(name)
        if live is None:
            if spec["type"] not in {"TEXT", "NUMBER", "DATE", "SINGLE_SELECT"}:
                raise RuntimeError(f"Required native field is missing: {name}")
            inputs = {"projectId": current["id"], "name": name, "dataType": spec["type"]}
            if options:
                inputs["singleSelectOptions"] = options
            api.mutation("createProjectV2Field", inputs, "projectV2Field{... on ProjectV2FieldCommon{id}}")
        elif spec["type"] != live["dataType"]:
            raise RuntimeError(f"Field type drift for {name}")
        elif field_options(live) != options:
            old_ids = {option["name"]: option["id"] for option in live["options"]}
            if name != "Status" and old_ids.keys() - {option["name"] for option in options}:
                raise RuntimeError(f"Unrecognized existing options for {name}")
            options_with_ids = [{**option, **({"id": old_ids[option["name"]]} if option["name"] in old_ids else {})}
                                for option in options]
            api.mutation("updateProjectV2Field", {"fieldId": live["id"],
                         "singleSelectOptions": options_with_ids}, "projectV2Field{... on ProjectV2FieldCommon{id}}")
    refreshed = project(api, current["number"])
    actual = {field["name"]: field for field in blueprint(refreshed)[0]}
    if any(actual.get(field["name"]) != field for field in desired):
        raise RuntimeError("Project field definitions failed readback")
    return refreshed


def reconcile_views(api, desired, current):
    fields = {field["name"]: field for field in current["fields"]["nodes"]}
    rest = f"orgs/{OWNER}/projectsV2/{current['number']}/views"
    current_views = {view["name"]: view for view in current["views"]["nodes"]}
    for index, spec in enumerate(desired):
        live = current_views.get(spec["name"])
        if not live and index == 0 and list(current_views) == ["View 1"]:
            live = current_views["View 1"]
        if live and view_values(live) == spec:
            continue
        visible = spec["visible_fields"]
        configuration = {"visibleFieldIds": [fields[name]["id"] for name in visible]}
        if live:
            if any(view_values(live)[key] != spec[key] for key in ("sort_by", "group_by", "vertical_group_by")):
                print(f"Existing view needs manual sort/group update: {spec['name']}", flush=True)
            inputs = {"viewId": live["id"], "name": spec["name"], "layout": spec["layout"],
                      "filter": spec["filter"]}
            if visible:
                inputs["configuration"] = configuration
            api.mutation("updateProjectV2View", inputs, "projectV2View{id}")
            continue
        layout = spec["layout"].lower().removesuffix("_layout")
        data = {"name": spec["name"], "layout": layout, "filter": spec["filter"]}
        if visible and layout != "roadmap":
            data["visible_fields"] = [fields[name]["databaseId"] for name in visible]
        for field in ("group_by", "vertical_group_by"):
            if spec[field]:
                data[field] = [fields[name]["databaseId"] for name in spec[field]]
        if spec["sort_by"]:
            data["sort_by"] = [[fields[name]["databaseId"], direction] for name, direction in spec["sort_by"]]
        try:
            api.rest("POST", rest, data, replay=False)
        except GitHubError as error:
            if error.status not in {403, 404}:
                raise
            if spec["sort_by"] or spec["group_by"] or spec["vertical_group_by"]:
                print(f"REST view configuration unavailable for {spec['name']}: {error}", flush=True)
            inputs = {"projectId": current["id"], "name": spec["name"], "layout": spec["layout"]}
            if visible:
                inputs["configuration"] = configuration
            created = api.mutation("createProjectV2View", inputs, "projectV2View{id}")["projectV2View"]
            if spec["filter"]:
                api.mutation("updateProjectV2View", {"viewId": created["id"],
                             "filter": spec["filter"]}, "projectV2View{id}")
    refreshed = project(api, current["number"])
    actual = {view["name"]: view_values(view) for view in refreshed["views"]["nodes"]}
    differences = [spec["name"] for spec in desired if actual.get(spec["name"]) != spec]
    return refreshed, differences
