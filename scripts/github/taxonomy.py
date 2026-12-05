"""Repository-scoped labels, milestones and reuse of organization issue types."""
from github_client import GitHubError
from project_config import OWNER, REPOSITORY

MILESTONES = (
    ("M0 - Foundation and Architecture", "The repository, governance, licensing gate, and canonical contracts are reviewable."),
    ("M1 - BOINC and Folding@home Discovery", "Two passive source adapters feed provenance-preserving compute inventory."),
    ("M2 - Fleet and osquery Integration", "Enrolled endpoint inventory supplements compute data through the canonical contract."),
    ("M3 - Unified Repository and Three Collections", "All sources write through unified ingestion and the three access boundaries."),
    ("M4 - Mobile and Extended Platform Coverage", "Platform-specific experiments verify enrollments, entitlements, and data coverage."),
    ("M5 - API, Dashboard and Analytics", "Permissioned queries and accessible inventory workflows pass end-to-end acceptance."),
    ("M6 - Security, Reliability and Production Readiness", "Operational controls, data rights, recovery, and release gates pass exercises."),
)

LABEL_GROUPS = (
    ("type", "5319e7", "Work item class", "program epic feature task subtask research decision bug documentation security operations"),
    ("phase", "1d76db", "Delivery phase", "foundation boinc-folding fleet-osquery unification mobile release"),
    ("source", "0e8a16", "Discovery source", "boinc foldingathome fleet osquery android apple-mdm snmp cross-cutting"),
    ("domain", "006b75", "Platform subsystem", "user-data hardware-catalog software-catalog agent-runtime ingestion api database dashboard security operations"),
    ("platform", "c5def5", "Supported or investigated platform", "windows linux macos android ios ipados chromeos fireos freebsd embedded network"),
    ("needs", "fbca04", "Input or action needed", "decision owner research verification"),
)

LABELS = {
    f"{prefix}:{value}": {"color": color, "description": f"{meaning}: {value.replace('-', ' ')}"}
    for prefix, color, meaning, members in LABEL_GROUPS for value in members.split()
}
LABELS |= {
    "blocked": {"color": "b60205", "description": "A prerequisite prevents progress"},
    "good-first-issue": {"color": "7057ff", "description": "A bounded introduction to project contribution"},
    "type: research": {"color": "5319e7", "description": "Research filter compatibility with reference Project V2 views"},
}

ISSUE_TYPES = {
    "Program": ("purple", "Root issue coordinating delivery across epics"),
    "Epic": ("purple", "Multi-work-package outcome or product workstream"),
    "Subtask": ("gray", "Independently executable unit within a task"),
    "Research": ("blue", "Evidence gathering or upstream investigation"),
    "Decision": ("yellow", "Owner decision or architecture review gate"),
    "Documentation": ("green", "Documentation or contributor instructions"),
    "Security": ("red", "Defensive security or privacy work"),
    "Operations": ("orange", "Operational readiness or maintenance"),
}


def ensure_types(api):
    path = f"orgs/{OWNER}/issue-types"
    existing = {item["name"]: item for item in api.pages(path)}
    for name, (color, description) in ISSUE_TYPES.items():
        if name in existing:
            continue
        try:
            api.rest("POST", path, {"name": name, "description": description, "color": color,
                                    "is_enabled": True}, replay=False)
        except GitHubError as error:
            if error.status not in {403, 404}:
                raise
            print(f"Native issue types unavailable ({error.status}); using repository labels", flush=True)
            break
    return {item["name"]: item for item in api.pages(path) if item["is_enabled"]}


def inventory(api):
    base = f"repos/{REPOSITORY}"
    labels = {item["name"]: item for item in api.pages(f"{base}/labels")}
    milestones = {item["title"]: item for item in api.pages(f"{base}/milestones?state=all")}
    types = {item["name"]: item for item in api.pages(f"orgs/{OWNER}/issue-types") if item["is_enabled"]}
    return labels, milestones, types


def ensure_taxonomy(api):
    base = f"repos/{REPOSITORY}"
    labels, milestones, _ = inventory(api)
    for label, data in LABELS.items():
        if label not in labels:
            api.rest("POST", f"{base}/labels", {"name": label, **data}, replay=False)
    for title, description in MILESTONES:
        if title not in milestones:
            api.rest("POST", f"{base}/milestones", {"title": title, "description": description}, replay=False)
    types = ensure_types(api)
    labels, milestones, _ = inventory(api)
    if set(LABELS) - labels.keys() or {title for title, _ in MILESTONES} - milestones.keys():
        raise RuntimeError("Repository taxonomy failed verification")
    return labels, milestones, types
