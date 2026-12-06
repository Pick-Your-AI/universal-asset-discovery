"""Reference store and validator for UAD Software Dependencies v1 (#720, UAD-E10-WP11-T01).

Dependency edges are recorded per build (one dependency graph per ``build_id``). Rules:

* An edge carries ``kind`` (runtime, build, dev, test, peer, service), ``optional``, an
  explicit ``platform_condition``, its ``source`` lineage (source id, lockfile format and the
  locator inside it) and ``substitution`` semantics (none, alias, override, replace).
* Targets are package URLs validated by the #718 parser, or a named external service for
  ``service`` edges. A resolved version is taken only from evidence (a lockfile entry or a
  submission); when it is absent the edge records ``version_evidence: "missing"`` and no
  version is inferred from the constraint.
* Submitted, observed and inferred claims stay distinct: the same edge from two origins is
  two records and is never merged or upgraded. Traversal results are labelled inferred.
* Lockfiles are parsed as data (``json``); nothing is fetched (``resolved`` URLs are never
  read) and nothing is executed.
* Traversal is bounded by ``max_depth`` and ``max_nodes`` and reports truncation; cycles are
  reported as strongly connected components. Optional, peer and service edges never make a
  node required, and no output says that anything is installed.
* software_catalog stores package and release claims, never device installations: tenant,
  device, installation and serial keys are refused at any depth (#714 rule).

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import importlib.util
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
EDGE_NAMESPACE = uuid.UUID("3c9e1f42-7a5d-4b8e-a6f1-0d2b9c4e7a85")

KINDS = ("runtime", "build", "dev", "test", "peer", "service")
NON_REQUIRING_KINDS = frozenset({"peer", "service"})
SUBSTITUTIONS = ("none", "alias", "override", "replace")
CLAIM_ORIGINS = ("submitted", "observed", "inferred")
LOCKFILE_FORMATS = ("npm-package-lock-v3",)
ROOT = "root"
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
SERVICE_RE = re.compile(r"^[a-z][a-z0-9.+_-]{0,63}$")
MAX_DEPTH_LIMIT = 64
MAX_NODES_LIMIT = 10_000

_CATALOG = Path(__file__).resolve().parents[1]
_VERSIONS_DIR = str(_CATALOG / "versions")
if _VERSIONS_DIR not in sys.path:
    sys.path.insert(0, _VERSIONS_DIR)
from software_versions import find_forbidden_keys  # noqa: E402


def _load_purl():
    # package-identifiers uses generic basenames (purl.py, versions.py): load by path under a
    # unique module name so nothing collides on sys.path.
    name = "uad_purl_for_software_dependencies"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, _CATALOG / "package-identifiers" / "purl.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec
        spec.loader.exec_module(module)
    return sys.modules[name]


purl = _load_purl()


class DependencyRefused(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _target_key(target_purl: str, version: str | None) -> str:
    """Canonical node key: the package URL without version, plus @version when evidenced."""
    try:
        parsed = purl.parse_purl(target_purl)
    except purl.PurlError as error:
        raise DependencyRefused("invalid_target_purl") from error
    if parsed["version"] is not None or parsed["qualifiers"] or parsed["subpath"]:
        raise DependencyRefused("invalid_target_purl")  # versions come from evidence, conditions from platform_condition
    return target_purl if version is None else f"{target_purl}@{version}"


def _npm_purl(name: str) -> str:
    if name.startswith("@") and "/" in name:
        scope, package = name[1:].split("/", 1)
        return f"pkg:npm/%40{scope}/{package}"
    return f"pkg:npm/{name}"


def _platform(condition: Any) -> dict[str, list[str]] | None:
    if condition is None:
        return None
    if not isinstance(condition, dict) or set(condition) - {"os", "cpu"}:
        raise DependencyRefused("invalid_platform_condition")
    result = {"os_include": [], "os_exclude": [], "cpu_include": [], "cpu_exclude": []}
    for axis in ("os", "cpu"):
        values = condition.get(axis, [])
        if not isinstance(values, list) or not all(isinstance(v, str) and v.strip("!") for v in values):
            raise DependencyRefused("invalid_platform_condition")
        for value in values:
            bucket = f"{axis}_exclude" if value.startswith("!") else f"{axis}_include"
            result[bucket].append(value.lstrip("!"))
    return {k: sorted(v) for k, v in result.items()} if any(result.values()) else None


def _platform_matches(condition: dict | None, platform: dict) -> bool:
    if condition is None:
        return True
    for axis in ("os", "cpu"):
        value = platform.get(axis)
        if value in condition[f"{axis}_exclude"]:
            return False
        if condition[f"{axis}_include"] and value not in condition[f"{axis}_include"]:
            return False
    return True


def parse_npm_lockfile(lockfile: dict) -> list[dict]:
    """Read an npm lockfile v3 as data and return edge drafts. Never fetches or executes."""
    if not isinstance(lockfile, dict) or lockfile.get("lockfileVersion") != 3 or not isinstance(lockfile.get("packages"), dict):
        raise DependencyRefused("invalid_lockfile")
    packages = lockfile["packages"]
    overrides = packages.get("", {}).get("overrides") or lockfile.get("overrides") or {}
    drafts = []
    for location in sorted(packages):
        entry = packages[location]
        if not isinstance(entry, dict):
            raise DependencyRefused("invalid_lockfile")
        from_node = ROOT if location == "" else None
        if from_node is None:
            if entry.get("version") is None:
                continue  # an entry without version evidence declares nothing we can anchor
            from_node = _target_key(_npm_purl(entry.get("name") or location.rsplit("node_modules/", 1)[-1]), entry["version"])
        peer_meta = entry.get("peerDependenciesMeta") or {}
        groups = (("dependencies", "runtime", False), ("optionalDependencies", "runtime", True),
                  ("devDependencies", "dev", False), ("peerDependencies", "peer", None))
        for group, kind, optional in groups:
            for name, spec in sorted((entry.get(group) or {}).items()):
                if not isinstance(spec, str):
                    raise DependencyRefused("invalid_lockfile")
                substitution, real_name, constraint = {"kind": "none"}, name, spec
                if spec.startswith("npm:"):
                    alias_target = spec[4:]
                    at = alias_target.rfind("@")
                    real_name, constraint = (alias_target[:at], alias_target[at + 1:]) if at > 0 else (alias_target, "*")
                    substitution = {"kind": "alias", "declared_name": name}
                if name in overrides and isinstance(overrides[name], str):
                    substitution = {"kind": "override", "declared_constraint": constraint}
                    constraint = overrides[name]
                # npm resolution: nested node_modules first, then hoisted.
                nested = f"{location}/node_modules/{name}" if location else f"node_modules/{name}"
                resolved_at = nested if nested in packages else f"node_modules/{name}"
                target_entry = packages.get(resolved_at) or {}
                drafts.append({
                    "from_node": from_node,
                    "target": {"purl": _npm_purl(real_name)},
                    "version_constraint": constraint,
                    "resolved_version": target_entry.get("version"),
                    "kind": kind,
                    "optional": bool(peer_meta.get(name, {}).get("optional")) if optional is None else optional,
                    "platform_condition": {k: target_entry[k] for k in ("os", "cpu") if k in target_entry} or None,
                    "substitution": substitution,
                    "locator": resolved_at if target_entry else f"{location or '<root>'}:{group}.{name}",
                })
    return drafts


@dataclass
class SoftwareDependenciesStore:
    """In-memory reference store of dependency edges, one graph per build."""

    edges: dict[str, dict[str, Any]] = field(default_factory=dict)

    # -- recording ---------------------------------------------------------------------
    def _edge(self, build_id: str, draft: dict, origin: str, source: dict) -> dict:
        kind = draft.get("kind")
        if kind not in KINDS:
            raise DependencyRefused("invalid_kind")
        if not isinstance(draft.get("optional"), bool):
            raise DependencyRefused("invalid_optionality")
        target = draft.get("target") or {}
        resolved = draft.get("resolved_version")
        if resolved is not None and (not isinstance(resolved, str) or not resolved.strip()):
            raise DependencyRefused("invalid_version_evidence")
        if "service" in target:
            if kind != "service" or not SERVICE_RE.fullmatch(str(target["service"])) or set(target) != {"service"}:
                raise DependencyRefused("invalid_service_target")
            target_key = f"service:{target['service']}" + (f"@{resolved}" if resolved else "")
            target_out = {"purl": None, "service": target["service"]}
        elif set(target) == {"purl"}:
            if kind == "service":
                raise DependencyRefused("invalid_service_target")
            target_key = _target_key(target["purl"], resolved)
            target_out = {"purl": target["purl"], "service": None}
        else:
            raise DependencyRefused("invalid_target")
        substitution = draft.get("substitution") or {"kind": "none"}
        if not isinstance(substitution, dict) or substitution.get("kind") not in SUBSTITUTIONS:
            raise DependencyRefused("invalid_substitution")
        if substitution["kind"] == "replace":
            _target_key(str(substitution.get("replaced_purl")), None)  # the replaced package must be a valid package URL
        constraint = draft.get("version_constraint")
        if constraint is not None and not isinstance(constraint, str):
            raise DependencyRefused("invalid_version_constraint")
        from_node = draft.get("from_node", ROOT)
        if not isinstance(from_node, str) or not from_node:
            raise DependencyRefused("invalid_from_node")
        edge_id = str(uuid.uuid5(EDGE_NAMESPACE, "\x1f".join((build_id, from_node, target_key, kind, origin, source["source_id"]))))
        return {
            "edge_id": edge_id,
            "build_id": build_id,
            "from_node": from_node,
            "target_node": target_key,
            "target": target_out,
            "version_constraint": constraint,
            "resolved_version": resolved,
            "version_evidence": "present" if resolved is not None else "missing",
            "kind": kind,
            "optional": draft["optional"],
            "platform_condition": _platform(draft.get("platform_condition")),
            "substitution": dict(substitution),
            "claim_origin": origin,
            "source": dict(source, locator=draft.get("locator")),
        }

    def record(self, operation: dict) -> dict:
        build_id = str(operation.get("build_id") or "")
        try:
            uuid.UUID(build_id)
        except ValueError:
            return {"disposition": "refused", "reason": "invalid_build_id"}
        origin = operation.get("claim_origin")
        if origin not in CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}
        source_in = operation.get("source") or {}
        if not str(source_in.get("source_id", "")).strip() or not isinstance(source_in.get("recorded_at"), str) \
                or not ISO_DT_RE.fullmatch(source_in["recorded_at"]):
            return {"disposition": "refused", "reason": "invalid_source"}
        try:
            if "lockfile" in operation:
                fmt = operation.get("lockfile_format")
                if fmt not in LOCKFILE_FORMATS:
                    return {"disposition": "refused", "reason": "unsupported_lockfile_format"}
                drafts = parse_npm_lockfile(operation["lockfile"])
                source = {"source_id": source_in["source_id"], "source_type": "lockfile", "lockfile_format": fmt,
                          "recorded_at": source_in["recorded_at"]}
            else:
                drafts = operation.get("edges")
                if not isinstance(drafts, list) or not drafts:
                    return {"disposition": "refused", "reason": "missing_edges"}
                source = {"source_id": source_in["source_id"], "source_type": str(source_in.get("source_type", "submission")),
                          "lockfile_format": None, "recorded_at": source_in["recorded_at"]}
            built = [self._edge(build_id, d if isinstance(d, dict) else {}, origin, source) for d in drafts]
        except DependencyRefused as error:
            return {"disposition": "refused", "reason": error.reason}
        ids = [e["edge_id"] for e in built]
        if len(set(ids)) != len(ids) or any(i in self.edges for i in ids):
            return {"disposition": "refused", "reason": "duplicate_edge"}
        for edge in built:  # atomic: stored only after every edge validated
            self.edges[edge["edge_id"]] = {"contract_version": CONTRACT_VERSION, "collection": COLLECTION, "edge": edge}
        return {"disposition": "accepted", "reason": "ok", "edge_ids": sorted(ids),
                "missing_version_evidence": sorted({e["target_node"] for e in built if e["version_evidence"] == "missing"})}

    # -- traversal -----------------------------------------------------------------------
    def traverse(self, operation: dict) -> dict:
        build_id = str(operation.get("build_id") or "")
        max_depth, max_nodes = operation.get("max_depth"), operation.get("max_nodes")
        for value, limit in ((max_depth, MAX_DEPTH_LIMIT), (max_nodes, MAX_NODES_LIMIT)):
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= limit:
                return {"disposition": "refused", "reason": "invalid_traversal_bounds"}
        kinds = set(operation.get("kinds", ["runtime"]))
        if not kinds <= set(KINDS):
            return {"disposition": "refused", "reason": "invalid_kind"}
        origins = set(operation.get("claim_origins", CLAIM_ORIGINS))
        platform = operation.get("platform")
        if platform is not None and (not isinstance(platform, dict) or set(platform) - {"os", "cpu"}):
            return {"disposition": "refused", "reason": "invalid_platform"}
        edges = sorted((r["edge"] for r in self.edges.values()
                        if r["edge"]["build_id"] == build_id and r["edge"]["claim_origin"] in origins),
                       key=lambda e: (e["from_node"], e["target_node"], e["kind"], e["edge_id"]))
        if not edges:
            return {"disposition": "refused", "reason": "no_edges_for_build"}

        def label(edge):
            if edge["kind"] not in kinds and edge["kind"] not in NON_REQUIRING_KINDS:
                return None
            if platform is not None and not _platform_matches(edge["platform_condition"], platform):
                return "excluded"
            if edge["optional"] or edge["kind"] in NON_REQUIRING_KINDS:
                return "optional"
            if edge["platform_condition"] is not None and platform is None:
                return "conditional"
            return "required"

        labelled = [(e, label(e)) for e in edges]
        truncated = set()

        def reach(allowed):
            seen, frontier, depth = set(), [ROOT], 0
            while frontier:
                if depth == max_depth:
                    if any(e["from_node"] in frontier and lab in allowed and e["target_node"] not in seen for e, lab in labelled):
                        truncated.add("max_depth")
                    break
                nxt = []
                for edge, lab in labelled:
                    if lab in allowed and edge["from_node"] in frontier and edge["target_node"] not in seen \
                            and edge["target_node"] != ROOT:
                        if len(seen) >= max_nodes:
                            truncated.add("max_nodes")
                            return seen
                        seen.add(edge["target_node"])
                        nxt.append(edge["target_node"])
                frontier, depth = sorted(set(nxt)), depth + 1
            return seen

        required = reach({"required"})
        conditional = reach({"required", "conditional"}) - required
        reached = reach({"required", "conditional", "optional"})
        optional = reached - required - conditional
        everything = reached | {ROOT}
        excluded = {e["target_node"] for e, lab in labelled if lab == "excluded" and e["from_node"] in everything} - reached
        unresolved = sorted({e["target_node"] for e, lab in labelled if lab and lab != "excluded"
                             and e["target_node"] in reached and e["version_evidence"] == "missing"})
        return {"disposition": "accepted", "reason": "ok", "claim_origin": "inferred",
                "required": sorted(required), "conditional": sorted(conditional), "optional": sorted(optional),
                "excluded_by_platform": sorted(excluded), "unresolved": unresolved,
                "cycles": _cycles([(e["from_node"], e["target_node"]) for e, lab in labelled
                                   if lab and lab != "excluded" and e["from_node"] in everything and e["target_node"] in everything]),
                "truncated": sorted(truncated)}

    def apply(self, operation: dict) -> dict:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        op_type = operation.get("operation")
        if op_type == "record_dependencies":
            return self.record(operation)
        if op_type == "traverse":
            return self.traverse(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}


def _cycles(pairs: list[tuple[str, str]]) -> list[list[str]]:
    """Strongly connected components with more than one node, or a self-loop (iterative Tarjan)."""
    graph: dict[str, list[str]] = {}
    for a, b in pairs:
        graph.setdefault(a, []).append(b)
        graph.setdefault(b, [])
    index, low, on_stack, stack, result, counter = {}, {}, set(), [], [], 0
    for start in sorted(graph):
        if start in index:
            continue
        work = [(start, iter(sorted(graph[start])))]
        index[start] = low[start] = counter; counter += 1
        stack.append(start); on_stack.add(start)
        while work:
            node, children = work[-1]
            child = next(children, None)
            if child is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    component = []
                    while True:
                        top = stack.pop(); on_stack.discard(top); component.append(top)
                        if top == node:
                            break
                    if len(component) > 1 or node in graph[node]:
                        result.append(sorted(component))
            elif child not in index:
                index[child] = low[child] = counter; counter += 1
                stack.append(child); on_stack.add(child)
                work.append((child, iter(sorted(graph[child]))))
            elif child in on_stack:
                low[node] = min(low[node], index[child])
    return sorted(result)
