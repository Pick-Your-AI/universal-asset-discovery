"""Lock-bound dependency checking, advisory provenance, and remediation verifier (UAD-E16-WP16-T01 / #1218).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP16 (#1202) & UAD-E16-WP16-T01 (#1218): Exact lockfile SHA-256
    digest binding, pinned offline advisory snapshot provenance, visibility of
    unresolved scans, and distinct production vs. development scopes.
  - UAD-E16-WP16-T01-ST01 (#1245): Component lockfile inventory validation,
    package-manager resolution metadata, distinct multi-version package nodes
    preserving parent edges, and diamond dependency graph traversal.
  - UAD-E16-WP16-T01-ST02 (#1246): Snapshot-to-snapshot remediation evidence
    verification with scoped patch boundary checks, test scope verification,
    residual advisory state tracking, and denial of false-fix claims when an
    affected version remains unchanged or still vulnerable.
  - Architectural constraints: Three-collection isolation (no user_data or unit
    identifiers in dependency/catalog metadata), explicit unverified fields, and
    separate opt-in gating for optional compute scopes.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import re
from typing import Any


SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
SNAPSHOT_REF_RE = re.compile(
    r"^snapshot://[a-z0-9-]+/[0-9]{4}-[0-9]{2}-[0-9]{2}/[a-z0-9._-]+$"
)

VALID_SCOPES = frozenset({"production", "development", "build", "optional_compute"})
VALID_RESIDUAL_STATES = frozenset(
    {
        "resolved",
        "mitigated_scope_excluded",
        "partially_resolved",
        "unchanged_still_vulnerable",
    }
)
FORBIDDEN_USER_UNIT_KEYS = frozenset(
    {
        "device_id",
        "tenant_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
    }
)
ALLOWED_COLLECTION_BOUNDARIES = frozenset(
    {
        "software_catalog_and_release_integrity",
        "software_catalog_only",
        "release_integrity_no_user_data",
    }
)


class DependencyCheckReasonCode(str, Enum):
    MISSING_LOCKFILE_DIGEST = "missing_lockfile_digest"
    LOCKFILE_DIGEST_MISMATCH = "lockfile_digest_mismatch"
    UNPINNED_ADVISORY_SNAPSHOT = "unpinned_advisory_snapshot"
    ADVISORY_SNAPSHOT_DIGEST_MISMATCH = "advisory_snapshot_digest_mismatch"
    ADVISORY_SNAPSHOT_UNAVAILABLE = "advisory_snapshot_unavailable"
    UNRESOLVED_DEPENDENCY_NODE = "unresolved_dependency_node"
    DUPLICATE_NODE_COLLISION = "duplicate_node_collision"
    SCOPE_BOUNDARY_VIOLATION = "scope_boundary_violation"
    REMEDIATION_UNCHANGED_VERSION = "remediation_unchanged_version"
    REMEDIATION_STILL_AFFECTED = "remediation_still_affected"
    REMEDIATION_LOCKFILE_UNCHANGED = "remediation_lockfile_unchanged"
    REMEDIATION_OUT_OF_SCOPE = "remediation_out_of_scope"
    REMEDIATION_INSUFFICIENT_TEST_SCOPE = "remediation_insufficient_test_scope"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    COMPUTE_OPT_IN_REQUIRED = "compute_opt_in_required"


class DependencyCheckError(Exception):
    """Fail-closed validation or boundary error with deterministic reason code."""

    def __init__(self, reason_code: DependencyCheckReasonCode, detail: str) -> None:
        super().__init__(f"{reason_code.value}: {detail}")
        self.reason_code = reason_code
        self.detail = detail

    def to_dict(self) -> dict[str, str]:
        return {"reason_code": self.reason_code.value, "detail": self.detail}


def compute_canonical_sha256(payload: Any) -> str:
    """Compute a deterministic lowercase hex SHA-256 over canonical JSON."""
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def parse_semver(version: str) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse a strict SemVer string into a comparable sort key."""
    if not isinstance(version, str):
        raise ValueError(f"version must be str, got {type(version).__name__}")
    match = SEMVER_RE.fullmatch(version.strip())
    if not match:
        raise ValueError(f"invalid semver version: {version!r}")
    major = int(match.group("major"))
    minor = int(match.group("minor"))
    patch = int(match.group("patch"))
    pre = match.group("pre")
    if pre is None:
        return (major, minor, patch, 1, ())
    parts: list[tuple[int, int | str]] = []
    for token in pre.split("."):
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return (major, minor, patch, 0, tuple(parts))


def version_satisfies_range(version: str, range_expr: str) -> bool:
    """Evaluate a comma-separated SemVer constraint (e.g. '>= 1.0.0, < 1.0.4')."""
    v_key = parse_semver(version)
    clauses = [c.strip() for c in range_expr.split(",") if c.strip()]
    if not clauses:
        raise ValueError("empty version range expression")
    for clause in clauses:
        matched = False
        for op in ("<=", ">=", "==", "!=", "<", ">"):
            if clause.startswith(op):
                target_key = parse_semver(clause[len(op) :].strip())
                matched = True
                if op == "<=" and not (v_key <= target_key):
                    return False
                if op == ">=" and not (v_key >= target_key):
                    return False
                if op == "==" and not (v_key == target_key):
                    return False
                if op == "!=" and not (v_key != target_key):
                    return False
                if op == "<" and not (v_key < target_key):
                    return False
                if op == ">" and not (v_key > target_key):
                    return False
                break
        if not matched:
            raise ValueError(f"unsupported constraint clause: {clause!r}")
    return True


def assert_collection_boundary(payload: Any, path: str = "$") -> None:
    """Reject any user_data or physical unit identifiers inside dependency artifacts."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in FORBIDDEN_USER_UNIT_KEYS:
                raise DependencyCheckError(
                    DependencyCheckReasonCode.COLLECTION_BOUNDARY_VIOLATION,
                    f"forbidden user/unit field '{key}' at {path}",
                )
            assert_collection_boundary(value, f"{path}.{key}")
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            assert_collection_boundary(item, f"{path}[{idx}]")


def canonical_lockfile_body(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return the canonical lockfile body covered by `lockfile_digest_sha256`."""
    return {
        "component_id": snapshot["component_id"],
        "package_manager": snapshot["package_manager"],
        "lockfile_format": snapshot["lockfile_format"],
        "lockfile_schema_version": snapshot["lockfile_schema_version"],
        "resolution_algorithm": snapshot["resolution_algorithm"],
        "roots": snapshot["roots"],
        "nodes": snapshot["nodes"],
    }


def canonical_advisory_snapshot_body(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return the canonical advisory snapshot body covered by its SHA-256 digest."""
    return {
        "advisory_snapshot_ref": snapshot["advisory_snapshot_ref"],
        "pinned_at": snapshot["pinned_at"],
        "source_feed": snapshot["source_feed"],
        "advisories": snapshot["advisories"],
    }


def validate_lock_inventory_entry(entry: dict[str, Any]) -> None:
    """Validate component lockfile inventory metadata and architectural boundaries."""
    assert_collection_boundary(entry)
    required = (
        "component_id",
        "package_manager",
        "lockfile_path",
        "lockfile_format",
        "resolution_algorithm",
        "root_scopes",
        "collection_boundary",
        "compute_opt_in_required",
    )
    for field_name in required:
        if field_name not in entry:
            raise DependencyCheckError(
                DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
                f"missing inventory field '{field_name}'",
            )
    if entry["collection_boundary"] not in ALLOWED_COLLECTION_BOUNDARIES:
        raise DependencyCheckError(
            DependencyCheckReasonCode.COLLECTION_BOUNDARY_VIOLATION,
            f"invalid collection_boundary '{entry['collection_boundary']}'",
        )
    scopes = entry["root_scopes"]
    if not isinstance(scopes, list) or not scopes:
        raise DependencyCheckError(
            DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
            "root_scopes must be a non-empty list",
        )
    for scope in scopes:
        if scope not in VALID_SCOPES:
            raise DependencyCheckError(
                DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
                f"unsupported root scope '{scope}'",
            )
    if "optional_compute" in scopes and not entry["compute_opt_in_required"]:
        raise DependencyCheckError(
            DependencyCheckReasonCode.COMPUTE_OPT_IN_REQUIRED,
            "optional_compute root scope requires compute_opt_in_required=true",
        )


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    package_name: str
    ecosystem: str
    resolved_version: str | None
    scope: str
    parent_ids: tuple[str, ...]
    resolved_digest_sha256: str | None
    resolution_state: str
    unverified_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class AdvisoryFinding:
    advisory_id: str
    source_feed: str
    advisory_snapshot_ref: str
    advisory_snapshot_digest_sha256: str
    package_name: str
    ecosystem: str
    resolved_version: str
    scope: str
    node_id: str
    severity: str
    affected_range: str
    fixed_version: str | None
    provenance_status: str
    affected_paths: tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class ScanReport:
    snapshot_id: str
    component_id: str
    target_scope: str
    lockfile_digest_sha256: str | None
    advisory_snapshot_ref: str | None
    advisory_snapshot_digest_sha256: str | None
    scan_status: str
    release_gate_blocked: bool
    unresolved_visible: bool
    unresolved_reasons: tuple[str, ...]
    unresolved_nodes: tuple[str, ...]
    unverified_fields: tuple[str, ...]
    traversed_nodes: tuple[GraphNode, ...]
    findings: tuple[AdvisoryFinding, ...]


class DependencyGraph:
    """Directed lock-bound dependency graph keeping multi-version nodes distinct."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        assert_collection_boundary(snapshot)
        self.snapshot = snapshot
        self.roots: dict[str, list[str]] = dict(snapshot.get("roots", {}))
        self.nodes_by_id: dict[str, GraphNode] = {}

        for raw in snapshot.get("nodes", []):
            node_id = raw["node_id"]
            if node_id in self.nodes_by_id:
                raise DependencyCheckError(
                    DependencyCheckReasonCode.DUPLICATE_NODE_COLLISION,
                    f"duplicate node_id '{node_id}'",
                )
            scope = raw["scope"]
            if scope not in VALID_SCOPES:
                raise DependencyCheckError(
                    DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
                    f"invalid node scope '{scope}' on '{node_id}'",
                )
            self.nodes_by_id[node_id] = GraphNode(
                node_id=node_id,
                package_name=raw["package_name"],
                ecosystem=raw["ecosystem"],
                resolved_version=raw.get("resolved_version"),
                scope=scope,
                parent_ids=tuple(raw.get("parent_ids", ())),
                resolved_digest_sha256=raw.get("resolved_digest_sha256"),
                resolution_state=raw.get("resolution_state", "resolved"),
                unverified_fields=tuple(raw.get("unverified_fields", ())),
            )

        # Build forward parent -> children index for deterministic traversal.
        self.children_by_parent: dict[str, list[str]] = {
            nid: [] for nid in self.nodes_by_id
        }
        for node in self.nodes_by_id.values():
            for pid in node.parent_ids:
                if pid not in self.nodes_by_id:
                    raise DependencyCheckError(
                        DependencyCheckReasonCode.UNRESOLVED_DEPENDENCY_NODE,
                        f"node '{node.node_id}' references missing parent '{pid}'",
                    )
                self.children_by_parent[pid].append(node.node_id)

    def traverse_scope(
        self,
        scope: str,
        *,
        compute_opt_in_granted: bool = False,
    ) -> list[GraphNode]:
        """Traverse all reachable nodes from roots for `scope` (or 'all')."""
        if scope == "optional_compute" and not compute_opt_in_granted:
            raise DependencyCheckError(
                DependencyCheckReasonCode.COMPUTE_OPT_IN_REQUIRED,
                "optional_compute scope traversal requires explicit opt-in",
            )
        if scope == "all":
            target_scopes = [
                s for s in self.roots if s != "optional_compute" or compute_opt_in_granted
            ]
        else:
            if scope not in VALID_SCOPES:
                raise DependencyCheckError(
                    DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
                    f"unknown scope '{scope}'",
                )
            target_scopes = [scope] if scope in self.roots else []

        visited: set[str] = set()
        ordered: list[GraphNode] = []
        queue: deque[str] = deque()

        for sc in target_scopes:
            for root_id in self.roots.get(sc, []):
                if root_id not in self.nodes_by_id:
                    raise DependencyCheckError(
                        DependencyCheckReasonCode.UNRESOLVED_DEPENDENCY_NODE,
                        f"root '{root_id}' missing from lock nodes",
                    )
                if root_id not in visited:
                    visited.add(root_id)
                    queue.append(root_id)

        while queue:
            current_id = queue.popleft()
            current_node = self.nodes_by_id[current_id]
            ordered.append(current_node)
            for child_id in self.children_by_parent.get(current_id, []):
                child_node = self.nodes_by_id[child_id]
                if scope != "all" and child_node.scope != scope:
                    continue
                if child_id not in visited:
                    visited.add(child_id)
                    queue.append(child_id)

        return ordered

    def all_root_paths(self, target_node_id: str, scope: str) -> tuple[tuple[str, ...], ...]:
        """Return every distinct parent chain from a root in `scope` down to `target_node_id`."""
        if target_node_id not in self.nodes_by_id:
            return ()
        root_set = set(
            self.roots.get(scope, [])
            if scope != "all"
            else [nid for sc in self.roots.values() for nid in sc]
        )
        paths: list[tuple[str, ...]] = []

        def _walk(node_id: str, suffix: tuple[str, ...], seen: set[str]) -> None:
            node = self.nodes_by_id[node_id]
            if scope != "all" and node.scope != scope:
                return
            next_suffix = (node_id, *suffix)
            if node_id in root_set and not node.parent_ids:
                paths.append(next_suffix)
                return
            if node_id in root_set:
                paths.append(next_suffix)
            for pid in node.parent_ids:
                if pid in seen:
                    continue
                _walk(pid, next_suffix, seen | {pid})

        _walk(target_node_id, (), {target_node_id})
        return tuple(sorted(set(paths)))


def verify_advisory_snapshot(
    advisory_snapshot: dict[str, Any] | None,
) -> tuple[bool, list[str]]:
    """Verify offline advisory snapshot pinning and digest without network access."""
    if advisory_snapshot is None:
        return False, [DependencyCheckReasonCode.ADVISORY_SNAPSHOT_UNAVAILABLE.value]
    assert_collection_boundary(advisory_snapshot)
    reasons: list[str] = []
    ref = advisory_snapshot.get("advisory_snapshot_ref")
    digest = advisory_snapshot.get("advisory_snapshot_digest_sha256")
    pinned = advisory_snapshot.get("pinned", True)
    if not pinned or not isinstance(ref, str) or not SNAPSHOT_REF_RE.fullmatch(ref):
        reasons.append(DependencyCheckReasonCode.UNPINNED_ADVISORY_SNAPSHOT.value)
    if not isinstance(digest, str) or not SHA256_HEX_RE.fullmatch(digest):
        reasons.append(DependencyCheckReasonCode.UNPINNED_ADVISORY_SNAPSHOT.value)
    elif compute_canonical_sha256(canonical_advisory_snapshot_body(advisory_snapshot)) != digest:
        reasons.append(DependencyCheckReasonCode.ADVISORY_SNAPSHOT_DIGEST_MISMATCH.value)
    return len(reasons) == 0, list(dict.fromkeys(reasons))


def scan_lock_snapshot(
    lock_snapshot: dict[str, Any],
    advisory_snapshot: dict[str, Any] | None,
    *,
    scope: str = "production",
    compute_opt_in_granted: bool = False,
) -> ScanReport:
    """Run deterministic offline dependency & advisory checking on a lock snapshot."""
    assert_collection_boundary(lock_snapshot)
    lock_digest = lock_snapshot.get("lockfile_digest_sha256")
    unresolved_reasons: list[str] = []
    unresolved_nodes: list[str] = []
    unverified_fields: set[str] = set()

    if not isinstance(lock_digest, str) or not SHA256_HEX_RE.fullmatch(lock_digest):
        unresolved_reasons.append(DependencyCheckReasonCode.MISSING_LOCKFILE_DIGEST.value)
        unverified_fields.add("lockfile_digest_sha256")
    else:
        actual_digest = compute_canonical_sha256(canonical_lockfile_body(lock_snapshot))
        if actual_digest != lock_digest:
            unresolved_reasons.append(
                DependencyCheckReasonCode.LOCKFILE_DIGEST_MISMATCH.value
            )
            unverified_fields.add("lockfile_digest_sha256")

    adv_ok, adv_reasons = verify_advisory_snapshot(advisory_snapshot)
    if not adv_ok:
        unresolved_reasons.extend(adv_reasons)
        unverified_fields.add("advisory_snapshot_digest_sha256")

    graph = DependencyGraph(lock_snapshot)
    traversed = graph.traverse_scope(
        scope, compute_opt_in_granted=compute_opt_in_granted
    )

    for node in traversed:
        if (
            node.resolution_state != "resolved"
            or not node.resolved_version
            or not node.resolved_digest_sha256
        ):
            unresolved_nodes.append(node.node_id)
            unverified_fields.update(node.unverified_fields or ("resolved_version",))
            if (
                DependencyCheckReasonCode.UNRESOLVED_DEPENDENCY_NODE.value
                not in unresolved_reasons
            ):
                unresolved_reasons.append(
                    DependencyCheckReasonCode.UNRESOLVED_DEPENDENCY_NODE.value
                )

    findings: list[AdvisoryFinding] = []
    if adv_ok and advisory_snapshot is not None:
        advisories = advisory_snapshot.get("advisories", [])
        adv_ref = advisory_snapshot["advisory_snapshot_ref"]
        adv_digest = advisory_snapshot["advisory_snapshot_digest_sha256"]
        for node in traversed:
            if node.resolution_state != "resolved" or not node.resolved_version:
                continue
            for adv in advisories:
                if (
                    adv["package_name"] == node.package_name
                    and adv["ecosystem"] == node.ecosystem
                    and version_satisfies_range(
                        node.resolved_version, adv["affected_range"]
                    )
                ):
                    findings.append(
                        AdvisoryFinding(
                            advisory_id=adv["advisory_id"],
                            source_feed=advisory_snapshot["source_feed"],
                            advisory_snapshot_ref=adv_ref,
                            advisory_snapshot_digest_sha256=adv_digest,
                            package_name=node.package_name,
                            ecosystem=node.ecosystem,
                            resolved_version=node.resolved_version,
                            scope=node.scope,
                            node_id=node.node_id,
                            severity=adv["severity"],
                            affected_range=adv["affected_range"],
                            fixed_version=adv.get("fixed_version"),
                            provenance_status="verified_pinned",
                            affected_paths=graph.all_root_paths(node.node_id, scope),
                        )
                    )

    if unresolved_reasons:
        scan_status = "unresolved"
        release_gate_blocked = True
        unresolved_visible = True
    elif findings:
        scan_status = "vulnerable"
        release_gate_blocked = True
        unresolved_visible = False
    else:
        scan_status = "verified_clean"
        release_gate_blocked = False
        unresolved_visible = False

    return ScanReport(
        snapshot_id=lock_snapshot["snapshot_id"],
        component_id=lock_snapshot["component_id"],
        target_scope=scope,
        lockfile_digest_sha256=lock_digest,
        advisory_snapshot_ref=(
            advisory_snapshot.get("advisory_snapshot_ref")
            if advisory_snapshot is not None
            else None
        ),
        advisory_snapshot_digest_sha256=(
            advisory_snapshot.get("advisory_snapshot_digest_sha256")
            if advisory_snapshot is not None
            else None
        ),
        scan_status=scan_status,
        release_gate_blocked=release_gate_blocked,
        unresolved_visible=unresolved_visible,
        unresolved_reasons=tuple(dict.fromkeys(unresolved_reasons)),
        unresolved_nodes=tuple(unresolved_nodes),
        unverified_fields=tuple(sorted(unverified_fields)),
        traversed_nodes=tuple(traversed),
        findings=tuple(findings),
    )


@dataclass(frozen=True)
class RemediationVerification:
    remedy_id: str
    accepted: bool
    reason_codes: tuple[str, ...]
    before_versions: tuple[str, ...]
    after_versions: tuple[str, ...]
    test_scope: tuple[str, ...]
    residual_advisory_state: str


def verify_remediation(
    *,
    remedy: dict[str, Any],
    before_snapshot: dict[str, Any],
    after_snapshot: dict[str, Any],
    advisory_snapshot: dict[str, Any],
    compute_opt_in_granted: bool = False,
) -> RemediationVerification:
    """Compare two lock snapshots and verify remediation claims fail closed."""
    assert_collection_boundary(remedy)
    intended_scope = remedy["intended_scope"]
    if intended_scope not in VALID_SCOPES:
        raise DependencyCheckError(
            DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
            f"invalid intended_scope '{intended_scope}'",
        )
    if intended_scope == "optional_compute" and not compute_opt_in_granted:
        raise DependencyCheckError(
            DependencyCheckReasonCode.COMPUTE_OPT_IN_REQUIRED,
            "optional_compute remediation requires explicit opt-in",
        )

    residual_state = remedy["residual_advisory_state"]
    if residual_state not in VALID_RESIDUAL_STATES:
        raise DependencyCheckError(
            DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION,
            f"invalid residual_advisory_state '{residual_state}'",
        )

    test_scope = tuple(remedy.get("test_scope", ()))
    advisory_id = remedy["advisory_id"]
    package_name = remedy["package_name"]
    ecosystem = remedy["ecosystem"]
    allowed_boundary = set(remedy.get("allowed_boundary_packages", [package_name]))

    before_report = scan_lock_snapshot(
        before_snapshot,
        advisory_snapshot,
        scope=intended_scope,
        compute_opt_in_granted=compute_opt_in_granted,
    )
    after_report = scan_lock_snapshot(
        after_snapshot,
        advisory_snapshot,
        scope=intended_scope,
        compute_opt_in_granted=compute_opt_in_granted,
    )

    before_versions = tuple(
        sorted(
            {
                n.resolved_version
                for n in before_report.traversed_nodes
                if n.package_name == package_name
                and n.ecosystem == ecosystem
                and n.resolved_version
            }
        )
    )
    after_versions = tuple(
        sorted(
            {
                n.resolved_version
                for n in after_report.traversed_nodes
                if n.package_name == package_name
                and n.ecosystem == ecosystem
                and n.resolved_version
            }
        )
    )

    reasons: list[str] = []

    if intended_scope not in test_scope or not remedy.get("test_results_passed", False):
        reasons.append(
            DependencyCheckReasonCode.REMEDIATION_INSUFFICIENT_TEST_SCOPE.value
        )

    # Detect out-of-scope or unintended dependency mutations outside allowed_boundary.
    def _versions_by_pkg_scope(
        snapshot: dict[str, Any],
    ) -> dict[tuple[str, str, str], tuple[str | None, ...]]:
        grouped: dict[tuple[str, str, str], list[str | None]] = {}
        for n in DependencyGraph(snapshot).traverse_scope(
            "all", compute_opt_in_granted=compute_opt_in_granted
        ):
            grouped.setdefault((n.package_name, n.ecosystem, n.scope), []).append(
                n.resolved_version
            )
        return {
            key: tuple(sorted(vals, key=lambda v: v or ""))
            for key, vals in grouped.items()
        }

    before_map = _versions_by_pkg_scope(before_snapshot)
    after_map = _versions_by_pkg_scope(after_snapshot)
    for key in set(before_map) | set(after_map):
        pkg, _eco, sc = key
        if before_map.get(key) != after_map.get(key):
            if pkg not in allowed_boundary or sc != intended_scope:
                reasons.append(
                    DependencyCheckReasonCode.REMEDIATION_OUT_OF_SCOPE.value
                )
                break

    after_still_affected = any(
        f.advisory_id == advisory_id and f.package_name == package_name
        for f in after_report.findings
    )

    if residual_state == "resolved":
        if (
            before_report.lockfile_digest_sha256
            == after_report.lockfile_digest_sha256
        ):
            reasons.append(
                DependencyCheckReasonCode.REMEDIATION_LOCKFILE_UNCHANGED.value
            )
        if before_versions == after_versions and after_still_affected:
            reasons.append(
                DependencyCheckReasonCode.REMEDIATION_UNCHANGED_VERSION.value
            )
        if after_still_affected:
            reasons.append(
                DependencyCheckReasonCode.REMEDIATION_STILL_AFFECTED.value
            )
        if after_report.scan_status == "unresolved":
            reasons.extend(after_report.unresolved_reasons)

    deduped = tuple(dict.fromkeys(reasons))
    return RemediationVerification(
        remedy_id=remedy["remedy_id"],
        accepted=len(deduped) == 0,
        reason_codes=deduped,
        before_versions=before_versions,
        after_versions=after_versions,
        test_scope=test_scope,
        residual_advisory_state=residual_state,
    )


def _extract_marked_table(
    doc_text: str, marker: str, expected_cols: int
) -> list[list[str]]:
    match = re.search(
        rf"<!-- BEGIN {re.escape(marker)} -->\s*(.*?)\s*<!-- END {re.escape(marker)} -->",
        doc_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError(f"missing '{marker}' markers in markdown")
    lines = [
        ln.strip() for ln in match.group(1).splitlines() if ln.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise ValueError(f"table '{marker}' has fewer than 3 lines")
    rows: list[list[str]] = []
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != expected_cols:
            raise ValueError(f"unexpected column count in '{marker}' row: {line}")
        rows.append(cells)
    return rows


def parse_lock_inventory_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited lock-inventory table from docs/security/dependency-scanning.md."""
    rows = _extract_marked_table(doc_text, "lock-inventory", expected_cols=8)
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        parsed.append(
            {
                "component_id": cells[0],
                "package_manager": cells[1],
                "lockfile_path": cells[2],
                "lockfile_format": cells[3],
                "resolution_algorithm": cells[4],
                "root_scopes": [s.strip() for s in cells[5].split(",") if s.strip()],
                "collection_boundary": cells[6],
                "compute_opt_in_required": cells[7] == "true",
            }
        )
    return parsed


def parse_reason_codes_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited reason-codes table from docs/security/dependency-scanning.md."""
    rows = _extract_marked_table(doc_text, "reason-codes", expected_cols=3)
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        parsed.append(
            {
                "reason_code": cells[0],
                "fail_closed": cells[1] == "true",
                "trigger_condition": cells[2],
            }
        )
    return parsed
