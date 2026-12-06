"""Software deduplication contract (UAD-E10-WP18-T01, #727).

Stages evidence-backed merges by stable product/package maps, retains
version/build identity, and provides redirects with undo history. Standard
library only; Python 3.12+.

Rules:

* Exact duplicate imports are idempotent (same product_id + same content).
  A fork, repack or unrelated edition is a distinct product and is never
  collapsed by normalized name.
* A merge is evidence-backed and staged (never auto-applied); a contradictory
  publisher is refused unless the evidence kind authorizes it.
* Redirects are cycle-checked; an undo reverts a merge and restores the
  source, keeping any dependent observation reference valid.
* software_catalog never stores device installations: tenant, device,
  installation, serial and user keys are refused at any depth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
MATCH_REVISION = "1.0.0"

VALID_CLAIM_ORIGINS = {"submitted", "observed", "inferred"}
EVIDENCE_KINDS = {"publisher_acquisition", "fork_of", "duplicate_feed"}

FORBIDDEN_KEYS = {
    "serial_number",
    "unit_serial",
    "physical_serial",
    "device_id",
    "device_uuid",
    "tenant_id",
    "user_id",
    "principal_id",
    "enrollment_id",
    "installation_id",
    "installed_at",
    "installed_on",
    "host_id",
    "hostname",
    "mac_address",
    "raw_value",
    "raw_payload",
}

FORBIDDEN_KEY_SUBSTRINGS = ("serial", "install")


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect device installation, unit serial, or tenant keys."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if (key in FORBIDDEN_KEYS or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS)) and value is not None:
                found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


@dataclass(frozen=True)
class ProductRecord:
    """One deduplication identity record (version/build retained)."""

    product_id: str
    name: str
    publisher_id: str
    ecosystem: str
    version_id: str
    build_id: str | None
    claim_origin: str


@dataclass
class SoftwareDeduplicator:
    """Append-only deduplication store with staged merges, redirects and undo."""

    records: dict[str, ProductRecord] = field(default_factory=dict)
    merges: list[dict] = field(default_factory=list)
    redirects: dict[str, str] = field(default_factory=dict)
    undo_history: list[dict] = field(default_factory=list)
    _counter = 0

    def _resolve(self, product_id: str) -> str:
        """Follow redirects to the canonical product id."""
        seen = set()
        current = product_id
        while current in self.redirects:
            if current in seen:
                break  # cycle already refused at apply time
            seen.add(current)
            current = self.redirects[current]
        return current

    def import_record(self, operation: dict) -> dict:
        product_id = str(operation.get("product_id") or "")
        name = operation.get("name")
        publisher_id = str(operation.get("publisher_id") or "")
        ecosystem = operation.get("ecosystem")
        version_id = str(operation.get("version_id") or "")
        build_id = operation.get("build_id")
        claim_origin = operation.get("claim_origin")

        if not product_id or not isinstance(name, str) or not name.strip() or not publisher_id or not ecosystem or not version_id:
            return {"disposition": "refused", "reason": "invalid_record_shape"}
        if claim_origin not in VALID_CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}

        record = ProductRecord(product_id, name, publisher_id, ecosystem, version_id, build_id, claim_origin)
        existing = self.records.get(product_id)
        if existing is not None:
            if existing == record:
                return {"disposition": "accepted", "reason": "duplicate", "record": record}
            return {"disposition": "refused", "reason": "product_id_conflict"}

        self.records[product_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def stage_merge(self, operation: dict) -> dict:
        source_id = operation.get("source_id")
        target_id = operation.get("target_id")
        evidence = operation.get("evidence")

        if not source_id or not target_id or source_id == target_id:
            return {"disposition": "refused", "reason": "invalid_merge_shape"}
        if source_id not in self.records or target_id not in self.records:
            return {"disposition": "refused", "reason": "unknown_product"}
        if not isinstance(evidence, dict) or evidence.get("kind") not in EVIDENCE_KINDS:
            return {"disposition": "refused", "reason": "missing_evidence"}

        source = self.records[source_id]
        target = self.records[target_id]
        if source.publisher_id != target.publisher_id and evidence.get("kind") not in ("publisher_acquisition", "fork_of"):
            return {"disposition": "refused", "reason": "contradictory_publisher"}

        self._counter += 1
        merge_id = f"merge-{self._counter}"
        self.merges.append({
            "merge_id": merge_id,
            "source_id": source_id,
            "target_id": target_id,
            "evidence": dict(evidence),
            "status": "staged",
            "retained": {"version_id": source.version_id, "build_id": source.build_id},
        })
        return {"disposition": "accepted", "reason": "ok", "merge_id": merge_id, "status": "staged"}

    def apply_redirect(self, operation: dict) -> dict:
        source_id = operation.get("source_id")
        target_id = operation.get("target_id")
        if not source_id or not target_id or source_id == target_id:
            return {"disposition": "refused", "reason": "invalid_redirect_shape"}
        if source_id not in self.records or target_id not in self.records:
            return {"disposition": "refused", "reason": "unknown_product"}

        # Cycle detection: following redirects from target must never reach source.
        current = target_id
        visited = set()
        while current in self.redirects:
            if current == source_id:
                return {"disposition": "refused", "reason": "redirect_cycle"}
            if current in visited:
                return {"disposition": "refused", "reason": "redirect_cycle"}
            visited.add(current)
            current = self.redirects[current]
        if current == source_id:
            return {"disposition": "refused", "reason": "redirect_cycle"}

        self.redirects[source_id] = target_id
        return {"disposition": "accepted", "reason": "ok", "canonical_id": target_id}

    def undo(self, operation: dict) -> dict:
        merge_id = operation.get("merge_id")
        merge = next((m for m in self.merges if m["merge_id"] == merge_id), None)
        if merge is None:
            return {"disposition": "refused", "reason": "unknown_merge"}

        source_id = merge["source_id"]
        target_id = merge["target_id"]
        if self.redirects.get(source_id) == target_id:
            self.redirects.pop(source_id, None)
        self.undo_history.append({
            "undo_id": f"undo-{len(self.undo_history) + 1}",
            "merge_id": merge_id,
            "source_id": source_id,
            "target_id": target_id,
        })
        merge["status"] = "reverted"
        return {"disposition": "accepted", "reason": "ok", "restored": source_id}

    def canonical(self, product_id: str) -> str:
        return self._resolve(product_id)

    def apply(self, operation: dict) -> dict:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {
                "disposition": "refused",
                "reason": "forbidden_installation_or_tenant_data",
                "forbidden_fields": forbidden,
            }
        op_type = operation.get("operation", "import_record")
        if op_type == "import_record":
            return self.import_record(operation)
        if op_type == "stage_merge":
            return self.stage_merge(operation)
        if op_type == "apply_redirect":
            return self.apply_redirect(operation)
        if op_type == "undo":
            return self.undo(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
