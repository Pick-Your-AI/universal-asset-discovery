"""Retry deduplication (UAD-E02-WP14-T01, #280). Standard library only, Python 3.12+.

* Scoped identity: the tenant-qualified idempotency key of the observation envelope (#251),
  ``uad-idem-v1/<tenant>/<sha256(source_id \\x1f source_record_id)>``. The ledger recomputes it
  and rejects a delivery whose key does not match its own tenant, source and record.
* Content digest: ``sha256:<hex>`` of the raw payload bytes, as in source provenance (#253).

Outcomes for one delivery:

* ``accepted``: first delivery for the key.
* ``duplicate``: same key and same digest as a stored variant. Nothing new is stored except
  the delivery event (idempotent).
* ``conflict``: same key, different digest. The first payload is never overwritten; the new
  payload is kept as another variant and the key is marked conflicted. Resolving the conflict
  is a separate, versioned decision (ADR 0001) and is not done here.

Independent claims are never merged: a different source or tenant gives a different key, even
for identical bytes. Every distinct payload is kept by digest, and every delivery is an
append-only event in arrival order, so the forensic history can be replayed.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path


class DeliveryRejected(Exception):
    """A delivery whose idempotency key does not match its tenant, source and record."""


def scoped_key(tenant_id: str, source_id: str, source_record_id: str) -> str:
    digest = hashlib.sha256(f"{source_id}\x1f{source_record_id}".encode("utf-8")).hexdigest()
    return f"uad-idem-v1/{tenant_id}/{digest}"


def content_digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class DeliveryEvent:
    sequence: int
    key: str
    observation_id: str
    delivered_at: str
    digest: str
    outcome: str


class DedupLedger:
    def __init__(self):
        self._records: dict[str, dict] = {}       # key -> {"first_digest", "variants": [digests], "status"}
        self._payloads: dict[str, bytes] = {}     # digest -> exact bytes (forensic evidence)
        self.events: list[DeliveryEvent] = []

    def deliver(self, delivery: dict) -> str:
        expected = scoped_key(delivery["tenant_id"], delivery["source_id"], delivery["source_record_id"])
        if delivery["idempotency_key"] != expected:
            raise DeliveryRejected("idempotency key does not match tenant, source and record")
        payload = delivery["payload"]
        digest = content_digest(payload)
        key = delivery["idempotency_key"]
        record = self._records.get(key)
        if record is None:
            self._records[key] = {"first_digest": digest, "variants": [digest], "status": "single"}
            outcome = "accepted"
        elif digest in record["variants"]:
            outcome = "duplicate"
        else:
            record["variants"].append(digest)
            record["status"] = "conflicted"
            outcome = "conflict"
        self._payloads.setdefault(digest, bytes(payload))
        self.events.append(DeliveryEvent(len(self.events) + 1, key, delivery["observation_id"],
                                         delivery["delivered_at"], digest, outcome))
        return outcome

    def record(self, key: str) -> dict:
        record = self._records[key]
        return {"key": key, "status": record["status"], "first_digest": record["first_digest"],
                "variants": list(record["variants"]),
                "deliveries": [e.sequence for e in self.events if e.key == key]}

    def payload(self, digest: str) -> bytes:
        """Return the exact stored bytes after checking them against their digest."""
        data = self._payloads[digest]
        if content_digest(data) != digest:
            raise ValueError(f"stored payload no longer matches {digest}")
        return data

    def conflicts(self) -> list[dict]:
        return [self.record(k) for k, r in self._records.items() if r["status"] == "conflicted"]

    def keys(self) -> list[str]:
        return list(self._records)


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    for scenario in fixture["scenarios"]:
        ledger, name = DedupLedger(), scenario["name"]
        for index, item in enumerate(scenario["deliveries"]):
            delivery = dict(item, payload=item["payload_text"].encode("utf-8"))
            if "idempotency_key" not in delivery:
                delivery["idempotency_key"] = scoped_key(item["tenant_id"], item["source_id"], item["source_record_id"])
            try:
                outcome = ledger.deliver(delivery)
            except DeliveryRejected:
                outcome = "rejected"
            if outcome != item["expect"]:
                failures.append(f"{name} delivery {index}: {outcome} != {item['expect']}")
        expect = scenario["expect_final"]
        if len(ledger.keys()) != expect["keys"]:
            failures.append(f"{name}: keys {len(ledger.keys())} != {expect['keys']}")
        if len(ledger.conflicts()) != expect["conflicted_keys"]:
            failures.append(f"{name}: conflicted keys {len(ledger.conflicts())} != {expect['conflicted_keys']}")
        if len(ledger.events) != expect["events"]:
            failures.append(f"{name}: events {len(ledger.events)} != {expect['events']}")
        for text in expect.get("preserved_payloads", []):
            digest = content_digest(text.encode("utf-8"))
            try:
                if ledger.payload(digest) != text.encode("utf-8"):
                    failures.append(f"{name}: payload {digest} changed")
            except KeyError:
                failures.append(f"{name}: payload {digest} not preserved")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/dedup.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
