"""Ingest semantic duplicate flagging (UAD-E12-WP08-T01, #860). Standard library only, Python 3.12+.

Runs after the idempotency layer (#859, ``services/ingest/dedup/idempotency``):

1. #859 binds each delivery to (tenant, source, source record) and its canonical payload digest.
   A repeat with the same digest is a ``duplicate_delivery``: nothing new is stored.
   The same record with a different digest is a ``divergent_payload``: #859 keeps every variant.
2. Every stored delivery is then compared with earlier stored records of the same tenant, device
   and subject, using the canonical digest of ``normalized_value``:

   =========================  ==========================================================  ======================
   classification             condition                                                    counts as observation
   =========================  ==========================================================  ======================
   ``new_observation``        nothing earlier for this subject                              yes
   ``semantic_duplicate``     same source, same value, same non-null ``observed_at``        no (rebroadcast)
   ``repeated_observation``   same source, same value, different or unknown ``observed_at`` yes (second snapshot)
   ``corroboration``          other source, same value                                      yes
   ``conflicting_value``      a different value exists for the subject                     yes (goes to #282)
   ``divergent_payload``      same source record, different payload (from #859)             no until resolved
   =========================  ==========================================================  ======================

Nothing is ever dropped: every stored delivery keeps its raw payload digest, receipt id and
source link; classification only annotates it. Corroboration raises confidence only when the
sources are independent: sources in the same upstream group (for example a manager that relays
another agent's data) count as one, so correlated copies never inflate confidence.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
IDEMPOTENCY_PATH = HERE.parent / "idempotency" / "ingest_idempotency.py"


def _load_idempotency():
    name = "uad_ingest_idempotency_for_similarity"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, IDEMPOTENCY_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec so dataclasses resolve their module
        spec.loader.exec_module(module)
    return sys.modules[name]


class SimilarityIngest:
    def __init__(self, upstream_groups: dict | None = None):
        self.idem = _load_idempotency()
        self.store = self.idem.IngestIdempotencyStore()
        self.upstream_groups = dict(upstream_groups or {})   # source_id -> group; default: the source itself
        self.records: list[dict] = []                         # every stored delivery, never removed

    def _group(self, source_id):
        return self.upstream_groups.get(source_id, source_id)

    def ingest(self, tenant_id: str, source_id: str, source_record_id: str, payload: dict) -> dict:
        idem = self.idem
        binding = idem.bind(idem.AuthenticatedNamespace(tenant_id, source_id), source_record_id, payload)
        receipt = self.store.deliver(binding)
        if receipt.outcome == idem.DUPLICATE:
            return {"receipt_id": receipt.receipt_id, "classification": "duplicate_delivery", "stored": False,
                    "counts_as_observation": False, "related": [], "confidence_effect": "none"}
        subject = (tenant_id, payload["device_id"], payload["subject"])
        value_digest = idem.canonical_payload_digest({"v": payload["normalized_value"]})
        earlier = [r for r in self.records if (r["tenant_id"], r["device_id"], r["subject"]) == subject]
        confidence_effect = "none"
        if receipt.outcome == idem.CONFLICT:
            classification, counts = "divergent_payload", False
            related = [r["receipt_id"] for r in earlier if r["idempotency_key"] == binding.idempotency_key]
        elif not earlier:
            classification, counts, related = "new_observation", True, []
        else:
            other_values = [r for r in earlier if r["value_digest"] != value_digest]
            same_value = [r for r in earlier if r["value_digest"] == value_digest]
            same_source = [r for r in same_value if r["source_id"] == source_id]
            observed = payload.get("observed_at")
            rebroadcast = [r for r in same_source if observed is not None and r["observed_at"] == observed]
            if other_values:
                classification, counts, related = "conflicting_value", True, [r["receipt_id"] for r in other_values]
            elif rebroadcast:
                classification, counts, related = "semantic_duplicate", False, [r["receipt_id"] for r in rebroadcast]
            elif same_source:
                classification, counts, related = "repeated_observation", True, [r["receipt_id"] for r in same_source]
            else:
                classification, counts, related = "corroboration", True, [r["receipt_id"] for r in same_value]
                groups = {self._group(r["source_id"]) for r in same_value if r["counts_as_observation"]}
                if self._group(source_id) not in groups:
                    confidence_effect = "independent_corroboration"
        record = {"receipt_id": receipt.receipt_id, "tenant_id": tenant_id, "source_id": source_id,
                  "source_record_id": source_record_id, "idempotency_key": binding.idempotency_key,
                  "raw_digest": binding.payload_digest, "device_id": payload["device_id"], "subject": payload["subject"],
                  "observed_at": payload.get("observed_at"), "value_digest": value_digest,
                  "classification": classification, "related": related, "counts_as_observation": counts,
                  "confidence_effect": confidence_effect}
        self.records.append(record)
        return {"receipt_id": receipt.receipt_id, "classification": classification, "stored": True,
                "counts_as_observation": counts, "related": related, "confidence_effect": confidence_effect}

    def observation_count(self, tenant_id, device_id, subject) -> int:
        return sum(1 for r in self.records if (r["tenant_id"], r["device_id"], r["subject"]) == (tenant_id, device_id, subject)
                   and r["counts_as_observation"])

    def independent_sources(self, tenant_id, device_id, subject, value) -> int:
        digest = self.idem.canonical_payload_digest({"v": value})
        return len({self._group(r["source_id"]) for r in self.records
                    if (r["tenant_id"], r["device_id"], r["subject"]) == (tenant_id, device_id, subject)
                    and r["value_digest"] == digest and r["counts_as_observation"]})


def run_scenario(scenario: dict) -> list[str]:
    ingest, failures, receipts = SimilarityIngest(scenario.get("upstream_groups")), [], {}
    for index, step in enumerate(scenario["steps"]):
        where = f"{scenario['name']} step {index} ({step['op']})"
        try:
            if step["op"] == "deliver":
                result = ingest.ingest(step["tenant"], step["source"], step["source_record_id"], step["payload"])
                if "as" in step:
                    receipts[step["as"]] = result["receipt_id"]
                names = {v: k for k, v in receipts.items()}
                view = {"classification": result["classification"], "stored": result["stored"],
                        "counts_as_observation": result["counts_as_observation"],
                        "related": [names.get(r, r) for r in result["related"]], "confidence_effect": result["confidence_effect"]}
                result = {k: view[k] for k in step.get("expect", {})}
            elif step["op"] == "counts":
                result = {"stored_records": len(ingest.records), "deliveries_seen": len(ingest.store.events()),
                          "observations": ingest.observation_count(step["tenant"], step["device"], step["subject"])}
            elif step["op"] == "independent_sources":
                result = ingest.independent_sources(step["tenant"], step["device"], step["subject"], step["value"])
            else:
                failures.append(f"{where}: unknown op")
                continue
        except Exception as error:
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect" in step and result != step["expect"]:
            failures.append(f"{where}: {result} != {step['expect']}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for scenario in fixture["scenarios"] for f in run_scenario(scenario)]


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else str(HERE / "dedup-similarity-fixtures.json")
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
