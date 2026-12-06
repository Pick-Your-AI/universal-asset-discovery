"""Validate UAD observation envelopes v2 (UAD-E02-WP10-T01, #251).

Standard library only; compatible with Python 3.12+.

* ``schema_errors()`` checks an envelope against ``envelope.schema.json`` with a small
  JSON Schema subset (type, enum, const, required, properties, additionalProperties,
  items, string length, pattern, uuid and date-time formats, numeric bounds, if/then,
  and ``$ref`` into ``../v1.json``).
* ``semantic_errors()`` adds the rules a schema cannot express: the tenant-qualified
  idempotency key, timestamp and clock coherence, and raw evidence size.
* ``ingest_batch()`` and ``order_for_history()`` show deduplication and ordering.

Nothing here writes or guesses a time. A missing ``observed_at`` stays ``null``.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA_PATH = HERE / "envelope.schema.json"
MAX_INLINE_RAW_BYTES = 65536
MAX_RAW_REF_BYTES = 16777216
TYPES = {"string": str, "object": dict, "array": list, "boolean": bool, "null": type(None)}


def idempotency_key(tenant_id: str, source_id: str, source_record_id: str) -> str:
    digest = hashlib.sha256(f"{source_id}\x1f{source_record_id}".encode("utf-8")).hexdigest()
    return f"uad-idem-v1/{tenant_id}/{digest}"


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _type_ok(value, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, TYPES[name])


class _Schema:
    def __init__(self, path: Path):
        self.path = path
        self.root = json.loads(path.read_text(encoding="utf-8"))
        self._files = {path.resolve(): self.root}

    def _resolve(self, ref: str, base: Path) -> tuple[dict, Path]:
        file_part, _, pointer = ref.partition("#")
        target = (base.parent / file_part).resolve() if file_part else base
        if target not in self._files:
            self._files[target] = json.loads(target.read_text(encoding="utf-8"))
        node = self._files[target]
        for token in [t for t in pointer.split("/") if t]:
            node = node[token.replace("~1", "/").replace("~0", "~")]
        return node, target

    def errors(self, value, schema=None, path="$", base=None) -> list[str]:
        schema = self.root if schema is None else schema
        base = base or self.path.resolve()
        if "$ref" in schema:
            target, target_base = self._resolve(schema["$ref"], base)
            return self.errors(value, target, path, target_base)
        found: list[str] = []
        if "type" in schema:
            names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_type_ok(value, n) for n in names):
                return [f"{path}: expected {names}"]
        if "const" in schema and value != schema["const"]:
            found.append(f"{path}: must equal {schema['const']!r}")
        if "enum" in schema and value not in schema["enum"]:
            found.append(f"{path}: not one of {schema['enum']}")
        if isinstance(value, str):
            if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", len(value)):
                found.append(f"{path}: length out of bounds")
            if "pattern" in schema and not re.search(schema["pattern"], value):
                found.append(f"{path}: does not match {schema['pattern']}")
            if schema.get("format") == "uuid":
                try:
                    uuid.UUID(value)
                except ValueError:
                    found.append(f"{path}: not a uuid")
            if schema.get("format") == "date-time" and _parse_time(value) is None:
                found.append(f"{path}: not an RFC 3339 date-time with offset")
        if _type_ok(value, "number"):
            if "minimum" in schema and value < schema["minimum"]:
                found.append(f"{path}: below {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                found.append(f"{path}: above {schema['maximum']}")
        if isinstance(value, dict):
            for key in schema.get("required", []):
                if key not in value:
                    found.append(f"{path}: missing {key}")
            properties = schema.get("properties", {})
            for key, item in value.items():
                if key in properties:
                    found += self.errors(item, properties[key], f"{path}.{key}", base)
                elif schema.get("additionalProperties") is False:
                    found.append(f"{path}: unexpected {key}")
        if isinstance(value, list) and "items" in schema:
            for index, item in enumerate(value):
                found += self.errors(item, schema["items"], f"{path}[{index}]", base)
        if "if" in schema and not self.errors(value, schema["if"], path, base):
            found += self.errors(value, schema.get("then", {}), path, base)
        return found


_SCHEMA = _Schema(SCHEMA_PATH)


def schema_errors(envelope: dict) -> list[str]:
    return _SCHEMA.errors(envelope)


def semantic_errors(envelope: dict) -> list[str]:
    """Rules beyond the schema. Returns error codes; never changes the envelope."""
    codes = []
    expected = idempotency_key(envelope["tenant_id"], envelope["source_id"], envelope["source_record_id"])
    if envelope["idempotency_key"] != expected:
        codes.append("idempotency_key_mismatch")
    has_inline, has_ref = "raw_value" in envelope, "raw_ref" in envelope
    if has_inline == has_ref:
        codes.append("raw_evidence_needs_exactly_one_of_value_or_ref")
    if has_inline and len(json.dumps(envelope["raw_value"], separators=(",", ":")).encode()) > MAX_INLINE_RAW_BYTES:
        codes.append("raw_inline_too_large")
    if has_ref and envelope["raw_ref"]["size_bytes"] > MAX_RAW_REF_BYTES:
        codes.append("raw_ref_oversized")
    clock = envelope["clock"]
    observed = envelope["observed_at"]
    if observed is None:
        if clock["quality"] != "missing" or clock["origin"] != "none":
            codes.append("missing_time_needs_clock_missing")
    else:
        if clock["quality"] == "missing" or clock["origin"] == "none":
            codes.append("clock_missing_but_time_present")
        observed_at, ingested_at = _parse_time(observed), _parse_time(envelope["ingested_at"])
        if observed_at and ingested_at and observed_at > ingested_at and clock["quality"] == "synchronized":
            codes.append("synchronized_clock_after_ingest")
    return codes


def validate(envelope: dict) -> list[str]:
    """Schema errors first; semantic codes only for schema-valid envelopes."""
    found = schema_errors(envelope)
    if found:
        return [f"schema: {e}" for e in found]
    return semantic_errors(envelope)


def _content_digest(envelope: dict) -> str:
    content = {k: envelope.get(k) for k in ("raw_value", "raw_ref", "normalized_value", "observed_at", "payload_schema")}
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


def ingest_batch(envelopes: list[dict]) -> dict:
    """Deduplicate by tenant-qualified key. Same key and content: duplicate. Different content: conflict."""
    seen: dict[str, str] = {}
    result = {"accepted": [], "duplicates": [], "conflicts": [], "rejected": []}
    for envelope in envelopes:
        problems = validate(envelope)
        if problems:
            result["rejected"].append((envelope.get("observation_id"), problems))
            continue
        key, digest = envelope["idempotency_key"], _content_digest(envelope)
        if key not in seen:
            seen[key] = digest
            result["accepted"].append(envelope["observation_id"])
        elif seen[key] == digest:
            result["duplicates"].append(envelope["observation_id"])
        else:
            result["conflicts"].append(envelope["observation_id"])
    return result


def order_for_history(envelopes: list[dict]) -> tuple[list[str], list[str]]:
    """Order by observed time; envelopes without one stay in arrival order, unordered, with no time invented."""
    timed = [e for e in envelopes if e["observed_at"] is not None]
    untimed = [e["observation_id"] for e in envelopes if e["observed_at"] is None]
    timed.sort(key=lambda e: (_parse_time(e["observed_at"]), _parse_time(e["ingested_at"])))
    return [e["observation_id"] for e in timed], untimed


def resolve_arrival(fixture: dict, batch: dict) -> list[dict]:
    """A batch lists envelopes inline or as {"case": name} references to fixture cases."""
    cases = {case["name"]: case["envelope"] for case in fixture["cases"]}
    return [cases[item["case"]] if "case" in item else item for item in batch["arrival"]]


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    for case in fixture["cases"]:
        found = validate(case["envelope"])
        if case["expect"] == "accept" and found:
            failures.append(f"{case['name']}: expected accept, got {found}")
        if case["expect"] == "reject":
            if not found:
                failures.append(f"{case['name']}: expected reject, was accepted")
            elif not any(case["expect_error"] in f for f in found):
                failures.append(f"{case['name']}: expected '{case['expect_error']}', got {found}")
    for batch in fixture.get("batches", []):
        arrival = resolve_arrival(fixture, batch)
        result = ingest_batch(arrival)
        accepted = [e for e in arrival if e["observation_id"] in result["accepted"]]
        ordered, unordered = order_for_history(accepted)
        checks = {"history order": (ordered, batch["expect_history_order"]),
                  "unordered": (unordered, batch["expect_unordered"]),
                  "duplicates": (result["duplicates"], batch["expect_duplicates"]),
                  "conflicts": (result["conflicts"], batch["expect_conflicts"]),
                  "rejected": (result["rejected"], [])}
        for label, (actual, expected) in checks.items():
            if actual != expected:
                failures.append(f"{batch['name']}: {label} {actual} != {expected}")
    return failures


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/envelope.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
