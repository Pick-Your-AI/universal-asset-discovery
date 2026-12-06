"""Source provenance (UAD-E02-WP11-T01, #253). Standard library only, Python 3.12+.

Rules:

* Origin: a source URI without credentials, query or fragment, or a device-local origin
  (tenant, device, collector, relative locator). No absolute paths, home folders or "..".
* Raw originals live in a private blob store, apart from sanitized projections. Each blob
  has a SHA-256 digest and a permission context (tenant, purpose, allowed roles). A source
  that does not allow retention keeps only the digest.
* A match ID is immutable and source-specific: sha256 over tenant, source, source record
  and raw digest, prefixed with the tenant. Re-parsing keeps the match ID.
* A projection is the parser output after field redaction, bound to match ID, parser id and
  version, and permission context. Its lineage is [raw digest, projection digest].
* A claim binds one projection field to the projection digest. Claims on redacted fields
  are refused.
* trace() follows claim -> projection -> raw digest and recomputes the digests.
* Raw bytes are released only to the owning tenant, an allowed role and a retained blob.
  Another tenant's blob is reported exactly like a missing one.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

REDACTED = {"redacted": True}
URI_SCHEMES = {"boinc", "fah", "osquery", "fleet", "https"}


class ProvenanceError(Exception):
    """Base class for provenance contract violations."""


class InvalidOrigin(ProvenanceError):
    pass


class EvidenceInaccessible(ProvenanceError):
    """Raw evidence cannot be released: missing, another tenant's, role not allowed, or not retained."""


class LineageMismatch(ProvenanceError):
    """A recomputed digest differs from the recorded one."""


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def match_id(tenant_id: str, source_id: str, source_record_id: str, raw_digest: str) -> str:
    body = "\x1f".join((tenant_id, source_id, source_record_id, raw_digest)).encode("utf-8")
    return f"uad-match-v1/{tenant_id}/{hashlib.sha256(body).hexdigest()}"


def check_origin(origin: dict) -> None:
    kind = origin.get("kind")
    if kind == "source_uri":
        parts = urlsplit(origin.get("uri", ""))
        if parts.scheme not in URI_SCHEMES:
            raise InvalidOrigin(f"scheme '{parts.scheme}' not allowed")
        if parts.username or parts.password or "@" in parts.netloc:
            raise InvalidOrigin("source URI must not carry credentials")
        if parts.query or parts.fragment:
            raise InvalidOrigin("source URI must not carry a query or fragment")
    elif kind == "device_local":
        for key in ("tenant_id", "device_id", "collector", "locator"):
            if not origin.get(key):
                raise InvalidOrigin(f"device-local origin needs {key}")
        locator = origin["locator"]
        if (locator.startswith(("/", "~", "\\")) or re.match(r"^[A-Za-z]:", locator)
                or ".." in locator.split("/") or re.search(r"(^|/)(Users|home)(/|$)", locator)):
            raise InvalidOrigin("locator must be a relative logical name without home folders or '..'")
    else:
        raise InvalidOrigin(f"unknown origin kind {kind!r}")


def _redact(fields: dict, paths: list[str]) -> dict:
    result = copy.deepcopy(fields)
    for path in paths:
        node, keys = result, path.split(".")
        for key in keys[:-1]:
            node = node.get(key, {}) if isinstance(node, dict) else {}
        if isinstance(node, dict) and keys[-1] in node:
            node[keys[-1]] = dict(REDACTED)
    return result


def _field(fields: dict, path: str):
    node = fields
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            raise ProvenanceError(f"field {path} not in projection")
        node = node[key]
    return node


class ProvenanceStore:
    def __init__(self):
        self._blobs: dict[str, dict] = {}          # private raw store: blob_id -> record
        self._projections: dict[str, dict] = {}    # projection_id -> projection
        self._claims: dict[str, dict] = {}

    def put_raw(self, tenant_id, source_id, source_record_id, origin, raw: bytes, permission, retain: bool) -> dict:
        check_origin(origin)
        if permission.get("tenant_id") != tenant_id:
            raise ProvenanceError("permission context must belong to the owning tenant")
        digest = sha256(raw)
        mid = match_id(tenant_id, source_id, source_record_id, digest)
        blob_id = f"blob/{mid}"
        self._blobs[blob_id] = {"tenant_id": tenant_id, "digest": digest, "size_bytes": len(raw),
                                "permission": dict(permission), "retained": retain,
                                "bytes": raw if retain else None, "origin": dict(origin)}
        return {"blob_id": blob_id, "match_id": mid, "raw_digest": digest, "retained": retain}

    def project(self, tenant_id, raw_ref, parser, parser_output, redact, permission) -> dict:
        blob = self._blobs.get(raw_ref["blob_id"])
        if blob is None or blob["tenant_id"] != tenant_id:
            raise EvidenceInaccessible("raw evidence not found")
        fields = _redact(parser_output, redact)
        body = {"tenant_id": tenant_id, "match_id": raw_ref["match_id"], "raw_digest": blob["digest"],
                "parser": dict(parser), "permission": dict(permission), "redacted_fields": sorted(redact),
                "fields": fields}
        digest = sha256(canonical(body))
        projection = {**body, "projection_digest": digest, "lineage": [blob["digest"], digest]}
        projection_id = f"projection/{digest}"
        self._projections[projection_id] = projection
        return {"projection_id": projection_id, **copy.deepcopy(projection)}

    def claim(self, tenant_id, projection_id, field_path) -> str:
        projection = self._projection(tenant_id, projection_id)
        value = _field(projection["fields"], field_path)
        if value == REDACTED:
            raise ProvenanceError(f"field {field_path} is redacted; no claim can bind to it")
        claim = {"tenant_id": tenant_id, "projection_id": projection_id, "field": field_path, "value": value,
                 "match_id": projection["match_id"], "parser": projection["parser"],
                 "permission": projection["permission"], "projection_digest": projection["projection_digest"]}
        claim_id = f"claim/{sha256(canonical(claim))}"
        self._claims[claim_id] = claim
        return claim_id

    def _projection(self, tenant_id, projection_id):
        projection = self._projections.get(projection_id)
        if projection is None or projection["tenant_id"] != tenant_id:
            raise EvidenceInaccessible("projection not found")
        return projection

    def trace(self, tenant_id, claim_id) -> dict:
        claim = self._claims.get(claim_id)
        if claim is None or claim["tenant_id"] != tenant_id:
            raise EvidenceInaccessible("claim not found")
        projection = self._projection(tenant_id, claim["projection_id"])
        body = {k: v for k, v in projection.items() if k not in ("projection_digest", "lineage")}
        recomputed = sha256(canonical(body))
        if recomputed != projection["projection_digest"] or recomputed != claim["projection_digest"]:
            raise LineageMismatch("projection digest does not match")
        if _field(projection["fields"], claim["field"]) != claim["value"]:
            raise LineageMismatch("claim value differs from projection")
        blob = self._blobs[f"blob/{projection['match_id']}"]
        if blob["retained"] and sha256(blob["bytes"]) != blob["digest"]:
            raise LineageMismatch("raw bytes do not match their digest")
        return {"claim_id": claim_id, "field": claim["field"], "value": claim["value"],
                "match_id": claim["match_id"], "parser": claim["parser"],
                "projection_digest": projection["projection_digest"], "raw_digest": blob["digest"],
                "raw_retained": blob["retained"], "origin": blob["origin"]}

    def get_raw(self, tenant_id, role, blob_id) -> bytes:
        blob = self._blobs.get(blob_id)
        if blob is None or blob["tenant_id"] != tenant_id:
            raise EvidenceInaccessible("raw evidence not found")
        if role not in blob["permission"]["allowed_roles"]:
            raise EvidenceInaccessible("role not allowed")
        if not blob["retained"]:
            raise EvidenceInaccessible("source does not allow retention; only the digest is kept")
        return blob["bytes"]


def run_case(case: dict) -> list[str]:
    store, refs, failures = ProvenanceStore(), {}, []

    def ref(value):
        if isinstance(value, str) and value.startswith("$"):
            name, _, key = value[1:].partition(".")
            item = refs[name]
            return item[key] if key else item
        return value

    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        a = {k: ref(v) for k, v in step.items() if k not in {"op", "as", "expect", "expect_error"}}
        try:
            op = step["op"]
            if op == "put_raw":
                result = store.put_raw(a["tenant"], a["source_id"], a["source_record_id"], a["origin"],
                                       a["raw_text"].encode("utf-8"), a["permission"], a["retain"])
            elif op == "project":
                result = store.project(a["tenant"], a["raw"], a["parser"], a["parser_output"], a["redact"],
                                       a["permission"])
            elif op == "claim":
                result = store.claim(a["tenant"], a["projection"], a["field"])
            elif op == "trace":
                result = store.trace(a["tenant"], a["claim"])
            elif op == "get_raw":
                result = store.get_raw(a["tenant"], a["role"], a["blob"]).decode("utf-8")
            elif op == "check_origin":
                result = check_origin(a["origin"])
            elif op == "tamper_projection":
                store._projections[a["projection"]]["fields"][a["field"]] = a["value"]
                result = None
            elif op == "sha256_of":
                result = sha256(a["text"].encode("utf-8"))
            else:
                failures.append(f"{where}: unknown op")
                continue
        except ProvenanceError as error:
            if step.get("expect_error") != type(error).__name__:
                failures.append(f"{where}: unexpected {type(error).__name__}: {error}")
            continue
        except Exception as error:  # a broken store or fixture is a failure, not a crash
            failures.append(f"{where}: crashed with {type(error).__name__}: {error}")
            continue
        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
            continue
        if "as" in step:
            refs[step["as"]] = result
        for key, expected in step.get("expect", {}).items():
            actual = result if key == "result" else result.get(key)
            if actual != ref(expected):
                failures.append(f"{where}: {key} {actual!r} != {ref(expected)!r}")
    return failures


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    return [f for case in fixture["cases"] for f in run_case(case)]


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/provenance.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
