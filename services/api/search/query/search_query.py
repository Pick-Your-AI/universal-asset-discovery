"""Safe search over authorized inventory or catalogs (E13-12, UAD-E13-WP12-T01, #971).

Contract: docs/architecture/contracts/e13-12-search-query.md. Stdlib only, Python 3.12+.
Builds on E13-01 (services/api/architecture/contracts/), unchanged:
  - the request's ``RequestContext.plane`` is the requested plane, and results come
    from that plane only: ``shared_catalog`` (hardware and software catalog records)
    or ``private_user_device`` (the context tenant's inventory records)
  - authorization goes through ``boundaries.authorize``, once per result type on the
    route that type is read through; types the principal may not read are not searched
  - refusals are RFC 9457 problem documents from ``api_errors``
Search normalization follows the same steps as #1024 (database/search/index/search_index.sql): NFKC,
ASCII-only lowercasing, punctuation and whitespace collapsed to single spaces;
non-ASCII characters are kept verbatim.

Query grammar (anything else is refused, never reinterpreted):
  query     := item (" " item)*                at most MAX_TERMS items
  item      := [qualifier ":"] (word | phrase)
  phrase    := '"' text '"'
  qualifier := one of the plane's QUALIFIERS (for example name, type)
Refused outside quoted phrases: boolean operators (AND, OR, NOT, &&, ||), wildcards (* ?), regular
expressions (/.../), grouping ( ) [ ] { }, fuzzy and boost (~ ^), leading + or -,
unknown qualifiers, unbalanced quotes, control characters, a query longer than
MAX_QUERY_LENGTH characters, more than MAX_TERMS items, or a term shorter than
MIN_TERM_LENGTH after normalization.

Every item must match (AND). A result is typed (``type``, ``plane``) and ranked
exact > prefix > contains, then by type and id. When the best score is shared by
several records, the response says ``ambiguous: true`` and returns all of them; it
never picks one.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
import unicodedata

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]    # services/api/search/query -> repo root
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, boundaries, request_context  # noqa: E402

Plane = request_context.Plane
CONTRACT_VERSION = "1.0.0"
MAX_QUERY_LENGTH = 200        # characters after NFKC; provisional, not measured
MAX_TERMS = 8
MIN_TERM_LENGTH = 2
DEFAULT_LIMIT = 20
MAX_LIMIT = 50

#: Result types per plane. A record of another type is refused at load time.
TYPES = {
    Plane.SHARED_CATALOG: ("hardware_product", "hardware_vendor", "software_product", "software_package"),
    Plane.PRIVATE_USER_DEVICE: ("device", "installation"),
}
#: Searchable fields per plane, which are also the allowed qualifiers (plus ``type``).
FIELDS = {
    Plane.SHARED_CATALOG: ("name", "vendor", "alias", "identifier"),
    Plane.PRIVATE_USER_DEVICE: ("name", "label", "software"),
}
QUALIFIERS = {plane: FIELDS[plane] + ("type",) for plane in FIELDS}
#: Fields that must never appear in a catalog record (shared plane carries no unit data).
UNIT_FIELDS = frozenset({"tenant_id", "device_id", "device_uuid", "hostname", "serial_number", "mac_address",
                         "local_username", "ip_address"})
#: The E13-01 route each result type is read through (no search route exists in the table
#: yet). Every type is authorized on its own route; types the principal may not read are not
#: searched (for example, a collector cannot read installations).
TYPE_ROUTE = {"hardware_product": "/api/v1/hardware/catalog", "hardware_vendor": "/api/v1/hardware/catalog",
              "software_product": "/api/v1/software/catalog", "software_package": "/api/v1/software/catalog",
              "device": "/api/v1/tenants/{tenant_id}/devices",
              "installation": "/api/v1/tenants/{tenant_id}/installations"}
RAW_LENGTH_CAP = 4 * MAX_QUERY_LENGTH   # checked before any normalization work

_BOOLEAN = re.compile(r"(^|\s)(AND|OR|NOT)(\s|$)|&&|\|\|")
_FORBIDDEN_CHARS = {"*": "wildcard", "?": "wildcard", "(": "grouping", ")": "grouping", "[": "grouping",
                    "]": "grouping", "{": "grouping", "}": "grouping", "~": "fuzzy", "^": "boost", "\\": "escape"}
_ITEM = re.compile(r'(?:(?P<qualifier>[a-z_]+):)?(?:"(?P<phrase>[^"]*)"|(?P<word>[^\s"]+))')
_PUNCT_SPACE = re.compile(r"[\W_]+", re.UNICODE)


class QueryRejected(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def normalize(text: str) -> str:
    """#1024 normalization: NFKC, ASCII-only lowercase, punctuation/space -> one space."""
    folded = unicodedata.normalize("NFKC", text or "")
    folded = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in folded)
    return _PUNCT_SPACE.sub(" ", folded).strip()


@dataclass(frozen=True)
class Term:
    qualifier: str | None
    text: str          # normalized


def parse_query(raw, plane: Plane) -> tuple[Term, ...]:
    """Parse and bound a query, or raise QueryRejected with the reason."""
    if not isinstance(raw, str) or not raw.strip():
        raise QueryRejected("empty_query")
    if len(raw) > RAW_LENGTH_CAP:          # bound the work before normalizing
        raise QueryRejected("query_too_long")
    text = unicodedata.normalize("NFKC", raw)
    if len(text) > MAX_QUERY_LENGTH:
        raise QueryRejected("query_too_long")
    if any(unicodedata.category(c) in ("Cc", "Cf") for c in text):
        raise QueryRejected("control_character")
    if text.count('"') % 2:
        raise QueryRejected("unbalanced_quote")
    outside_quotes = re.sub(r'"[^"]*"', '""', text)
    if _BOOLEAN.search(outside_quotes):
        raise QueryRejected("boolean_operator")
    for char, kind in _FORBIDDEN_CHARS.items():
        if char in outside_quotes:
            raise QueryRejected(f"unsupported_{kind}")
    if re.search(r"(^|\s)/[^\s]*/(\s|$)", outside_quotes):
        raise QueryRejected("unsupported_regex")
    if re.search(r"(^|\s)[+-]", outside_quotes):
        raise QueryRejected("unsupported_prefix_operator")
    terms, position = [], 0
    stripped = text.strip()
    while position < len(stripped):
        if stripped[position].isspace():
            position += 1
            continue
        match = _ITEM.match(stripped, position)
        if match is None or (match.end() < len(stripped) and not stripped[match.end()].isspace()):
            raise QueryRejected("malformed_item")
        qualifier = match.group("qualifier")
        if qualifier is not None and qualifier not in QUALIFIERS[plane]:
            raise QueryRejected("unknown_qualifier")
        value = normalize(match.group("phrase") if match.group("phrase") is not None else match.group("word"))
        if qualifier == "type":
            if value.replace(" ", "_") not in TYPES[plane]:
                raise QueryRejected("type_not_on_plane")
            value = value.replace(" ", "_")
        elif len(value) < MIN_TERM_LENGTH:
            raise QueryRejected("term_too_short")
        terms.append(Term(qualifier, value))
        position = match.end()
    if len(terms) > MAX_TERMS:
        raise QueryRejected("too_many_terms")
    return tuple(terms)


class SearchIndex:
    """In-memory reference index. Catalog records carry no tenant; inventory records
    carry ``tenant_id``. Production: the #1024 indexes on the same planes."""

    def __init__(self, catalog_records, inventory_records):
        self.records = {Plane.SHARED_CATALOG: [], Plane.PRIVATE_USER_DEVICE: []}
        for record in catalog_records:
            leaked = UNIT_FIELDS.intersection(record) | UNIT_FIELDS.intersection(record.get("fields", {}))
            if leaked:
                raise ValueError(f"catalog record {record.get('id')} carries unit fields {sorted(leaked)}")
            self._add(Plane.SHARED_CATALOG, record)
        for record in inventory_records:
            if not record.get("tenant_id"):
                raise ValueError(f"inventory record {record.get('id')} has no tenant")
            self._add(Plane.PRIVATE_USER_DEVICE, record)

    def _add(self, plane, record):
        if record["type"] not in TYPES[plane]:
            raise ValueError(f"type {record['type']} is not on plane {plane.value}")
        unknown = set(record["fields"]) - set(FIELDS[plane])
        if unknown:
            raise ValueError(f"record {record['id']} has unsearchable fields {sorted(unknown)}")
        values = {f: [normalize(v) for v in (vals if isinstance(vals, list) else [vals])]
                  for f, vals in record["fields"].items()}
        self.records[plane].append({**record, "_normalized": values})


_RANK = {"exact": 3, "prefix": 2, "contains": 1}


def _match_term(record, term: Term):
    """Best (rank, field) for one term on one record, or None."""
    if term.qualifier == "type":
        return (_RANK["exact"], "type") if record["type"] == term.text else None
    best = None
    fields = [term.qualifier] if term.qualifier else sorted(record["_normalized"])
    for field in fields:
        for value in record["_normalized"].get(field, []):
            kind = ("exact" if value == term.text else
                    "prefix" if value.startswith(term.text) else
                    "contains" if term.text in value else None)
            if kind and (best is None or _RANK[kind] > best[0]):
                best = (_RANK[kind], field)
    return best


def run_search(index: SearchIndex, plane: Plane, terms, tenant_id: str | None, limit: int, types=None):
    candidates = [r for r in index.records[plane] if types is None or r["type"] in types]
    if plane is Plane.PRIVATE_USER_DEVICE:
        candidates = [r for r in candidates if r["tenant_id"] == tenant_id]   # before matching: no counts leak
    hits = []
    for record in candidates:
        matches = [_match_term(record, t) for t in terms]
        if all(matches):
            score = sum(m[0] for m in matches)
            fields = sorted({m[1] for m in matches})
            match = min((m[0] for m in matches))
            hits.append((score, record, fields, {3: "exact", 2: "prefix", 1: "contains"}[match]))
    hits.sort(key=lambda h: (-h[0], h[1]["type"], h[1]["id"]))
    top = hits[0][0] if hits else None
    tied = [h for h in hits if h[0] == top]
    results = [{"type": r["type"], "plane": plane.value, "id": r["id"], "display_name": r["display_name"],
                "matched_fields": fields, "match": match, "score": score}
               for score, r, fields, match in hits[:limit]]
    return {"results": results, "total": len(hits), "truncated": len(hits) > limit,
            "ambiguous": len(tied) > 1, "top_candidates": [h[1]["id"] for h in tied] if len(tied) > 1 else []}


@dataclass(frozen=True)
class SearchResponse:
    http_status: int
    headers: dict
    document: dict


def _problem(context_request_id, code, reason=None):
    spec = api_errors.ERROR_CATALOG[code]
    detail = None if reason is None else f"Query refused: {reason.replace('_', ' ')}."
    document = api_errors.build_problem_document(request_id=context_request_id, code=code, detail=detail,
                                                 details={"reason": reason} if reason else None)
    return SearchResponse(spec.http_status, {"X-Request-Id": context_request_id,
                                             "Content-Type": api_errors.PROBLEM_MEDIA_TYPE}, document)


def search(index: SearchIndex, *, context: request_context.RequestContext, principal_kind, scopes,
           principal_tenant_id, query, limit=DEFAULT_LIMIT):
    """One search request on the plane of ``context``. Returns a SearchResponse."""
    plane, request_id = context.plane, context.request_id
    decisions = {t: boundaries.authorize(principal_kind=principal_kind, scopes=frozenset(scopes), method="GET",
                                         path=TYPE_ROUTE[t].format(tenant_id=context.tenant_id),
                                         principal_tenant_id=principal_tenant_id, context_tenant_id=context.tenant_id)
                 for t in TYPES[plane]}
    allowed_types = tuple(t for t in TYPES[plane] if decisions[t].allowed)
    if not allowed_types:
        first = decisions[TYPES[plane][0]]
        return _problem(request_id, first.code or "UAD_AUTH_FORBIDDEN")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT", "invalid_limit")
    try:
        terms = parse_query(query, plane)
    except QueryRejected as rejected:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT", rejected.reason)
    asked = {t.text for t in terms if t.qualifier == "type"}
    if asked - set(allowed_types):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    body = run_search(index, plane, terms, context.tenant_id, limit, allowed_types)
    document = {"contract_version": CONTRACT_VERSION, "plane": plane.value, "types_searched": list(allowed_types),
                "query": [{"qualifier": t.qualifier, "text": t.text} for t in terms], "limit": limit, **body}
    return SearchResponse(200, {"X-Request-Id": request_id, "Content-Type": "application/json"}, document)


def load_fixture(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def index_from_fixture(fixture: dict) -> SearchIndex:
    return SearchIndex(fixture["catalog_records"], fixture["inventory_records"])
