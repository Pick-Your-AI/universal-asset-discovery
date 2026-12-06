"""SPDX integration contract (UAD-E10-WP14-T01, #723). Standard library only; Python 3.12+.

Parses SPDX license expressions against a pinned SPDX License List and grammar:

* License List v3.29.0 (spdx/license-list-data tag v3.29.0, commit 31ba1a5), stored in
  ``spdx-license-list-3.29.0.json`` with the sha256 of each source file.
* Grammar: SPDX 3.0.1 Annex "SPDX License Expressions" (spdx/spdx-spec tag 3.0.1). Precedence
  is ``+``, ``WITH``, ``AND``, ``OR``; operators match case-sensitively (all upper or all lower
  case); identifiers match case-insensitively and are written in the list's case.
* ``NONE`` and ``NOASSERTION`` are whole field values (SPDX 2.3 section 7.15), never parts of
  an expression.

Rules:

* AND, OR and WITH are kept in a tree and in the canonical text; accepted expressions
  round-trip (parsing the canonical text gives the same tree).
* ``LicenseRef-`` and ``AdditionRef-`` identifiers keep their document scope: a local
  reference is scoped to the submitting document's namespace, a ``DocumentRef-x:`` reference
  to that external document. Two documents' ``LicenseRef-1`` are different licenses.
* Unknown and deprecated identifiers follow the declared policy (``refuse`` or ``flag``),
  and every identifier carries an explicit status: ``listed``, ``deprecated``, ``unknown``, or
  ``document_scoped`` for references (which are not on the list by design).
* Parsing never verifies permission: ``permission`` is always ``not_verified``. ``NOASSERTION``
  (or no value) means no assertion, ``NONE`` means no license information; neither is a grant.
  Decisions belong to the licensing metadata review (#722).
* Submitted, observed and inferred claims stay distinct records.
* software_catalog stores licensing claims, never device installations: tenant, device,
  installation, serial and user keys are refused at any depth (#722 rule).
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"
CLAIM_NAMESPACE = uuid.UUID("5a1c7e93-2f4d-4b86-9e0a-c3d8b7f61e24")
CLAIM_ORIGINS = ("submitted", "observed", "inferred")
SPDX_FIELDS = ("declared", "concluded")
SUBJECT_KINDS = ("product", "release", "package", "build")
POLICY_CHOICES = ("refuse", "flag")
DEFAULT_POLICY = {"unknown_id": "refuse", "deprecated_id": "flag"}
MAX_LENGTH = 4096
MAX_DEPTH = 64
ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

HERE = Path(__file__).resolve().parent
LIST_PATH = HERE / "spdx-license-list-3.29.0.json"
SPDX_LIST = json.loads(LIST_PATH.read_text(encoding="utf-8"))
LICENSE_LIST_VERSION = SPDX_LIST["license_list_version"]
_LICENSES = {k.lower(): (k, v) for k, v in SPDX_LIST["licenses"].items()}
_EXCEPTIONS = {k.lower(): (k, v) for k, v in SPDX_LIST["exceptions"].items()}

_IDSTRING = r"[A-Za-z0-9.-]+"
_REF_RE = re.compile(rf"^(?:DocumentRef-({_IDSTRING}):)?(LicenseRef|AdditionRef)-({_IDSTRING})$")
_OPERATORS = {"AND": "AND", "and": "AND", "OR": "OR", "or": "OR", "WITH": "WITH", "with": "WITH"}
_SPECIAL = ("NONE", "NOASSERTION")


def _load_forbidden_keys():
    name = "uad_licensing_metadata_for_spdx"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, HERE.parent / "licensing-metadata" / "licensing_metadata.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # register before exec
        spec.loader.exec_module(module)
    return sys.modules[name].find_forbidden_keys


find_forbidden_keys = _load_forbidden_keys()


class SpdxRefused(ValueError):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


# -- tokenizer and parser -------------------------------------------------------------------
def _tokens(text: str) -> list[str]:
    out, word = [], ""
    for char in text:
        if char in "()" or char.isspace():
            if word:
                out.append(word)
                word = ""
            if char in "()":
                out.append(char)
        else:
            word += char
    if word:
        out.append(word)
    return out


class _Parser:
    def __init__(self, tokens, policy, scope):
        self.tokens, self.pos, self.policy, self.scope, self.depth = tokens, 0, policy, scope, 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            raise SpdxRefused("malformed_expression", "unexpected end")
        self.pos += 1
        return token

    def parse(self):
        node = self.or_expr()
        if self.peek() is not None:
            raise SpdxRefused("malformed_expression", f"unexpected {self.peek()!r}")
        return node

    def _chain(self, op, sub):
        args = [sub()]
        while _OPERATORS.get(self.peek()) == op:
            self.take()
            args.append(sub())
        if len(args) == 1:
            return args[0]
        flat = []
        for arg in args:  # AND and OR are associative: flatten same-operator chains
            flat.extend(arg["args"] if arg["type"] == op.lower() else [arg])
        return {"type": op.lower(), "args": flat}

    def or_expr(self):
        return self._chain("OR", self.and_expr)

    def and_expr(self):
        return self._chain("AND", self.with_expr)

    def with_expr(self):
        if self.peek() == "(":
            self.take()
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise SpdxRefused("expression_too_deep")
            node = self.or_expr()
            if self.take() != ")":
                raise SpdxRefused("malformed_expression", "missing )")
            self.depth -= 1
            if _OPERATORS.get(self.peek()) == "WITH":
                raise SpdxRefused("malformed_expression", "WITH applies to a simple expression only")
            return node
        node = self.simple(self.take())
        if _OPERATORS.get(self.peek()) == "WITH":
            self.take()
            return {"type": "with", "license": node, "exception": self.addition(self.take())}
        return node

    def _status(self, deprecated, known, what):
        status = "unknown" if not known else ("deprecated" if deprecated else "listed")
        key = "unknown_id" if status == "unknown" else "deprecated_id"
        if status != "listed" and self.policy[key] == "refuse":
            raise SpdxRefused(f"{status}_{what}")
        return status

    def _ref(self, token, kind):
        match = _REF_RE.fullmatch(token)
        if not match or match.group(2) != kind:
            raise SpdxRefused(f"malformed_{kind.lower()}", token)
        document = match.group(1)
        if document is None and self.scope is None:
            raise SpdxRefused("missing_document_namespace", "a local reference needs the document namespace")
        return {"type": kind.lower().replace("ref", "_ref"), "document_ref": f"DocumentRef-{document}" if document else None,
                "ref": f"{kind}-{match.group(3)}",
                "scope": f"external:DocumentRef-{document}" if document else f"document:{self.scope}",
                "status": "document_scoped"}

    def simple(self, token):
        if token in ("(", ")") or token in _OPERATORS:
            raise SpdxRefused("malformed_expression", f"unexpected {token!r}")
        if token in _SPECIAL:
            raise SpdxRefused("special_value_in_expression", token)
        if "Ref-" in token or token.lower().startswith(("licenseref", "documentref", "additionref")):
            return self._ref(token, "LicenseRef")
        or_later = token.endswith("+")
        base = token[:-1] if or_later else token
        if not re.fullmatch(_IDSTRING, base or "!"):
            raise SpdxRefused("malformed_expression", token)
        canonical, deprecated = _LICENSES.get(base.lower(), (base, False))
        status = self._status(deprecated, base.lower() in _LICENSES, "license_id")
        return {"type": "license", "id": canonical, "or_later": or_later, "status": status}

    def addition(self, token):
        if "Ref-" in token or token.lower().startswith(("licenseref", "documentref", "additionref")):
            return self._ref(token, "AdditionRef")
        if token.lower() in _LICENSES and token.lower() not in _EXCEPTIONS:
            raise SpdxRefused("invalid_with_operand", f"{token} is a license, not an exception")
        if not re.fullmatch(_IDSTRING, token):
            raise SpdxRefused("malformed_expression", token)
        canonical, deprecated = _EXCEPTIONS.get(token.lower(), (token, False))
        status = self._status(deprecated, token.lower() in _EXCEPTIONS, "exception_id")
        return {"type": "exception", "id": canonical, "status": status}


def render(node: dict, parent: str | None = None) -> str:
    kind = node["type"]
    if kind == "license":
        return node["id"] + ("+" if node["or_later"] else "")
    if kind in ("license_ref", "addition_ref"):
        return (f"{node['document_ref']}:" if node["document_ref"] else "") + node["ref"]
    if kind == "exception":
        return node["id"]
    if kind == "with":
        return f"{render(node['license'])} WITH {render(node['exception'])}"
    text = f" {kind.upper()} ".join(render(arg, kind) for arg in node["args"])
    return f"({text})" if parent == "and" and kind == "or" else text


def _walk(node):
    yield node
    for child in node.get("args", []):
        yield from _walk(child)
    if node["type"] == "with":
        yield from _walk(node["license"])
        yield from _walk(node["exception"])


def parse_expression(value: Any, policy: dict | None = None, document_namespace: str | None = None) -> dict:
    """Parse one SPDX license field value. Raises SpdxRefused."""
    policy = dict(DEFAULT_POLICY, **(policy or {}))
    if set(policy) != set(DEFAULT_POLICY) or any(v not in POLICY_CHOICES for v in policy.values()):
        raise SpdxRefused("invalid_policy")
    base = {"license_list_version": LICENSE_LIST_VERSION, "permission": "not_verified"}
    if value is None or value == "NOASSERTION":
        return dict(base, assertion_kind="no_assertion", canonical="NOASSERTION", tree=None,
                    operators={"AND": 0, "OR": 0, "WITH": 0}, identifiers=[], list_status="not_applicable", contains_document_scoped_refs=False)
    if value == "NONE":
        return dict(base, assertion_kind="no_license_information", canonical="NONE", tree=None,
                    operators={"AND": 0, "OR": 0, "WITH": 0}, identifiers=[], list_status="not_applicable", contains_document_scoped_refs=False)
    if not isinstance(value, str) or not value.strip() or "\n" in value or len(value) > MAX_LENGTH:
        raise SpdxRefused("malformed_expression", "empty, multi-line or too long")
    tree = _Parser(_tokens(value), policy, document_namespace).parse()
    nodes = list(_walk(tree))
    statuses = {n["status"] for n in nodes if "status" in n}
    identifiers = [{k: n[k] for k in ("type", "id", "ref", "scope", "status", "or_later") if k in n}
                   for n in nodes if n["type"] in ("license", "exception", "license_ref", "addition_ref")]
    return dict(base, assertion_kind="expression", canonical=render(tree), tree=tree,
                operators={"AND": sum(len(n["args"]) - 1 for n in nodes if n["type"] == "and"),
                           "OR": sum(len(n["args"]) - 1 for n in nodes if n["type"] == "or"),
                           "WITH": sum(n["type"] == "with" for n in nodes)},
                identifiers=identifiers,
                list_status="contains_unknown" if "unknown" in statuses else "contains_deprecated" if "deprecated" in statuses else "all_listed",
                contains_document_scoped_refs="document_scoped" in statuses)


def to_licensing_declared_license(parsed: dict) -> dict:
    """The #722 ``declared_license`` for a parsed value: NONE and NOASSERTION declare nothing."""
    return {"spdx": parsed["canonical"]} if parsed["assertion_kind"] == "expression" else {}


@dataclass
class SpdxClaimStore:
    """In-memory store of parsed SPDX license claims."""

    claims: dict[str, dict[str, Any]] = field(default_factory=dict)

    def record(self, operation: dict) -> dict:
        subject_kind, subject_id = operation.get("subject_kind"), str(operation.get("subject_id") or "")
        if subject_kind not in SUBJECT_KINDS or not subject_id:
            return {"disposition": "refused", "reason": "invalid_subject"}
        origin = operation.get("claim_origin")
        if origin not in CLAIM_ORIGINS:
            return {"disposition": "refused", "reason": "invalid_claim_origin"}
        spdx_field = operation.get("spdx_field")
        if spdx_field not in SPDX_FIELDS:
            return {"disposition": "refused", "reason": "invalid_spdx_field"}
        source = operation.get("source") or {}
        if not str(source.get("source_id", "")).strip() or not ISO_DT_RE.fullmatch(str(source.get("recorded_at", ""))):
            return {"disposition": "refused", "reason": "invalid_source"}
        try:
            parsed = parse_expression(operation.get("expression"), operation.get("policy"), source.get("document_namespace"))
        except SpdxRefused as error:
            return {"disposition": "refused", "reason": error.reason, "detail": error.detail}
        claim_id = str(uuid.uuid5(CLAIM_NAMESPACE, "\x1f".join(
            (subject_kind, subject_id, origin, spdx_field, source["source_id"], parsed["canonical"]))))
        if claim_id in self.claims:
            return {"disposition": "refused", "reason": "duplicate_claim"}
        record = {"contract_version": CONTRACT_VERSION, "collection": COLLECTION, "claim": dict(
            parsed, claim_id=claim_id, subject_kind=subject_kind, subject_id=subject_id, claim_origin=origin,
            spdx_field=spdx_field, expression_raw=operation.get("expression"),
            source={"source_id": source["source_id"], "document_namespace": source.get("document_namespace"),
                    "recorded_at": source["recorded_at"]})}
        self.claims[claim_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": record}

    def apply(self, operation: dict) -> dict:
        if operation.get("target_collection", COLLECTION) != COLLECTION:
            return {"disposition": "refused", "reason": "forbidden_target_collection"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_installation_or_tenant_data", "forbidden_fields": forbidden}
        op_type = operation.get("operation")
        if op_type == "parse":
            try:
                parsed = parse_expression(operation.get("expression"), operation.get("policy"), operation.get("document_namespace"))
            except SpdxRefused as error:
                return {"disposition": "refused", "reason": error.reason, "detail": error.detail}
            return {"disposition": "accepted", "reason": "ok", "parsed": parsed}
        if op_type == "record_expression":
            return self.record(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
