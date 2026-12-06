"""Validate the universal software catalog model (UAD-E02-WP05-T01, #241).

Standard library only; compatible with Python 3.12+. Checks a catalog dataset
``{entity: [record, ...]}`` against ``contract.json``:

* no tenant, user, device, installation, raw payload or serial field at any depth;
* identifiers, required fields, references and (product, edition, version) uniqueness;
* packages are canonical PURLs of an allowed type whose version equals the release version;
* license claims: SPDX expression syntax, status rules, redistribution disposition,
  and superseding evidence (same subject, not earlier, no cycles).

License compatibility is recorded as metadata (status and redistribution disposition);
this module does not decide legal compatibility.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, unquote

HERE = Path(__file__).resolve().parent
CONTRACT_PATH = HERE / "contract.json"
SPDX_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+:-]+)")


def load_contract(path: Path = CONTRACT_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# -- PURL ----------------------------------------------------------------------------------

def parse_purl(purl: str) -> dict:
    if not purl.startswith("pkg:"):
        raise ValueError("PURL must start with 'pkg:'")
    rest = purl[4:]
    rest, _, subpath = rest.partition("#")
    rest, _, query = rest.partition("?")
    path, at, version = rest.rpartition("@") if "@" in rest else (rest, "", "")
    segments = path.split("/")
    if len(segments) < 2 or not segments[0] or not segments[-1]:
        raise ValueError("PURL needs a type and a name")
    qualifiers = {}
    for pair in [p for p in query.split("&") if p]:
        key, _, value = pair.partition("=")
        qualifiers[key] = unquote(value)
    return {"type": segments[0], "namespace": [unquote(s) for s in segments[1:-1]],
            "name": unquote(segments[-1]), "version": unquote(version) if at else None,
            "qualifiers": qualifiers, "subpath": subpath}


def canonical_purl(purl: str) -> str:
    """Return the canonical form: lowercase type, normalized names for case-insensitive types,
    lowercase and sorted qualifier keys, no empty qualifiers, percent-encoded components."""
    p = parse_purl(purl)
    kind = p["type"].lower()
    name, namespace = p["name"], p["namespace"]
    if kind in {"deb", "npm", "pypi"}:
        name = name.lower()
        namespace = [n.lower() for n in namespace]
    if kind == "pypi":
        name = name.replace("_", "-")
    enc = lambda s: quote(s, safe=".-_~+")
    out = "pkg:" + "/".join([kind, *map(enc, namespace), enc(name)])
    if p["version"] is not None:
        out += "@" + enc(p["version"])
    qualifiers = sorted((k.lower(), v) for k, v in p["qualifiers"].items() if v != "")
    if qualifiers:
        out += "?" + "&".join(f"{k}={quote(v, safe='.-_~+:/')}" for k, v in qualifiers)
    if p["subpath"]:
        out += "#" + p["subpath"].strip("/")
    return out


# -- SPDX expression syntax ----------------------------------------------------------------

def spdx_syntax_ok(expression: str) -> bool:
    """Check SPDX license expression syntax (ids, LicenseRef-, AND, OR, WITH, parentheses).
    Identifiers are not checked against the SPDX list; that needs the pinned list."""
    tokens, position = [], 0
    while position < len(expression):
        match = SPDX_TOKEN.match(expression, position)
        if not match:
            return False
        tokens.append(match.group(1))
        position = match.end()
        if expression[position:].strip() == "":
            break
    operators = {"AND", "OR", "WITH"}
    index = 0

    def simple():
        nonlocal index
        if index >= len(tokens) or tokens[index] in operators | {"(", ")"} or tokens[index].upper() in operators:
            return False
        index += 1
        return True

    def factor():
        nonlocal index
        if index < len(tokens) and tokens[index] == "(":
            index += 1
            if not expr() or index >= len(tokens) or tokens[index] != ")":
                return False
            index += 1
            return True
        if not simple():
            return False
        if index < len(tokens) and tokens[index] == "WITH":
            index += 1
            return simple()
        return True

    def chain(inner, operator):
        nonlocal index
        if not inner():
            return False
        while index < len(tokens) and tokens[index] == operator:
            index += 1
            if not inner():
                return False
        return True

    def term():
        return chain(factor, "AND")

    def expr():
        return chain(term, "OR")

    return bool(tokens) and expr() and index == len(tokens)


# -- dataset validation --------------------------------------------------------------------

def _leaks(value, path, contract):
    fields = set(contract["forbidden_fields"])
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = key.lower()
            if lowered in fields or any(s in lowered for s in contract["forbidden_substrings"]):
                yield f"leak: {path}.{key}"
            yield from _leaks(item, f"{path}.{key}", contract)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaks(item, f"{path}[{index}]", contract)


def _date(value):
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def validate(dataset: dict, contract: dict | None = None) -> list[str]:
    contract = contract or load_contract()
    entities = contract["entities"]
    errors = list(_leaks(dataset, "$", contract))
    index = {name: {} for name in entities}
    for name, records in dataset.items():
        if name not in entities:
            errors.append(f"unknown entity: {name}")
            continue
        spec = entities[name]
        for position, record in enumerate(records):
            where = f"{name}[{position}]"
            for field in spec["required"]:
                if field not in record:
                    errors.append(f"missing field: {where}.{field}")
            record_id = record.get("id", "")
            if not str(record_id).startswith(spec["id_prefix"]):
                errors.append(f"bad id: {where} must start with {spec['id_prefix']}")
            if record_id in index[name]:
                errors.append(f"duplicate id: {where} {record_id}")
            index[name][record_id] = record
            if "evidence" in record and not record["evidence"]:
                errors.append(f"no evidence: {where}")

    for name, spec in entities.items():
        for position, record in enumerate(dataset.get(name, [])):
            where = f"{name}[{position}]"
            for field, targets in spec.get("refs", {}).items():
                value = record.get(field)
                if value is None and field in ("edition_id", "supersedes"):
                    continue
                targets = targets if isinstance(targets, list) else [targets]
                if not any(value in index[t] for t in targets):
                    errors.append(f"dangling reference: {where}.{field} -> {value}")

    seen = set()
    for position, release in enumerate(dataset.get("releases", [])):
        where = f"releases[{position}]"
        key = tuple(release.get(f) for f in entities["releases"]["unique_together"])
        if key in seen:
            errors.append(f"duplicate release: {where} {key}")
        seen.add(key)
        if release.get("version_scheme") not in contract["version_schemes"]:
            errors.append(f"bad version scheme: {where}")
        if release.get("version_state") not in contract["version_states"]:
            errors.append(f"bad version state: {where}")
        if release.get("version_scheme") == "opaque" and release.get("version_state") == "comparable":
            errors.append(f"opaque version cannot be comparable: {where}")
        edition = index["editions"].get(release.get("edition_id"))
        if edition and edition.get("product_id") != release.get("product_id"):
            errors.append(f"edition of another product: {where}")

    for position, package in enumerate(dataset.get("packages", [])):
        where = f"packages[{position}]"
        try:
            parsed = parse_purl(package["id"])
            if canonical_purl(package["id"]) != package["id"]:
                errors.append(f"non-canonical purl: {where} {package['id']} (canonical {canonical_purl(package['id'])})")
            if parsed["type"].lower() not in contract["purl_types"]:
                errors.append(f"purl type not allowed: {where} {parsed['type']}")
            release = index["releases"].get(package.get("release_id"))
            if parsed["version"] is None:
                errors.append(f"purl without version: {where}")
            elif release and parsed["version"] != release.get("version_raw"):
                errors.append(f"purl version differs from release: {where}")
        except (ValueError, KeyError) as error:
            errors.append(f"bad purl: {where} {error}")

    claims = index["license_claims"]
    for position, claim in enumerate(dataset.get("license_claims", [])):
        where = f"license_claims[{position}]"
        status, expression = claim.get("status"), claim.get("spdx_expression")
        if status not in contract["license_statuses"]:
            errors.append(f"bad license status: {where}")
        elif status == "resolved":
            if not isinstance(expression, str) or not spdx_syntax_ok(expression) \
                    or re.search(r"\b(NOASSERTION|NONE)\b", expression):
                errors.append(f"resolved claim needs a valid SPDX expression: {where}")
        elif status == "noassertion" and expression != "NOASSERTION":
            errors.append(f"noassertion claim must carry NOASSERTION: {where}")
        elif status in ("unresolved", "conflicting") and expression is not None:
            errors.append(f"{status} claim must not carry an expression: {where}")
        if claim.get("redistribution") not in contract["redistribution_values"]:
            errors.append(f"bad redistribution value: {where}")
        elif status != "resolved" and claim["redistribution"] == "allowed_with_notices":
            errors.append(f"unresolved license cannot allow redistribution: {where}")
        if _date(claim.get("effective_from")) is None:
            errors.append(f"bad effective_from: {where}")
        previous = claims.get(claim.get("supersedes"))
        if previous:
            if previous.get("subject_id") != claim.get("subject_id"):
                errors.append(f"supersedes a claim on another subject: {where}")
            older, newer = _date(previous.get("effective_from")), _date(claim.get("effective_from"))
            if older and newer and newer < older:
                errors.append(f"superseding claim is earlier than the claim it replaces: {where}")
    for claim_id in claims:
        seen_ids, current = set(), claim_id
        while current in claims and claims[current].get("supersedes"):
            if current in seen_ids:
                errors.append(f"supersedes cycle at {claim_id}")
                break
            seen_ids.add(current)
            current = claims[current]["supersedes"]
    superseded = {c.get("supersedes") for c in claims.values() if c.get("supersedes")}
    for claim_id in superseded:
        if sum(1 for c in claims.values() if c.get("supersedes") == claim_id) > 1:
            errors.append(f"claim superseded twice: {claim_id}")
    return errors


def current_license(dataset: dict, subject_id: str) -> dict | None:
    """The claim on a subject that no other claim supersedes. Superseded claims stay in the catalog."""
    claims = [c for c in dataset.get("license_claims", []) if c["subject_id"] == subject_id]
    replaced = {c.get("supersedes") for c in claims}
    current = [c for c in claims if c["id"] not in replaced]
    return current[0] if len(current) == 1 else None


def apply_patch(dataset: dict, patch: list[dict]) -> dict:
    """Apply fixture mutations: {"op": "set"|"delete"|"append", "path": [...], "value": ...}."""
    result = copy.deepcopy(dataset)
    for change in patch:
        node = result
        for key in change["path"][:-1]:
            node = node[key]
        last = change["path"][-1]
        if change["op"] == "set":
            node[last] = change["value"]
        elif change["op"] == "delete":
            del node[last]
        elif change["op"] == "append":
            node[last].append(change["value"])
    return result


def run_fixture(path: Path | str) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    base_errors = validate(fixture["catalog"])
    if base_errors:
        failures.append(f"base catalog: {base_errors}")
    for case in fixture["negative_cases"]:
        errors = validate(apply_patch(fixture["catalog"], case["patch"]))
        if not any(e.startswith(case["expect_error"]) for e in errors):
            failures.append(f"{case['name']}: expected '{case['expect_error']}', got {errors}")
    for check in fixture.get("current_license", []):
        claim = current_license(fixture["catalog"], check["subject_id"])
        if (claim or {}).get("id") != check["expect_claim"]:
            failures.append(f"current license of {check['subject_id']}: {(claim or {}).get('id')} != {check['expect_claim']}")
    return failures


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/software-catalog.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
