"""Catalog identity resolution (UAD-E02-WP13-T01, #278). Standard library only, Python 3.12+.

Resolves an observed item to a catalog product, revision or release:

* Strong evidence: an exact, normalized documented identifier (PCI, USB, SMBIOS product
  string from the hardware catalog, #239; canonical PURL from the software catalog, #241).
* Weak evidence: the display name equals a product title or governed alias (case-insensitive).

Decision rules:

1. One identifier subject, no other identifier subject, and the name does not point only to
   other products: ``resolved`` (method ``identifier_exact``, confidence 1.0).
2. Identifiers pointing to several subjects, or identifier and name disagreeing: ``needs_review``.
3. Name matches only: ``needs_review``, never resolved, however many or few candidates.
4. No candidate at all: ``unresolved_unknown`` (a possible new catalog entry); nothing is
   invented in the catalog.

Every unresolved observation becomes its own review item, keyed by tenant and observation;
items are never merged by name. A manual override is recorded with reviewer, reason, evidence
and time, and later overrides supersede earlier ones without removing them. Resolution
records live with the observation in user_data; the catalog is only read.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

IDENTIFIER_FORMS = {
    "pci": re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}(:[0-9a-f]{4}:[0-9a-f]{4})?$"),
    "usb": re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$"),
    "smbios_product": re.compile(r"^type[124]:[^|]+\|[^|]+$"),
    "purl": re.compile(r"^pkg:[a-z0-9.+-]+/"),
}
IDENTIFIER_CONFIDENCE = 1.0


class OverrideRejected(Exception):
    """A manual override that lacks provenance or names an unknown subject."""


def build_catalog_index(hardware: dict, software: dict) -> dict:
    """Read-only index of catalog identifiers, names and subjects."""
    subjects, identifiers, names = {}, {}, {}
    products = {p["id"]: p for p in hardware.get("products", [])}
    for product in products.values():
        subjects[product["id"]] = {"kind": "hardware_product", "product_id": product["id"],
                                   "vendor_id": product["vendor_id"], "title": product["title"]}
        names.setdefault(product["title"].casefold(), set()).add(product["id"])
    for revision in hardware.get("revisions", []):
        product = products.get(revision["product_id"], {})
        subjects[revision["id"]] = {"kind": "hardware_revision", "product_id": revision["product_id"],
                                    "vendor_id": product.get("vendor_id"), "title": product.get("title"),
                                    "revision_label": revision.get("revision_label")}
    for alias in hardware.get("aliases", []):
        names.setdefault(alias["alias"].casefold(), set()).add(alias["product_id"])
    for identifier in hardware.get("identifiers", []):
        identifiers.setdefault((identifier["namespace"], identifier["value"]), set()).add(identifier["subject_id"])
    sw_products = {p["id"]: p for p in software.get("products", [])}
    for product in sw_products.values():
        subjects[product["id"]] = {"kind": "software_product", "product_id": product["id"],
                                   "vendor_id": product.get("publisher_id"), "title": product["name"]}
        names.setdefault(product["name"].casefold(), set()).add(product["id"])
    releases = {r["id"]: r for r in software.get("releases", [])}
    for release in releases.values():
        subjects[release["id"]] = {"kind": "software_release", "product_id": release["product_id"],
                                   "vendor_id": sw_products.get(release["product_id"], {}).get("publisher_id"),
                                   "title": sw_products.get(release["product_id"], {}).get("name"),
                                   "version": release.get("version_raw")}
    for package in software.get("packages", []):
        identifiers.setdefault(("purl", package["id"]), set()).add(package["release_id"])
    return {"subjects": subjects, "identifiers": identifiers, "names": names}


def resolve_observation(observation: dict, index: dict) -> dict:
    """Return a resolution record for one observation. The index is not modified."""
    rationale, candidates = [], {}
    rejected_inputs = []
    for item in observation.get("identifiers", []):
        namespace, value = item.get("namespace"), item.get("value")
        form = IDENTIFIER_FORMS.get(namespace)
        if form is None or not isinstance(value, str) or not form.match(value):
            rejected_inputs.append(f"{namespace}={value}")
            rationale.append(f"identifier {namespace}={value} is not in normalized form; not used")
            continue
        found = index["identifiers"].get((namespace, value), set())
        if not found:
            rationale.append(f"identifier {namespace}={value} is not in the catalog")
        for subject in sorted(found):
            candidates.setdefault(subject, []).append({"evidence": "identifier", "detail": f"{namespace}={value}"})
            rationale.append(f"identifier {namespace}={value} documents {subject}")
    identifier_subjects = set(candidates)
    identifier_products = {index["subjects"][s]["product_id"] for s in identifier_subjects}

    display = observation.get("display_name")
    name_products = set(index["names"].get(display.casefold(), set())) if display else set()
    for product in sorted(name_products):
        candidates.setdefault(product, []).append({"evidence": "name", "detail": display})
        rationale.append(f"display name '{display}' equals the title or alias of {product}")

    if len(identifier_subjects) == 1 and (not name_products or identifier_products & name_products):
        subject = next(iter(identifier_subjects))
        status, chosen, confidence, method = "resolved", subject, IDENTIFIER_CONFIDENCE, "identifier_exact"
        rationale.append(f"resolved to {subject}: one documented identifier match")
    elif len(identifier_subjects) > 1:
        status, chosen, confidence, method = "needs_review", None, None, "identifier_conflict"
        rationale.append("identifiers document several catalog subjects; deferred to review")
    elif identifier_subjects:
        status, chosen, confidence, method = "needs_review", None, None, "identifier_name_disagree"
        rationale.append("identifier and display name point to different products; deferred to review")
    elif name_products:
        status, chosen, confidence, method = "needs_review", None, None, "name_only"
        rationale.append("only the display name matches; names never resolve on their own")
    else:
        status, chosen, confidence, method = "unresolved_unknown", None, None, "no_candidate"
        rationale.append("no documented identifier or name matches; possible new catalog entry")

    candidate_list = [{"subject_id": s, "kind": index["subjects"][s]["kind"], "evidence": e}
                      for s, e in sorted(candidates.items())]
    return {
        "tenant_id": observation["tenant_id"],
        "observation_id": observation["observation_id"],
        "raw_digest": observation.get("raw_digest"),
        "status": status,
        "subject_id": chosen,
        "confidence": confidence,
        "method": method,
        "candidates": candidate_list,
        "alternatives": [c["subject_id"] for c in candidate_list if c["subject_id"] != chosen],
        "rationale": rationale,
        "rejected_inputs": rejected_inputs,
        "overrides": [],
    }


class ReviewQueue:
    """One review item per unresolved observation, keyed by tenant and observation."""

    def __init__(self):
        self.items: dict[tuple[str, str], dict] = {}

    def submit(self, resolution: dict) -> dict | None:
        if resolution["status"] == "resolved":
            return None
        key = (resolution["tenant_id"], resolution["observation_id"])
        item = {"review_item_id": f"review/{key[0]}/{key[1]}", "tenant_id": key[0],
                "observation_id": key[1], "reason": resolution["method"],
                "candidates": [c["subject_id"] for c in resolution["candidates"]]}
        self.items[key] = item
        return item


def apply_override(resolution: dict, override: dict, index: dict) -> dict:
    """Return a new resolution with the override applied and recorded."""
    for field in ("reviewer", "reason", "evidence", "decided_at", "decision"):
        if not override.get(field):
            raise OverrideRejected(f"override needs {field}")
    result = copy.deepcopy(resolution)
    decision = override["decision"]
    if decision == "accept":
        subject = override.get("subject_id")
        if subject not in index["subjects"]:
            raise OverrideRejected(f"unknown catalog subject {subject}")
        outside = subject not in [c["subject_id"] for c in resolution["candidates"]]
        if outside and not override.get("outside_candidates"):
            raise OverrideRejected("subject is outside the candidate set; set outside_candidates with evidence")
        result.update(status="resolved", subject_id=subject, confidence=IDENTIFIER_CONFIDENCE, method="manual_override")
    elif decision in ("reject_all", "new_entry_requested"):
        result.update(status="needs_catalog_entry" if decision == "new_entry_requested" else "rejected",
                      subject_id=None, confidence=None, method="manual_override")
    else:
        raise OverrideRejected(f"unknown decision {decision}")
    result["alternatives"] = [c["subject_id"] for c in result["candidates"] if c["subject_id"] != result["subject_id"]]
    result["overrides"] = resolution["overrides"] + [dict(override)]
    result["rationale"] = resolution["rationale"] + [f"manual override by {override['reviewer']}: {override['reason']}"]
    return result


def run_fixture(path: Path | str, root: Path | str | None = None) -> list[str]:
    path = Path(path)
    fixture = json.loads(path.read_text(encoding="utf-8"))
    # Default root: the fixture lives at <root>/tests/fixtures/planning/e02/<file>.json
    root = Path(root) if root else path.resolve().parents[4]
    hardware = json.loads((root / fixture["catalog_sources"]["hardware"]).read_text(encoding="utf-8"))["catalog"]
    software = json.loads((root / fixture["catalog_sources"]["software"]).read_text(encoding="utf-8"))["catalog"]
    before = copy.deepcopy((hardware, software))
    index = build_catalog_index(hardware, software)
    queue, failures, resolutions = ReviewQueue(), [], {}
    for case in fixture["observations"]:
        resolution = resolve_observation(case["observation"], index)
        resolutions[case["name"]] = resolution
        queue.submit(resolution)
        for key, expected in case["expect"].items():
            actual = resolution[key]
            if key in ("candidates",):
                actual = [c["subject_id"] for c in actual]
            if actual != expected:
                failures.append(f"{case['name']}: {key} {actual!r} != {expected!r}")
    if len(queue.items) != fixture["expect_review_items"]:
        failures.append(f"review items {len(queue.items)} != {fixture['expect_review_items']}")
    for case in fixture["overrides"]:
        try:
            result = apply_override(resolutions[case["resolution"]], case["override"], index)
        except OverrideRejected as error:
            if not case.get("expect_rejected"):
                failures.append(f"{case['name']}: unexpected rejection: {error}")
            continue
        if case.get("expect_rejected"):
            failures.append(f"{case['name']}: expected rejection, was applied")
            continue
        for key, expected in case["expect"].items():
            actual = len(result["overrides"]) if key == "override_count" else result[key]
            if actual != expected:
                failures.append(f"{case['name']}: {key} {actual!r} != {expected!r}")
    if (hardware, software) != before:
        failures.append("catalog was modified during resolution")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/planning/e02/catalog-resolution.json"
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
