"""Hardware relationships (UAD-E02-WP08-T01, #247). Standard library only, Python 3.12+.

Two kinds of links, kept on their own side of the three-collection boundary (#235):

* ``user_data`` component links: which component sits in which slot of one device. Each link
  is backed by an observation and a source claim, and points to a catalog subject only by id.
    - ``resolved``: the claim resolved to a catalog revision;
    - ``partial``: it resolved to a product, revision unknown;
    - ``unmatched``: no catalog subject; the source claim is kept as is. No catalog record is
      ever created for it.
  Links are keyed by (tenant, device, slot): two identical components are two links.
  Full snapshots of a device's components, applied in observed-time order, install, replace and
  remove links. Ended links keep ``removed_at`` and ``replaced_by``; nothing is deleted. A
  snapshot older than the last applied one is kept as late and does not change current state.
* ``hardware_catalog`` structural links: a product or revision ``integrates`` or is
  ``compatible_with`` another, with evidence. They describe products only and carry no
  tenant, device, slot or serial field.

Catalog resolution comes from catalog identity resolution (#278): its ``status`` and
``subject_id`` are passed in with each snapshot item.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]  # docs/data-model/hardware-relationships/ -> repository root
UNIT_FIELDS = ("tenant_id", "device_id", "device_uuid", "slot", "observation_id", "link_id", "hostname")
STRUCTURAL_RELATIONS = ("integrates", "compatible_with")


class LinkError(Exception):
    pass


def _t(value):
    return datetime.fromisoformat(value)


def link_status(resolution: dict, catalog_subjects: dict) -> tuple[str, str | None]:
    """``catalog_subjects`` maps subject id -> "revision" (evidenced), "unresolved_revision" or "product"."""
    subject = resolution.get("subject_id")
    if resolution.get("status") not in ("resolved", "resolved_manual") or subject is None:
        return "unmatched", None
    if subject not in catalog_subjects:
        raise LinkError(f"catalog subject {subject} does not exist; no product record is invented")
    return ("resolved", subject) if catalog_subjects[subject] == "revision" else ("partial", subject)


class ComponentInventory:
    def __init__(self, devices: dict, catalog_subjects: dict):
        self.devices = devices                    # device_id -> tenant_id
        self.catalog_subjects = dict(catalog_subjects)
        self.links: list[dict] = []               # append-only; ended links stay
        self.events: list[dict] = []
        self._last_applied: dict[tuple[str, str], str] = {}
        self._counter = 0

    def _device(self, tenant_id, device_id):
        if self.devices.get(device_id) != tenant_id:
            raise LinkError(f"device {device_id} not found in tenant")

    def active(self, tenant_id, device_id):
        self._device(tenant_id, device_id)
        return [l for l in self.links if l["tenant_id"] == tenant_id and l["device_id"] == device_id and l["removed_at"] is None]

    def apply_snapshot(self, tenant_id, device_id, observation_id, observed_at, items) -> str:
        self._device(tenant_id, device_id)
        key = (tenant_id, device_id)
        if key in self._last_applied and _t(observed_at) < _t(self._last_applied[key]):
            self.events.append({"event": "late_snapshot_kept", "observation_id": observation_id, "observed_at": observed_at})
            return "late"
        slots = [i["slot"] for i in items]
        if len(slots) != len(set(slots)):
            raise LinkError("a snapshot lists the same slot twice")
        resolved = [(item, *link_status(item["resolution"], self.catalog_subjects)) for item in items]
        current = {l["slot"]: l for l in self.active(tenant_id, device_id)}
        changed = False
        for item, status, subject in resolved:
            existing = current.pop(item["slot"], None)
            claim = copy.deepcopy(item["claim"])
            if existing and existing["catalog_subject_id"] == subject and existing["source_claim"] == claim:
                continue
            new = self._new_link(tenant_id, device_id, item, status, subject, claim, observation_id, observed_at)
            if existing:
                existing.update(removed_at=observed_at, replaced_by=new["link_id"], ended_by=observation_id)
                self.events.append({"event": "replaced", "slot": item["slot"], "old": existing["link_id"], "new": new["link_id"], "at": observed_at})
            else:
                self.events.append({"event": "installed", "slot": item["slot"], "link": new["link_id"], "at": observed_at})
            changed = True
        for slot, gone in current.items():
            gone.update(removed_at=observed_at, replaced_by=None, ended_by=observation_id)
            self.events.append({"event": "removed", "slot": slot, "link": gone["link_id"], "at": observed_at})
            changed = True
        self._last_applied[key] = observed_at
        return "changed" if changed else "unchanged"

    def _new_link(self, tenant_id, device_id, item, status, subject, claim, observation_id, observed_at):
        self._counter += 1
        link = {"tenant_id": tenant_id, "link_id": f"link-{self._counter}", "device_id": device_id, "slot": item["slot"],
                "category": item["category"], "resolution_status": status, "catalog_subject_id": subject,
                "source_claim": claim, "observation_id": observation_id, "installed_at": observed_at,
                "removed_at": None, "replaced_by": None, "ended_by": None}
        self.links.append(link)
        return link

    def slot_history(self, tenant_id, device_id, slot):
        self._device(tenant_id, device_id)
        return [l for l in self.links if l["tenant_id"] == tenant_id and l["device_id"] == device_id and l["slot"] == slot]


def structural_link_errors(links: list[dict], catalog_subjects) -> list[str]:
    errors = []
    for index, link in enumerate(links):
        where = f"structural[{index}]"
        for field in link:
            if field.lower() in UNIT_FIELDS or "serial" in field.lower():
                errors.append(f"{where}: unit field {field} in the catalog")
        if link.get("relation") not in STRUCTURAL_RELATIONS:
            errors.append(f"{where}: relation must be one of {STRUCTURAL_RELATIONS}")
        for side in ("from_subject_id", "to_subject_id"):
            if link.get(side) not in catalog_subjects:
                errors.append(f"{where}: {side} {link.get(side)} not in the catalog")
        if not link.get("evidence"):
            errors.append(f"{where}: no evidence")
    return errors


def catalog_subjects_of(hardware_catalog: dict) -> dict:
    subjects = {p["id"]: "product" for p in hardware_catalog.get("products", [])}
    for revision in hardware_catalog.get("revisions", []):
        subjects[revision["id"]] = "revision" if revision.get("revision_status") == "evidenced" else "unresolved_revision"
    return subjects


def run_scenarios(scenarios: list[dict], devices: dict, subjects: dict) -> list[str]:
    failures = []
    for scenario in scenarios:
        inventory, name = ComponentInventory(devices, subjects), scenario["name"]
        for index, step in enumerate(scenario["steps"]):
            where = f"{name} step {index} ({step['op']})"
            try:
                if step["op"] == "snapshot":
                    result = inventory.apply_snapshot(step["tenant"], step["device"], step["observation_id"],
                                                      step["observed_at"], step["items"])
                elif step["op"] == "active":
                    result = sorted([l["slot"], l["resolution_status"], l["catalog_subject_id"]]
                                    for l in inventory.active(step["tenant"], step["device"]))
                elif step["op"] == "slot_history":
                    result = [[l["catalog_subject_id"], l["installed_at"], l["removed_at"], l["replaced_by"] is not None]
                              for l in inventory.slot_history(step["tenant"], step["device"], step["slot"])]
                elif step["op"] == "distinct_active_links":
                    result = len({l["link_id"] for l in inventory.active(step["tenant"], step["device"])})
                else:
                    failures.append(f"{where}: unknown op")
                    continue
            except LinkError as error:
                if not step.get("expect_error"):
                    failures.append(f"{where}: unexpected error: {error}")
                continue
            if step.get("expect_error"):
                failures.append(f"{where}: expected an error, got success")
            elif "expect" in step and result != step["expect"]:
                failures.append(f"{where}: {result} != {step['expect']}")
    return failures


def run_fixture(path: Path | str, root: Path | str | None = None) -> list[str]:
    path = Path(path)
    fixture = json.loads(path.read_text(encoding="utf-8"))
    root = Path(root) if root else REPO_ROOT
    catalog = json.loads((root / fixture["catalog_source"]).read_text(encoding="utf-8"))["catalog"]
    before = copy.deepcopy(catalog)
    subjects = catalog_subjects_of(catalog)
    failures = run_scenarios(fixture["scenarios"], fixture["devices"], subjects)
    for case in fixture["structural_cases"]:
        errors = structural_link_errors(case["links"], subjects)
        if bool(errors) != (case["expect"] == "reject"):
            failures.append(f"structural {case['name']}: expected {case['expect']}, got {errors}")
    if catalog != before:
        failures.append("the catalog was modified")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().with_name("hardware-links.json"))
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
