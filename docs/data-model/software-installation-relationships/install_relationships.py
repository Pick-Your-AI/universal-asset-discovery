"""Software installation relationships (UAD-E02-WP09-T01, #249). Standard library only, Python 3.12+.

Install instances in ``user_data``, built from source sightings (the per-sighting rows in
``user_data.software_installations``) and linked to the shared software catalog by id only.

* Instance key: (tenant, device, source, package identity). The identity is a canonical PURL
  when the source gives one, otherwise the source's local key. Two versions on one device are
  two instances. Platform (os, arch), first and last sighting and end evidence are kept.
* Catalog link: from catalog identity resolution (#278). A resolution to a release or product
  that exists sets ``software_catalog_id``; anything else leaves it null and keeps the source
  claim. A resolution naming a missing catalog entry is refused: nothing is invented.
* Lifecycle, driven only by evidence:
    - ``installed`` on a sighting;
    - ``uninstalled`` on an explicit uninstall event, or when a full inventory from the same,
      accessible source no longer lists the instance;
    - ``unverified`` when the source reports it cannot read the inventory; that is never
      treated as an uninstall;
    - a later sighting after an uninstall starts a new instance (``reinstall_of``).
  A report older than the instance's latest evidence (stale) is recorded but never moves its
  state or dates backwards. Every transition is appended with its evidence; nothing is deleted.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]  # docs/data-model/software-installation-relationships/ -> root


class InstallError(Exception):
    pass


def _t(value):
    return datetime.fromisoformat(value)


def identity_key(identity: dict) -> str:
    if identity.get("purl"):
        return identity["purl"]
    if identity.get("source_local"):
        return "local:" + identity["source_local"]
    raise InstallError("a sighting needs a purl or a source-local identity")


class InstallLedger:
    def __init__(self, devices: dict, catalog_ids: set):
        self.devices = devices                   # device_id -> tenant_id
        self.catalog_ids = set(catalog_ids)
        self.instances: list[dict] = []
        self.late: list[dict] = []
        self._n = 0

    def _device(self, tenant_id, device_id):
        if self.devices.get(device_id) != tenant_id:
            raise InstallError("device not found in tenant")

    def _current(self, tenant_id, device_id, source_id, key):
        found = [i for i in self.instances if (i["tenant_id"], i["device_id"], i["source_id"], i["identity_key"])
                 == (tenant_id, device_id, source_id, key)]
        return found[-1] if found else None

    def _latest_evidence(self, instance):
        return max(_t(t["at"]) for t in instance["transitions"])

    def _transition(self, instance, state, at, evidence):
        instance["transitions"].append({"state": state, "at": at, "evidence": evidence})
        instance["state"] = state
        if state == "uninstalled":
            instance["ended_at"] = at

    def _catalog_id(self, resolution):
        subject = resolution.get("subject_id")
        if resolution.get("status") not in ("resolved", "resolved_manual") or not subject:
            return None
        if subject not in self.catalog_ids:
            raise InstallError(f"catalog entry {subject} does not exist; nothing is invented")
        return subject

    def report_inventory(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, full, items):
        self._device(tenant_id, device_id)
        if not accessible:
            for instance in self.instances:
                if (instance["tenant_id"], instance["device_id"], instance["source_id"]) == (tenant_id, device_id, source_id) \
                        and instance["state"] == "installed" and _t(observed_at) > self._latest_evidence(instance):
                    self._transition(instance, "unverified", observed_at, {"kind": "source_inaccessible", "observation_id": observation_id})
            return
        # Validate every item before changing anything, so a bad item never leaves a half-applied snapshot.
        checked = [(item, identity_key(item.get("identity") or {}), self._catalog_id(item.get("resolution") or {}))
                   for item in items]
        seen = set()
        for item, key, catalog_id in checked:
            seen.add(key)
            current = self._current(tenant_id, device_id, source_id, key)
            evidence = {"kind": "sighting", "observation_id": observation_id}
            if current is not None and _t(observed_at) <= self._latest_evidence(current):
                self.late.append({"instance_id": current["instance_id"], "observed_at": observed_at, "observation_id": observation_id})
                continue
            if current is None or current["state"] == "uninstalled":
                self._n += 1
                self.instances.append({
                    "tenant_id": tenant_id, "instance_id": f"inst-{self._n}", "device_id": device_id, "source_id": source_id,
                    "identity_key": key, "software_catalog_id": catalog_id, "match_status": "linked" if catalog_id else "unmatched",
                    "source_claim": copy.deepcopy({k: item[k] for k in ("identity", "name", "version_raw", "os", "arch") if k in item}),
                    "first_seen": observed_at, "last_seen": observed_at, "ended_at": None,
                    "reinstall_of": current["instance_id"] if current else None, "state": None, "transitions": []})
                self._transition(self.instances[-1], "installed", observed_at, evidence)
            else:
                current["last_seen"] = observed_at
                if current["state"] != "installed":
                    self._transition(current, "installed", observed_at, evidence)
                else:
                    current["transitions"].append({"state": "installed", "at": observed_at, "evidence": evidence})
        if full:
            for instance in self.instances:
                if (instance["tenant_id"], instance["device_id"], instance["source_id"]) == (tenant_id, device_id, source_id) \
                        and instance["identity_key"] not in seen and instance["state"] != "uninstalled" \
                        and _t(observed_at) > self._latest_evidence(instance):
                    self._transition(instance, "uninstalled", observed_at,
                                     {"kind": "absent_from_full_inventory", "observation_id": observation_id})

    def report_uninstall(self, tenant_id, device_id, source_id, identity, observed_at, observation_id):
        self._device(tenant_id, device_id)
        current = self._current(tenant_id, device_id, source_id, identity_key(identity))
        if current is None or current["state"] == "uninstalled":
            raise InstallError("no installed instance to uninstall")
        if _t(observed_at) <= self._latest_evidence(current):
            self.late.append({"instance_id": current["instance_id"], "observed_at": observed_at, "observation_id": observation_id})
            return
        self._transition(current, "uninstalled", observed_at, {"kind": "uninstall_event", "observation_id": observation_id})

    def view(self, tenant_id, device_id):
        self._device(tenant_id, device_id)
        return [i for i in self.instances if i["tenant_id"] == tenant_id and i["device_id"] == device_id]


def run_scenarios(scenarios, devices, catalog_ids) -> list[str]:
    failures = []
    for scenario in scenarios:
        ledger, name = InstallLedger(devices, catalog_ids), scenario["name"]
        for index, step in enumerate(scenario["steps"]):
            where = f"{name} step {index} ({step['op']})"
            try:
                if step["op"] == "inventory":
                    result = ledger.report_inventory(step["tenant"], step["device"], step["source"], step["observed_at"],
                                                     step["observation_id"], step.get("accessible", True), step.get("full", False),
                                                     step.get("items", []))
                elif step["op"] == "uninstall":
                    result = ledger.report_uninstall(step["tenant"], step["device"], step["source"], step["identity"],
                                                     step["observed_at"], step["observation_id"])
                elif step["op"] == "state":
                    result = [[i["identity_key"], i["state"], i["software_catalog_id"], i["first_seen"], i["last_seen"], i["ended_at"]]
                              for i in ledger.view(step["tenant"], step["device"])]
                elif step["op"] == "end_evidence":
                    result = [[i["identity_key"], i["transitions"][-1]["evidence"]["kind"]] for i in ledger.view(step["tenant"], step["device"])]
                elif step["op"] == "late_count":
                    result = len(ledger.late)
                elif step["op"] == "reinstall_of":
                    result = [[i["instance_id"], i["reinstall_of"]] for i in ledger.view(step["tenant"], step["device"])]
                else:
                    failures.append(f"{where}: unknown op")
                    continue
            except InstallError as error:
                if not step.get("expect_error"):
                    failures.append(f"{where}: unexpected error: {error}")
                continue
            if step.get("expect_error"):
                failures.append(f"{where}: expected an error, got success")
            elif "expect" in step and result != step["expect"]:
                failures.append(f"{where}: {result} != {step['expect']}")
    return failures


def catalog_ids_of(software_catalog: dict) -> set:
    return {r["id"] for name in ("products", "releases") for r in software_catalog.get(name, [])}


def run_fixture(path: Path | str, root: Path | str | None = None) -> list[str]:
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    root = Path(root) if root else REPO_ROOT
    catalog = json.loads((root / fixture["catalog_source"]).read_text(encoding="utf-8"))["catalog"]
    before = copy.deepcopy(catalog)
    failures = run_scenarios(fixture["scenarios"], fixture["devices"], catalog_ids_of(catalog))
    if catalog != before:
        failures.append("the catalog was modified")
    return failures


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().with_name("install-links.json"))
    problems = run_fixture(target)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {target}")
    sys.exit(1 if problems else 0)
