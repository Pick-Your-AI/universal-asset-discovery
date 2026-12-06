"""Per-device passive compute capability profiles (UAD-E06-WP09-T01, #491).

Builds one profile per device from admitted observations: the CPU through the #442 CPU
capability normalization (itself over the #440 offline replay) and each GPU through the #443
GPU capability normalization. Passive Phase 1 only: synthetic replay, no workload,
credentials, live endpoints or execution claim.

Rules:
* Provenance is preserved verbatim for every admitted observation (device UUID, source id,
  source record id, observation and ingestion time, adapter and schema version). An
  observation with missing, placeholder ("unknown-device", ...) or malformed provenance is
  refused (the #442 provenance check), as is one for another device. The adapter and schema
  versions are those the producing module records: #440 stamps its adapter's versions, and
  #443 keeps an entry's own versions or stamps its constants when the entry omits them.
* Every field is known or explicitly unknown. CPU and GPU limits carry their status;
  shared (generic system) memory is never a dedicated GPU memory limit; #443's
  "unreported" memory placeholder is unknown, not zero.
* Evidence age is the profile's as-of time minus the observation time; evidence older than
  STALE_AFTER_SECONDS is stale. Stale values are kept and marked, and stale evidence never
  supports eligibility.
* Reported support is not runtime qualification: a backend reported by an adapter is
  ``reported``; it is ``qualified`` only from a separate, fresh, passing runtime
  qualification observation for the same GPU and backend.
* Eligibility is a statement about capability evidence only. Opt-in (consent) and owner
  resource budgets are separate sections; neither changes eligibility, and eligibility never
  implies either. Consent is never inferred.
* The profile is never a work plan: ``work_plan`` is null, ``implicit_consent`` false,
  ``availability_guaranteed`` false. The #440 and #443 control logs are carried into the
  profile (a requested control operation is logged and refused, never run), and a trap
  standing in for a scheduler records any call; the builder has no path to it.
* Partial multi-GPU data stays partial: GPUs are never collapsed, a GPU without a
  vendor/device tuple keeps it unknown, and fewer entries than the source's reported GPU
  count marks the enumeration partial.

Python 3.12+ standard library only. This directory has NO ``__init__.py`` (the integration
test collision rule); sibling modules load under unique names with ``sys.modules``
registered before ``exec_module``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys
from typing import Any, Mapping

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]


def _load(name: str, relative: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    spec.loader.exec_module(module)
    return module


cpu_normalization = _load("e06_profiles_cpu_capability_normalization_442",
                          "tests/integration/compute/cpu-capability-normalization/e06_cpu_capability_normalization.py")
gpu_normalization = _load("e06_profiles_gpu_capability_normalization_443",
                          "tests/integration/compute/gpu-capability-normalization/e06_gpu_capability_normalization.py")

PROFILE_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"
STALE_AFTER_SECONDS = 7 * 24 * 3600          # provisional, not measured
CONSENT_STATES = ("granted", "disabled", "absent")
QUALIFICATION_RESULTS = ("passed", "failed")


class ProfileRefused(ValueError):
    pass


class ControlTrap:
    """Stands in for every scheduler and control surface; any call is recorded and refused."""

    def __init__(self):
        self.calls: list[str] = []

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)

        def refuse(*args, **kwargs):
            self.calls.append(name)
            raise RuntimeError(f"passive phase: {name} is not allowed")
        return refuse


def _utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _age(observed_at: str, as_of: datetime) -> dict[str, Any]:
    age = int((as_of - _utc(observed_at)).total_seconds())
    if age < 0:
        return {"evidence_age_seconds": age, "freshness": "future"}       # observed after as-of: not evidence
    return {"evidence_age_seconds": age, "freshness": "stale" if age > STALE_AFTER_SECONDS else "fresh"}


def _provenance(observation: Mapping[str, Any], device_uuid: str) -> dict[str, Any]:
    cpu_normalization.check_provenance(observation)          # missing / placeholder / malformed -> refused
    if observation["device_uuid"] != device_uuid:
        raise cpu_normalization.ObservationRefused("observation belongs to another device")
    return {field: observation[field] for field in cpu_normalization.adapter_integration.REQUIRED_OBSERVATION_FIELDS}


# ------------------------------------------------------------------------- CPU
def _cpu_section(device_uuid, scenario, as_of, refusals):
    if scenario is None:
        return {"status": "unknown", "reason": "no_cpu_observation"}, []
    result = cpu_normalization.replay_and_normalize(scenario)
    refusals.extend(f"cpu: {r}" for r in result["refusals"])
    records = [r for r in result["records"] if r["provenance"]["device_uuid"] == device_uuid]
    refusals.extend(f"cpu: observation for another device {r['provenance']['device_uuid']}"
                    for r in result["records"] if r["provenance"]["device_uuid"] != device_uuid)
    if not records:
        return {"status": "unknown", "reason": "no_admitted_cpu_observation"}, result["control_log"]
    record = max(records, key=lambda r: r["provenance"]["observed_at"])
    topology = record["topology"]
    return {
        "status": "known" if topology["status"] in ("complete", "partial") else topology["status"],
        "architecture": record["architecture"]["value"],
        "limits": {"logical_threads": topology["logical_threads"], "physical_cores": topology["physical_cores"],
                   "sockets": topology["sockets"], "topology_status": topology["status"]},
        "capabilities": record["instructions"]["capabilities"],
        "frequency": record["frequency"],
        **_age(record["provenance"]["observed_at"], as_of),
        "provenance": record["provenance"],
    }, result["control_log"]


# ------------------------------------------------------------------------- GPU
def _memory_limit(gpu):
    if gpu["memory_type"] == "shared":
        return {"status": "unknown", "reason": "shared_system_memory_is_not_a_dedicated_limit",
                "reported": {"value": gpu["memory_value"], "unit": gpu["memory_unit"], "type": "shared"}}
    if gpu["memory_unit"] == "unreported" or gpu["memory_value"] is None:
        return {"status": "unknown", "reason": "not_reported"}
    if gpu["memory_type"] != "dedicated":
        return {"status": "unknown", "reason": "memory_type_unknown",
                "reported": {"value": gpu["memory_value"], "unit": gpu["memory_unit"], "type": gpu["memory_type"]}}
    if gpu["memory_unit"] in (None, "", "unknown"):
        return {"status": "unknown", "reason": "unit_not_reported",
                "reported": {"value": gpu["memory_value"], "unit": None, "type": "dedicated"}}
    return {"status": "known", "value": gpu["memory_value"], "unit": gpu["memory_unit"], "type": "dedicated"}


def _gpu_section(device_uuid, gpu_input, qualifications, as_of, refusals):
    if not gpu_input:
        for q in qualifications:
            refusals.append(f"qualification {q.get('slot_key')}: matches no reported GPU backend")
        return {"enumeration": "unknown", "gpus": [], "backends": []}, []
    entries = gpu_input.get("entries", [])
    replay = gpu_normalization.GpuNormalizationReplay()
    normalized = replay.replay(entries, driver_api_available=bool(gpu_input.get("driver_api_available")))
    gpus = []
    for record in normalized["records"]:
        try:
            provenance = _provenance(record["provenance"], device_uuid)
        except cpu_normalization.ObservationRefused as refused:
            refusals.append(f"gpu {record['slot_key']}: {refused}")
            continue
        tuple_known = record["vendor_id"] != "unknown" and record["device_id"] != "unknown"
        gpus.append({
            "slot_key": record["slot_key"], "vendor_id": record["vendor_id"], "device_id": record["device_id"],
            "identity": "known" if tuple_known else "unknown", "model": record["model"],
            "adapter_kind": record["adapter_kind"], "memory_limit": _memory_limit(record),
            "backend": {"name": record["backend"], "support": "reported" if record["backend"] != "unknown" else "unknown"},
            **_age(record["provenance"]["observed_at"], as_of), "provenance": provenance,
        })
    reported_count = gpu_input.get("reported_gpu_count")
    if not gpus:
        enumeration = "unknown"
    elif (reported_count is not None and len(gpus) < reported_count) or len(gpus) < len(entries) or \
            any(g["identity"] == "unknown" for g in gpus):
        enumeration = "partial"
    else:
        enumeration = "complete"
    for gpu in gpus:
        gpu["backend"]["qualification"] = _qualification(gpu, qualifications, device_uuid, as_of, refusals)
    reported = {(g["slot_key"], g["backend"]["name"]) for g in gpus if g["backend"]["support"] == "reported"}
    for q in qualifications:
        if (q.get("slot_key"), q.get("backend")) not in reported:
            refusals.append(f"qualification {q.get('slot_key')}: matches no reported GPU backend")
    backends = sorted({g["backend"]["name"] for g in gpus if g["backend"]["support"] == "reported"})
    return ({"enumeration": enumeration, "reported_gpu_count": reported_count, "gpus": gpus, "backends": backends},
            normalized["control_log"])


def _qualification(gpu, qualifications, device_uuid, as_of, refusals):
    """``qualified`` only from a fresh passing runtime qualification for this GPU and backend."""
    matching = []
    for q in qualifications:
        if q.get("slot_key") != gpu["slot_key"] or q.get("backend") != gpu["backend"]["name"]:
            continue
        try:
            provenance = _provenance(q, device_uuid)
        except cpu_normalization.ObservationRefused as refused:
            refusals.append(f"qualification {gpu['slot_key']}: {refused}")
            continue
        if q.get("result") not in QUALIFICATION_RESULTS:
            refusals.append(f"qualification {gpu['slot_key']}: result must be passed or failed")
            continue
        matching.append({**provenance, "result": q["result"]})
    if gpu["backend"]["support"] != "reported":
        return {"status": "not_applicable", "reason": "backend_not_reported"}
    if not matching:
        return {"status": "not_qualified", "reason": "no_runtime_qualification_observed"}
    latest = max(matching, key=lambda q: q["observed_at"])
    age = _age(latest["observed_at"], as_of)
    if age["freshness"] != "fresh":
        reason = "qualification_evidence_stale" if age["freshness"] == "stale" else "qualification_evidence_after_as_of"
        return {"status": "not_qualified", "reason": reason, **age, "result": latest["result"]}
    return {"status": "qualified" if latest["result"] == "passed" else "failed", **age, "provenance": latest}


# ------------------------------------------------------------------------- profile
def _eligibility(cpu, gpu):
    """Capability evidence only: never consent, budgets, scheduling or availability."""
    backends = {}
    for g in gpu["gpus"]:
        name = g["backend"]["name"]
        if g["backend"]["support"] != "reported":
            continue
        q = g["backend"]["qualification"]
        if g["freshness"] != "fresh":
            status = "stale_evidence" if g["freshness"] == "stale" else "future_evidence"
        elif q["status"] == "qualified":
            status = "capability_evidenced"
        elif q["status"] == "failed":
            status = "qualification_failed"
        else:
            status = "reported_not_qualified"
        backends.setdefault(name, []).append({"slot_key": g["slot_key"], "status": status})
    cpu_status = ("unknown" if cpu.get("status") != "known" else
                  "stale_evidence" if cpu.get("freshness") == "stale" else
                  "future_evidence" if cpu.get("freshness") == "future" else "capability_evidenced")
    return {"meaning": "capability evidence only; not consent, budget, schedule or availability",
            "cpu": cpu_status, "gpu_backends": backends}


def _participation(consent):
    state = (consent or {}).get("state", "absent")
    if state not in CONSENT_STATES:
        raise ProfileRefused(f"consent state must be one of {CONSENT_STATES}")
    if state != "absent" and not (consent or {}).get("source_record_id"):
        raise ProfileRefused("a stated consent needs the source record it came from")
    return {"opt_in": state, "source": (consent or {}).get("source_record_id"),
            "inferred": False, "may_execute_in_phase_1": False}


def _budgets(budget):
    if not budget:
        return {"status": "not_set"}
    return {"status": "set", "limits": dict(budget), "applies_to": "future opt-in work only; not used for eligibility"}


def build_profile(device: Mapping[str, Any], *, control: ControlTrap | None = None) -> dict[str, Any]:
    """One passive profile for one device. ``control`` is the scheduler/control surface; the
    builder never calls it."""
    device_uuid = device["device_uuid"]
    as_of = _utc(device["as_of"])
    refusals: list[str] = []
    cpu, cpu_control_log = _cpu_section(device_uuid, device.get("cpu"), as_of, refusals)
    gpu, gpu_control_log = _gpu_section(device_uuid, device.get("gpu"), device.get("qualifications", []), as_of, refusals)
    control_log = list(cpu_control_log) + list(gpu_control_log)
    return {
        "profile_version": PROFILE_VERSION, "schema_version": SCHEMA_VERSION,
        "device_uuid": device_uuid, "as_of": device["as_of"],
        "cpu": cpu, "gpu": gpu,
        "eligibility": _eligibility(cpu, gpu),
        "participation": _participation(device.get("consent")),
        "resource_budget": _budgets(device.get("budget")),
        "work_plan": None, "implicit_consent": False, "availability_guaranteed": False,
        "refusals": refusals, "adapter_control_log": control_log,
        "scheduler_calls": list(control.calls) if control is not None else [],
    }
