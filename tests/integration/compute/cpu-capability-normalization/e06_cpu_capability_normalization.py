"""CPU capability normalization over admitted adapter observations (UAD-E06-WP03-T01, #442).

Takes observations admitted by the #440 offline replay
(tests/integration/compute/boinc-and-folding-home-adapter-integration/) and normalizes
architecture, sockets, cores, logical threads, reported instruction flags and clocks into
typed units. Passive Phase 1 only: synthetic replay, no workload, credentials, live
endpoints or execution claim.

Rules:
* Provenance is preserved verbatim for every admitted observation: device UUID, source id,
  source record id, observation time, ingestion time, adapter version and schema version.
  An observation missing any of them is refused, not normalized; so is one carrying a #440
  placeholder ("unknown-device", ...), a device id that is not a UUID, or a time that is
  not ISO-8601 UTC.
* The payload format comes from the adapter and read operation that produced the
  observation (a declared table), never from the caller.
* Topology is a positive, bounded count or an explicit ``unknown``/``invalid``; counts that
  contradict each other (more cores than threads, sockets x cores-per-socket != cores, ...)
  mark the whole topology ``contradictory`` and keep every reported value.
* Instruction capabilities are ``reported`` or ``unknown``. A flag is reported only when the
  source's flag list contains it; absence from a list, a partial list, a model string or an
  architecture never makes a capability reported or absent. Nothing is inferred from the
  model name or the architecture alone (not even SSE2 on x86_64 or NEON on aarch64).
* Advertised (nominal) and observed (current) frequency are separate fields, each an integer
  in Hz converted from an explicit unit (Hz, kHz, MHz, GHz) or ``unknown``; a value without
  a unit, or out of bounds, is ``invalid``, never guessed.
* Architecture comes only from an architecture field, never from a vendor or model string.

Python 3.12+ standard library only. This directory has NO ``__init__.py`` (the integration
test collision rule); the sibling #440 module is loaded under a unique name with
``sys.modules`` registered before ``exec_module``.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import re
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


adapter_integration = _load(
    "e06_cpu_normalization_adapter_integration_440",
    "tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py",
)

NORMALIZER_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

#: Raw architecture strings -> canonical architecture. Anything else is ``unknown`` (raw kept).
ARCHITECTURES = {
    "x86_64": "x86_64", "amd64": "x86_64", "x64": "x86_64",
    "i386": "x86", "i686": "x86", "x86": "x86",
    "aarch64": "aarch64", "arm64": "aarch64",
    "armv7l": "arm", "armv7": "arm", "arm": "arm",
    "riscv64": "riscv64", "ppc64le": "ppc64le", "s390x": "s390x",
}
#: Capabilities reported on a per-flag basis. A source spelling maps to one capability.
CAPABILITY_FLAGS = {
    "sse2": ("sse2",), "sse4_2": ("sse4_2",), "avx": ("avx",), "avx2": ("avx2",),
    "avx512f": ("avx512f",), "fma": ("fma",), "aes": ("aes",),
    "neon": ("neon", "asimd"), "sve": ("sve",), "sve2": ("sve2",),
}
#: Provisional bounds, not measured.
TOPOLOGY_BOUNDS = {"sockets": 64, "physical_cores": 4096, "logical_threads": 8192}
MAX_THREADS_PER_CORE = 8
FREQUENCY_UNITS = {"hz": 1, "khz": 1_000, "mhz": 1_000_000, "ghz": 1_000_000_000}
FREQUENCY_BOUNDS_HZ = (1_000_000, 10_000_000_000)        # 1 MHz .. 10 GHz
PAYLOAD_FORMATS = ("boinc_host_info", "uad_cpu_report_v1")
#: The payload format is decided by the adapter and read operation that produced the
#: observation, never by the caller. The F@H shape is synthetic until its read surface
#: is verified (open item).
FORMAT_BY_SOURCE = {("boinc", "get_host_info"): "boinc_host_info",
                    ("foldingathome", "read_info"): "uad_cpu_report_v1"}
#: #440 fills missing provenance with these placeholders; they are not provenance.
PROVENANCE_PLACEHOLDERS = {"device_uuid": "unknown-device", "source_id": "unknown-source",
                           "source_record_id": "unknown-record"}
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_FLAG_RE = re.compile(r"^[a-z0-9_.]+$")


class ObservationRefused(ValueError):
    pass


# --------------------------------------------------------------------- fields
def _count(value, bound):
    """A positive bounded integer, or the reason it is not one."""
    if value is None:
        return {"status": "unknown", "value": None}
    if isinstance(value, bool) or not isinstance(value, int):
        return {"status": "invalid", "value": None, "reason": "not_an_integer", "reported": value}
    if value < 1:
        return {"status": "invalid", "value": None, "reason": "not_positive", "reported": value}
    if value > bound:
        return {"status": "invalid", "value": None, "reason": "above_bound", "reported": value}
    return {"status": "reported", "value": value}


def normalize_topology(sockets=None, cores_total=None, cores_per_socket=None, threads=None) -> dict[str, Any]:
    fields = {"sockets": _count(sockets, TOPOLOGY_BOUNDS["sockets"]),
              "physical_cores": _count(cores_total, TOPOLOGY_BOUNDS["physical_cores"]),
              "logical_threads": _count(threads, TOPOLOGY_BOUNDS["logical_threads"])}
    per_socket = _count(cores_per_socket, TOPOLOGY_BOUNDS["physical_cores"])
    contradictions = []
    s, c, t = (fields[k]["value"] for k in ("sockets", "physical_cores", "logical_threads"))
    p = per_socket["value"]
    if c is not None and t is not None and c > t:
        contradictions.append("more_cores_than_threads")
    if c is not None and t is not None and t > c * MAX_THREADS_PER_CORE:
        contradictions.append("more_than_8_threads_per_core")
    if s is not None and c is not None and s > c:
        contradictions.append("more_sockets_than_cores")
    if s is not None and p is not None and c is not None and s * p != c:
        contradictions.append("sockets_times_cores_per_socket_not_cores")
    if any(f["status"] == "invalid" for f in [*fields.values(), per_socket]):
        status = "invalid"
    elif contradictions:
        status = "contradictory"
    elif all(f["status"] == "reported" for f in fields.values()):
        status = "complete"
    elif any(f["status"] == "reported" for f in fields.values()):
        status = "partial"
    else:
        status = "unknown"
    return {"status": status, **fields, "cores_per_socket": per_socket, "contradictions": contradictions}


def normalize_frequency(raw) -> dict[str, Any]:
    if raw is None:
        return {"status": "unknown", "hz": None}
    if not isinstance(raw, Mapping):
        return {"status": "invalid", "hz": None, "reason": "not_value_and_unit", "reported": raw}
    value, unit = raw.get("value"), raw.get("unit")
    if unit is None:
        return {"status": "invalid", "hz": None, "reason": "unit_required", "reported": dict(raw)}
    factor = FREQUENCY_UNITS.get(str(unit).lower())
    if factor is None:
        return {"status": "invalid", "hz": None, "reason": "unsupported_unit", "reported": dict(raw)}
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return {"status": "invalid", "hz": None, "reason": "not_positive", "reported": dict(raw)}
    hz = round(value * factor)
    if not FREQUENCY_BOUNDS_HZ[0] <= hz <= FREQUENCY_BOUNDS_HZ[1]:
        return {"status": "invalid", "hz": None, "reason": "out_of_range", "reported": dict(raw)}
    return {"status": "reported", "hz": hz, "reported": dict(raw)}


def normalize_flags(raw, partial=False) -> dict[str, Any]:
    """Flags the source listed; every tracked capability is reported or unknown."""
    if raw is None:
        listed = None
    elif isinstance(raw, str):
        listed = raw.split()
    elif isinstance(raw, list) and all(isinstance(f, str) for f in raw):
        listed = list(raw)
    else:
        return {"status": "invalid", "reported_flags": [], "capabilities": {c: "unknown" for c in CAPABILITY_FLAGS},
                "reason": "flags_not_a_list"}
    flags = sorted({f.strip().lower() for f in listed or [] if f.strip()})
    unparsed = [f for f in flags if not _FLAG_RE.fullmatch(f)]
    flags = [f for f in flags if _FLAG_RE.fullmatch(f)]
    capabilities = {cap: ("reported" if any(s in flags for s in spellings) else "unknown")
                    for cap, spellings in CAPABILITY_FLAGS.items()}
    status = "not_reported" if listed is None else ("partial" if partial else "listed")
    return {"status": status, "reported_flags": flags, "capabilities": capabilities, "unparsed_flags": unparsed}


def normalize_architecture(raw) -> dict[str, Any]:
    if raw is None:
        return {"status": "unknown", "value": None, "reported": None}
    canonical = ARCHITECTURES.get(str(raw).strip().lower())
    return {"status": "reported" if canonical else "unknown", "value": canonical, "reported": raw}


# --------------------------------------------------------------------- payloads
def _from_payload(payload: Mapping[str, Any], payload_format: str) -> dict[str, Any]:
    if payload_format == "boinc_host_info":
        # BOINC host info carries vendor, model, a feature list and the logical CPU count;
        # it states no architecture, sockets, physical cores or clocks.
        return {"architecture": None, "vendor": payload.get("p_vendor"), "model": payload.get("p_model"),
                "sockets": None, "cores_total": None, "cores_per_socket": None, "threads": payload.get("p_ncpus"),
                "flags": payload.get("p_features"), "flags_partial": False,
                "advertised_frequency": None, "observed_frequency": None}
    return {"architecture": payload.get("architecture"), "vendor": payload.get("vendor"), "model": payload.get("model"),
            "sockets": payload.get("sockets"), "cores_total": payload.get("physical_cores"),
            "cores_per_socket": payload.get("cores_per_socket"), "threads": payload.get("logical_threads"),
            "flags": payload.get("flags"), "flags_partial": bool(payload.get("flags_partial", False)),
            "advertised_frequency": payload.get("advertised_frequency"),
            "observed_frequency": payload.get("observed_frequency")}


def check_provenance(observation: Mapping[str, Any]) -> None:
    """All seven #440 provenance fields present and real: a UUID device, no #440 placeholder,
    ISO-8601 UTC times. The values are copied verbatim, never repaired."""
    if not adapter_integration.preserve_provenance(observation):
        missing = [f for f in adapter_integration.REQUIRED_OBSERVATION_FIELDS if observation.get(f) in (None, "")]
        raise ObservationRefused(f"provenance missing: {missing}")
    placeholders = [f for f, v in PROVENANCE_PLACEHOLDERS.items() if observation.get(f) == v]
    if placeholders:
        raise ObservationRefused(f"provenance missing (placeholder values): {placeholders}")
    if not _UUID_RE.fullmatch(str(observation["device_uuid"])):
        raise ObservationRefused("device_uuid is not a UUID")
    for name in ("observed_at", "ingested_at"):
        if not _UTC_RE.fullmatch(str(observation[name])):
            raise ObservationRefused(f"{name} is not an ISO-8601 UTC time")


def format_for(adapter_id: str, read_op: str) -> str:
    try:
        return FORMAT_BY_SOURCE[(adapter_id, read_op)]
    except KeyError:
        raise ObservationRefused(f"no CPU field mapping for {adapter_id}:{read_op}") from None


def normalize_observation(observation: Mapping[str, Any], payload_format: str) -> dict[str, Any]:
    """One admitted #440 observation -> one normalized CPU capability record."""
    check_provenance(observation)
    if observation.get("status") != "ok":
        raise ObservationRefused(f"observation status is {observation.get('status')!r}")
    if payload_format not in PAYLOAD_FORMATS:
        raise ObservationRefused(f"unknown payload format {payload_format!r}")
    raw = _from_payload(observation.get("payload") or {}, payload_format)
    return {
        "normalizer_version": NORMALIZER_VERSION,
        "schema_version": SCHEMA_VERSION,
        "provenance": {field: observation[field] for field in adapter_integration.REQUIRED_OBSERVATION_FIELDS},
        "payload_format": payload_format,
        "architecture": normalize_architecture(raw["architecture"]),
        "vendor": raw["vendor"], "model": raw["model"],          # carried verbatim; never used to infer
        "topology": normalize_topology(raw["sockets"], raw["cores_total"], raw["cores_per_socket"], raw["threads"]),
        "instructions": normalize_flags(raw["flags"], raw["flags_partial"]),
        "frequency": {"advertised": normalize_frequency(raw["advertised_frequency"]),
                      "observed": normalize_frequency(raw["observed_frequency"])},
    }


def replay_and_normalize(scenario: Mapping[str, Any]) -> dict[str, Any]:
    """Run the #440 offline replay for one scenario and normalize every admitted observation."""
    replay = adapter_integration.IntegratedReplay()
    result = replay.replay(scenario)
    records, refusals = [], []
    for adapter_result in result["adapter_results"]:
        for observation in adapter_result.get("observations", []):
            if observation.get("status") != "ok":
                continue
            try:
                payload_format = format_for(adapter_result["adapter_id"], observation["read_op"])
                declared = scenario.get("payload_format")
                if declared is not None and declared != payload_format:
                    raise ObservationRefused(f"declared payload format {declared!r} is not {payload_format!r} "
                                             f"for {adapter_result['adapter_id']}:{observation['read_op']}")
                records.append(normalize_observation(observation, payload_format))
            except ObservationRefused as refused:
                refusals.append(str(refused))
    return {"records": records, "refusals": refusals, "outbound_log": result["outbound_log"],
            "control_log": result["control_log"]}
