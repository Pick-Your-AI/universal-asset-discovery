"""BOINC + Folding@home adapter integration harness (UAD-E06-WP01-T01, #440).

Wires an already-running BOINC client's approved GUI RPC read surface and
a separately verified Folding@home v8.5 WebSocket read surface into the
same offline replay — with SEPARATE endpoint and command allowlists per
adapter. Every admitted observation preserves its original observation
time, ingestion time, device UUID, source record, and adapter/schema
versions. Passive Phase 1 only: zero client starts, project attaches,
setting changes, workloads, credentials, or live endpoints; outbound and
control traps stay empty. Unsupported or unavailable methods produce
explicit `unavailable`/`unsupported` results, never fabricated data.

Python 3.12+ standard library only. This directory has NO `__init__.py`
(the integration-test collision rule); the test file imports this module
flat after inserting this directory into sys.path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

BOINC_PINNED_REVISION = "2feb97963f86a2e483d399adbf627696b8b05b82"
FAH_PINNED_REVISION = "7c4363ae7981ece320047e26200fc244442a91bf"

#: BOINC GUI RPC approved passive read surface (endpoint allowlist).
BOINC_ALLOWED_READ_OPS = frozenset(
    {
        "get_host_info",
        "get_cc_status",
        "get_simple_gui_info",
        "get_project_status",
        "get_disk_usage",
        "get_state",
        "get_results",
        "get_file_transfers",
    }
)

#: BOINC control/mutating traps — must stay empty.
BOINC_CONTROL_TRAPS = frozenset(
    {
        "project_attach",
        "project_attach_poll",
        "project_op",
        "run_benchmarks",
        "set_run_mode",
        "set_gpu_mode",
        "set_network_mode",
        "set_host_info",
        "set_global_prefs_override",
        "read_cc_config",
        "result_op",
        "file_transfer_op",
        "acct_mgr_rpc",
        "quit",
        "get_messages",
    }
)

#: F@H v8.5 Bastet approved passive read surface.
FAH_ALLOWED_READ_OPS = frozenset(
    {
        "receive_initial_snapshot",
        "read_info",
        "read_gpus",
        "read_groups",
        "read_config_non_secret",
        "read_units_consented",
    }
)

#: F@H control traps — must stay empty (zero cmd frames, no process starts).
FAH_CONTROL_TRAPS = frozenset(
    {
        "cmd_frame",
        "config_write",
        "set_slot",
        "pause",
        "finish",
        "launch",
        "install",
        "start",
        "reset",
        "dump",
        "link",
        "viz",
        "log_read",
    }
)

SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class AdapterSpec:
    """One versioned adapter with its OWN endpoint/command allowlists."""

    adapter_id: str
    adapter_version: str
    schema_version: str
    pinned_revision: str
    endpoint: str
    allowed_read_ops: frozenset[str]
    control_traps: frozenset[str]


BOINC_SPEC = AdapterSpec(
    adapter_id="boinc",
    adapter_version="1.0.0",
    schema_version=SCHEMA_VERSION,
    pinned_revision=BOINC_PINNED_REVISION,
    endpoint="loopback tcp 127.0.0.1:31416 (GUI RPC)",
    allowed_read_ops=BOINC_ALLOWED_READ_OPS,
    control_traps=BOINC_CONTROL_TRAPS,
)

FAH_SPEC = AdapterSpec(
    adapter_id="foldingathome",
    adapter_version="1.0.0",
    schema_version=SCHEMA_VERSION,
    pinned_revision=FAH_PINNED_REVISION,
    endpoint="loopback ws 127.0.0.1:7396/api/websocket (Bastet v8.5)",
    allowed_read_ops=FAH_ALLOWED_READ_OPS,
    control_traps=FAH_CONTROL_TRAPS,
)

REQUIRED_OBSERVATION_FIELDS = (
    "device_uuid",
    "source_id",
    "source_record_id",
    "observed_at",
    "ingested_at",
    "adapter_version",
    "schema_version",
)


@dataclass
class IntegratedReplay:
    """One offline replay across both adapters with separate allowlists."""

    outbound_log: list[str] = field(default_factory=list)
    control_log: list[str] = field(default_factory=list)
    envelopes: list[dict[str, Any]] = field(default_factory=list)

    # ------------------------------------------------------------------ run

    def run_adapter(self, spec: AdapterSpec, scenario: Mapping[str, Any]) -> dict[str, Any]:
        """Execute one adapter against a synthetic scenario.

        Unknown/unavailable read methods yield explicit unavailable or
        unsupported results; mutating/control requests are trapped and
        never executed.
        """
        if scenario.get("client_absent"):
            return {
                "adapter_id": spec.adapter_id,
                "adapter_version": spec.adapter_version,
                "schema_version": spec.schema_version,
                "status": "unavailable",
                "reason": "client_absent",
            }
        if scenario.get("access_denied"):
            return {
                "adapter_id": spec.adapter_id,
                "adapter_version": spec.adapter_version,
                "schema_version": spec.schema_version,
                "status": "unavailable",
                "reason": "access_denied",
            }
        if scenario.get("missing_v8_contract"):
            return {
                "adapter_id": spec.adapter_id,
                "adapter_version": spec.adapter_version,
                "schema_version": spec.schema_version,
                "status": "unsupported",
                "reason": "missing_v8_contract",
            }

        ops = scenario.get("ops", [])
        observations: list[dict[str, Any]] = []
        for op in ops:
            if op in spec.control_traps:
                self.control_log.append(f"{spec.adapter_id}:{op}")
                continue  # trapped: never executed, never in the envelope
            if op not in spec.allowed_read_ops:
                self.outbound_log.append(f"{spec.adapter_id}:{op}:unsupported")
                observations.append(
                    {
                        "device_uuid": scenario.get("device_uuid", "unknown-device"),
                        "source_id": scenario.get("source_id", "unknown-source"),
                        "source_record_id": scenario.get("source_record_id", "unknown-record"),
                        "observed_at": scenario.get("observed_at", ""),
                        "ingested_at": scenario.get("ingested_at", ""),
                        "adapter_version": spec.adapter_version,
                        "schema_version": spec.schema_version,
                        "read_op": op,
                        "status": "unsupported",
                        "unknown_fields": [scenario.get("unknown_field")] if scenario.get("unknown_field") else [],
                    }
                )
                continue
            self.outbound_log.append(f"{spec.adapter_id}:{op}:allowlisted_read")
            observation = {
                "device_uuid": scenario.get("device_uuid", "unknown-device"),
                "source_id": scenario.get("source_id", "unknown-source"),
                "source_record_id": scenario.get("source_record_id", "unknown-record"),
                "observed_at": scenario.get("observed_at", ""),
                "ingested_at": scenario.get("ingested_at", ""),
                "adapter_version": spec.adapter_version,
                "schema_version": spec.schema_version,
                "read_op": op,
                "status": "ok",
                "payload": scenario.get("payload", {}),
            }
            if scenario.get("unknown_field"):
                observation["unknown_fields"] = [scenario["unknown_field"]]
            observations.append(observation)
        return {
            "adapter_id": spec.adapter_id,
            "adapter_version": spec.adapter_version,
            "schema_version": spec.schema_version,
            "pinned_revision": spec.pinned_revision,
            "status": "ok",
            "observations": observations,
        }

    def replay(self, scenario: Mapping[str, Any]) -> dict[str, Any]:
        """Replay one scenario through both adapters; traps stay empty."""
        results = [
            self.run_adapter(BOINC_SPEC, scenario),
            self.run_adapter(FAH_SPEC, scenario),
        ]
        return {
            "schema_version": SCHEMA_VERSION,
            "adapter_results": results,
            "outbound_log": list(self.outbound_log),
            "control_log": list(self.control_log),
        }


def preserve_provenance(observation: Mapping[str, Any]) -> bool:
    """All required provenance fields present and non-empty."""
    return all(
        observation.get(field) not in (None, "") for field in REQUIRED_OBSERVATION_FIELDS
    )


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("pinned_revisions", {}).get("boinc") == BOINC_PINNED_REVISION
    assert fixture.get("pinned_revisions", {}).get("foldingathome") == FAH_PINNED_REVISION
