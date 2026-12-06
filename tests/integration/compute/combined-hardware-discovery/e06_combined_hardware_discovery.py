"""Combined hardware discovery harness (UAD-E06-WP02-T01, #441).

Unions identity-bound BOINC and Folding@home observations into one
time-stamped hardware view per (tenant, device UUID), with separate source
links and per-source retained field values. Adapters stay optional: either
source alone forms the view, and a source that is absent or unavailable
simply contributes nothing. Fields that disagree across sources are both
retained — never merged, never dropped. Two distinct device UUIDs never
collapse, regardless of hostname; identical UUIDs in different tenants stay
separate views.

Passive Phase 1 only: synthetic replay through the #440 harness (loaded via
importlib with sys.modules registered before exec_module); no workload, no
credentials, no live endpoints, no execution claim. Provenance
(observed_at, ingested_at, device_uuid, source_record_id, adapter_version,
schema_version) is preserved for every admitted observation.
Standard library only (Python 3.12+).
"""
from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

HERE = Path(__file__).resolve().parent
SIBLING_440 = HERE.parent / "boinc-and-folding-home-adapter-integration" / "e06_boinc_fah_adapter_integration.py"

SCHEMA_VERSION = "1.0.0"
COMBINED_CONTRACT_VERSION = (1, 0, 0)
COMBINED_CONTRACT_VERSION_STR = "1.0.0"


def _load_440() -> Any:
    """Load the #440 harness; sys.modules is registered BEFORE exec_module."""
    spec_name = "e06_boinc_fah_adapter_integration_440"
    spec = importlib.util.spec_from_file_location(spec_name, SIBLING_440)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load #440 harness from {SIBLING_440}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # guardrail: registered before exec_module
    spec.loader.exec_module(module)
    return module


_440 = _load_440()


class CombinedHardwareError(ValueError):
    """Raised on a malformed observation or view request."""


@dataclass(frozen=True)
class SourceLink:
    """One admitted source record with full provenance."""

    source_id: str
    source_record_id: str
    adapter_version: str
    schema_version: str
    observed_at: str
    ingested_at: str


@dataclass(frozen=True)
class FieldValue:
    """One field value bound to the source record that observed it."""

    value: Any
    source_id: str
    source_record_id: str
    observed_at: str


@dataclass(frozen=True)
class DeviceHardwareView:
    tenant_id: str
    device_uuid: str
    generated_at: str
    source_links: tuple[SourceLink, ...]
    fields: dict[str, tuple[FieldValue, ...]]


@dataclass
class CombinedHardwareState:
    """Mutable union state: one view per (tenant, device_uuid)."""

    views: dict[tuple[str, str], DeviceHardwareView] = field(default_factory=dict)
    rejected: list[dict[str, Any]] = field(default_factory=list)


def _source_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(key, str) and not key.startswith("_"):
            fields[key] = value
    return fields


class CombinedHardwareViewer:
    """Admits provenance-valid observations into per-device union views."""

    def __init__(self) -> None:
        self._state = CombinedHardwareState()

    def state(self) -> CombinedHardwareState:
        return self._state

    def add_observation(self, tenant_id: str, device_uuid: str, generated_at: str, observation: Mapping[str, Any]) -> bool:
        """Admit one observation; False when provenance fails (rejected)."""
        if not isinstance(tenant_id, str) or not tenant_id:
            raise CombinedHardwareError("tenant_id must be a non-empty string")
        if not isinstance(device_uuid, str) or not device_uuid:
            raise CombinedHardwareError("device_uuid must be a non-empty string")
        if not isinstance(generated_at, str) or not generated_at:
            raise CombinedHardwareError("generated_at must be a non-empty string")
        if not _440.preserve_provenance(observation):
            self._state.rejected.append(
                {"device_uuid": observation.get("device_uuid", ""), "reason": "provenance_incomplete"}
            )
            return False
        if observation["device_uuid"] != device_uuid:
            raise CombinedHardwareError(
                f"observation device_uuid {observation['device_uuid']!r} does not match view {device_uuid!r}"
            )

        key = (tenant_id, device_uuid)
        existing = self._state.views.get(key)
        links: dict[tuple[str, str], SourceLink] = (
            {(link.source_id, link.source_record_id): link for link in existing.source_links}
            if existing
            else {}
        )
        fields: dict[str, list[FieldValue]] = (
            {name: list(values) for name, values in existing.fields.items()} if existing else {}
        )

        source_id = observation["source_id"]
        source_record_id = observation["source_record_id"]
        links[(source_id, source_record_id)] = SourceLink(
            source_id=source_id,
            source_record_id=source_record_id,
            adapter_version=observation["adapter_version"],
            schema_version=observation["schema_version"],
            observed_at=observation["observed_at"],
            ingested_at=observation["ingested_at"],
        )

        observed_at = observation["observed_at"]
        for name, value in _source_fields(observation.get("payload", {})).items():
            entries = fields.setdefault(name, [])
            # Same source re-observation replaces that source's entry; other
            # sources' values are retained (disagreements survive).
            entries[:] = [entry for entry in entries if not (entry.source_id == source_id and entry.source_record_id == source_record_id)]
            entries.append(FieldValue(value, source_id, source_record_id, observed_at))

        self._state.views[key] = DeviceHardwareView(
            tenant_id=tenant_id,
            device_uuid=device_uuid,
            generated_at=generated_at,
            source_links=tuple(links[key] for key in sorted(links)),
            fields={name: tuple(sorted(values, key=lambda entry: entry.source_id)) for name, values in fields.items()},
        )
        return True

    def view(self, tenant_id: str, device_uuid: str) -> DeviceHardwareView | None:
        return self._state.views.get((tenant_id, device_uuid))

    def views(self) -> dict[tuple[str, str], DeviceHardwareView]:
        return dict(self._state.views)

    def disagreements(self, tenant_id: str, device_uuid: str) -> dict[str, tuple[FieldValue, ...]]:
        """Fields with more than one distinct retained value."""
        view = self.view(tenant_id, device_uuid)
        if view is None:
            return {}
        return {
            name: values
            for name, values in view.fields.items()
            if len({repr(entry.value) for entry in values}) > 1
        }


class CombinedHardwareReplay:
    """Offline replay through the #440 harness into combined views."""

    def __init__(self) -> None:
        self._replay = _440.IntegratedReplay()
        self._viewer = CombinedHardwareViewer()

    def viewer(self) -> CombinedHardwareViewer:
        return self._viewer

    def replay_adapters(
        self,
        tenant_id: str,
        generated_at: str,
        scenarios: Mapping[str, Mapping[str, Any]],
    ) -> None:
        """Run each adapter with its own scenario (each collector may be
        missing separately); admitted observations land in the views."""
        for spec in (_440.BOINC_SPEC, _440.FAH_SPEC):
            scenario = scenarios.get(spec.adapter_id, {})
            result = self._replay.run_adapter(spec, scenario)
            if result.get("status") != "ok":
                continue  # optional adapter: absent/unavailable contributes nothing
            for observation in result.get("observations", []):
                if observation.get("status") != "ok":
                    continue
                self._viewer.add_observation(
                    tenant_id, observation["device_uuid"], generated_at, observation
                )


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
    assert fixture.get("pinned_revisions", {}).get("boinc") == _440.BOINC_PINNED_REVISION
    assert fixture.get("pinned_revisions", {}).get("foldingathome") == _440.FAH_PINNED_REVISION
