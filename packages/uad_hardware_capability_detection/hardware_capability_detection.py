"""Hardware capability detection contract (UAD-E03-WP05-T01, #300).

Typed capability adapter output over platform read surfaces for CPU, GPU,
and memory claims — read-only, with per-field support states and evidence.
No active benchmarks: adapters only read platform surfaces. Restricted
permissions fail soft per adapter (fields report `unknown`, never zero).
An unknown VRAM value stays `None` with support `unknown` — it is never
treated as zero. Multi-adapter runs merge claims, each carrying its own
adapter evidence.

Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol

CONTRACT_VERSION = "1.0.0"

SUPPORT_STATES = frozenset({"supported", "unknown", "unsupported"})
VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})

#: Modules that must never be imported by a passive capability adapter.
PROBE_MODULES = frozenset(
    {
        "benchmark",
        "pytest_benchmark",
        "cupy",
        "torch",
        "tensorflow",
    }
)


@dataclass(frozen=True)
class CapabilityClaim:
    """One typed capability field with its support state and evidence."""

    field: str
    value: Any | None
    unit: str | None
    support: str
    verification_state: str
    adapter: str
    read_surface: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "value": self.value,
            "unit": self.unit,
            "support": self.support,
            "verification_state": self.verification_state,
            "evidence": {
                "adapter": self.adapter,
                "read_surface": self.read_surface,
            },
        }


@dataclass(frozen=True)
class CapabilityReport:
    report_id: str
    device_uuid: str
    claims: tuple[CapabilityClaim, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": CONTRACT_VERSION,
            "report_id": self.report_id,
            "device_uuid": self.device_uuid,
            "claims": [claim.to_dict() for claim in self.claims],
        }

    def claim_for(self, field: str) -> CapabilityClaim | None:
        for claim in self.claims:
            if claim.field == field:
                return claim
        return None


class CapabilityAdapter(Protocol):
    """A read-only platform adapter producing typed capability claims."""

    name: str
    read_surface: str

    def collect(self, permissions: frozenset[str]) -> list[CapabilityClaim]: ...


def unknown_claim(
    field: str,
    *,
    adapter: str,
    read_surface: str,
    unit: str | None = None,
    reason: str = "unknown",
) -> CapabilityClaim:
    """Explicit-unknown claim; values are NEVER invented (never zero)."""
    del reason
    return CapabilityClaim(
        field=field,
        value=None,
        unit=unit,
        support="unknown",
        verification_state="unknown",
        adapter=adapter,
        read_surface=read_surface,
    )


class MockCpuAdapter:
    """Synthetic CPU read surface (offline contract tests)."""

    name = "mock-cpu"
    read_surface = "synthetic:/sys/cpu"
    required_permission = "cpu.read"

    def __init__(self, facts: Mapping[str, Any]) -> None:
        self._facts = dict(facts)

    def collect(self, permissions: frozenset[str]) -> list[CapabilityClaim]:
        if self.required_permission not in permissions:
            return [
                unknown_claim(
                    field,
                    adapter=self.name,
                    read_surface=self.read_surface,
                    unit=unit,
                    reason="permission_restricted",
                )
                for field, unit in (
                    ("cpu.logical_processors", "count"),
                    ("cpu.vendor", None),
                    ("cpu.model", None),
                )
            ]
        claims: list[CapabilityClaim] = []
        for field, unit in (("cpu.logical_processors", "count"), ("cpu.vendor", None), ("cpu.model", None)):
            value = self._facts.get(field)
            if value is None:
                claims.append(unknown_claim(field, adapter=self.name, read_surface=self.read_surface, unit=unit))
            else:
                claims.append(
                    CapabilityClaim(
                        field=field,
                        value=value,
                        unit=unit,
                        support="supported",
                        verification_state="verified",
                        adapter=self.name,
                        read_surface=self.read_surface,
                    )
                )
        return claims


class MockGpuAdapter:
    """Synthetic GPU read surface; unknown VRAM stays None, never zero."""

    name = "mock-gpu"
    read_surface = "synthetic:/sys/gpu"
    required_permission = "gpu.read"

    def __init__(self, facts: Mapping[str, Any]) -> None:
        self._facts = dict(facts)

    def collect(self, permissions: frozenset[str]) -> list[CapabilityClaim]:
        if self.required_permission not in permissions:
            return [
                unknown_claim(
                    field,
                    adapter=self.name,
                    read_surface=self.read_surface,
                    unit=unit,
                    reason="permission_restricted",
                )
                for field, unit in (
                    ("gpu.model", None),
                    ("gpu.vram_bytes", "bytes"),
                    ("gpu.driver_version", None),
                )
            ]
        claims: list[CapabilityClaim] = []
        for field, unit in (("gpu.model", None), ("gpu.vram_bytes", "bytes"), ("gpu.driver_version", None)):
            value = self._facts.get(field)
            if value is None:
                claims.append(unknown_claim(field, adapter=self.name, read_surface=self.read_surface, unit=unit))
            else:
                claims.append(
                    CapabilityClaim(
                        field=field,
                        value=value,
                        unit=unit,
                        support="supported",
                        verification_state="verified",
                        adapter=self.name,
                        read_surface=self.read_surface,
                    )
                )
        return claims


class MockMemoryAdapter:
    """Synthetic memory read surface."""

    name = "mock-memory"
    read_surface = "synthetic:/proc/mem"
    required_permission = "memory.read"

    def __init__(self, facts: Mapping[str, Any]) -> None:
        self._facts = dict(facts)

    def collect(self, permissions: frozenset[str]) -> list[CapabilityClaim]:
        if self.required_permission not in permissions:
            return [
                unknown_claim(
                    "memory.total_bytes",
                    adapter=self.name,
                    read_surface=self.read_surface,
                    unit="bytes",
                    reason="permission_restricted",
                )
            ]
        value = self._facts.get("memory.total_bytes")
        if value is None:
            return [
                unknown_claim(
                    "memory.total_bytes",
                    adapter=self.name,
                    read_surface=self.read_surface,
                    unit="bytes",
                )
            ]
        return [
            CapabilityClaim(
                field="memory.total_bytes",
                value=value,
                unit="bytes",
                support="supported",
                verification_state="verified",
                adapter=self.name,
                read_surface=self.read_surface,
            )
        ]


def collect_capabilities(
    *,
    report_id: str,
    device_uuid: str,
    adapters: list[CapabilityAdapter],
    permissions: frozenset[str] | None = None,
) -> CapabilityReport:
    """Run every adapter (multi-adapter merge); restricted adapters fail
    soft with explicit-unknown claims, never fabricated values."""
    permissions = frozenset(permissions or ())
    claims: list[CapabilityClaim] = []
    for adapter in adapters:
        try:
            claims.extend(adapter.collect(permissions))
        except Exception:
            claims.append(
                unknown_claim(
                    f"{adapter.name}.error",
                    adapter=adapter.name,
                    read_surface=getattr(adapter, "read_surface", "unknown"),
                    reason="adapter_failure",
                )
            )
    return CapabilityReport(
        report_id=report_id,
        device_uuid=device_uuid,
        claims=tuple(claims),
    )


def assert_no_probe_modules(loaded_modules: frozenset[str]) -> None:
    """Fail when any benchmark/accelerator stack got imported."""
    assert not (PROBE_MODULES & loaded_modules), "probe modules must never be imported"
