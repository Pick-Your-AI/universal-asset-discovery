"""Conservative software architecture taxonomy and normalization for UAD.

Canonical CPU/ABI architecture identifiers for ``software_catalog``
(``UAD-E10-WP07-T01`` / #716). Aliases resolve conservatively under a stated
ecosystem; arm64 and armhf stay distinct; universal and noarch are explicit
states; null/empty input is ``unknown`` (never universal); unmapped labels
stay ``opaque`` with the raw string preserved — no silent coercion.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any


ARCH_TABLE: dict[str, dict[str, Any]] = {
    "x86_64": {
        "family": "x86",
        "bits": 64,
        "aliases": frozenset({"amd64", "x86-64", "x64"}),
        "abi_notes": [],
    },
    "x86_32": {
        "family": "x86",
        "bits": 32,
        "aliases": frozenset({"i386", "i686", "i586", "x86", "ia32"}),
        "abi_notes": [],
    },
    "arm64": {
        "family": "arm",
        "bits": 64,
        "aliases": frozenset({"aarch64", "arm64ec"}),
        "abi_notes": {"arm64ec": "windows_arm_emulation_compatible"},
    },
    "armhf": {
        "family": "arm",
        "bits": 32,
        "aliases": frozenset({"armv7l", "armv7h", "armhf", "arm32", "arm"}),
        "abi_notes": [],
    },
    "riscv64": {
        "family": "riscv",
        "bits": 64,
        "aliases": frozenset({"riscv64gc", "rv64gc"}),
        "abi_notes": [],
    },
    "ppc64le": {
        "family": "powerpc",
        "bits": 64,
        "aliases": frozenset({"powerpc64le"}),
        "abi_notes": [],
    },
    "s390x": {
        "family": "s390x",
        "bits": 64,
        "aliases": frozenset(),
        "abi_notes": [],
    },
    "universal": {
        "family": None,
        "bits": None,
        "aliases": frozenset({"universal2", "fat", "multiarch", "multi-arch"}),
        "abi_notes": [],
    },
    "noarch": {
        "family": None,
        "bits": None,
        "aliases": frozenset({"any", "all", "none"}),
        "abi_notes": [],
    },
}

# The ecosystem-native label for each canonical id (defaults to the id).
ECOSYSTEM_LABELS: dict[str, dict[str, str]] = {
    "deb": {
        "x86_64": "amd64",
        "x86_32": "i386",
        "arm64": "arm64",
        "armhf": "armhf",
        "riscv64": "riscv64",
        "ppc64le": "ppc64le",
        "s390x": "s390x",
        "universal": "all",
        "noarch": "all",
    },
    "rpm": {
        "x86_64": "x86_64",
        "x86_32": "i686",
        "arm64": "aarch64",
        "armhf": "armv7hl",
    },
    "oci": {
        "x86_64": "amd64",
        "arm64": "arm64",
    },
}

_RAW_NORMALIZE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class ArchitectureResolution:
    """One normalized architecture with raw lineage preserved."""

    canonical_id: str
    resolution: str  # exact | alias | opaque | unknown
    family: str | None
    bits: int | None
    ecosystem: str | None
    ecosystem_label: str
    abi_notes: tuple[str, ...]
    raw: str | None


@dataclass(frozen=True)
class CompatibilityResult:
    compatible: bool
    relation: str  # identical | alias | universal_contains | noarch | distinct | opaque | unknown


def normalize_architecture(
    raw: Any, ecosystem: str | None = None
) -> ArchitectureResolution:
    """Normalize one raw architecture label under a stated ecosystem.

    Returns ``unknown`` for absent/empty input — never ``universal``.
    Unmapped labels return ``opaque`` with the raw string preserved.
    """
    if raw is None:
        return ArchitectureResolution("unknown", "unknown", None, None, ecosystem, "unknown", (), None)
    if not isinstance(raw, str):
        return ArchitectureResolution("unknown", "unknown", None, None, ecosystem, "unknown", (), None)
    label = _RAW_NORMALIZE_RE.sub("", raw.strip().lower())
    if label == "":
        return ArchitectureResolution("unknown", "unknown", None, None, ecosystem, "unknown", (), raw)
    for canonical_id, entry in ARCH_TABLE.items():
        if label == canonical_id:
            return _resolve(canonical_id, "exact", ecosystem, raw)
    for canonical_id, entry in ARCH_TABLE.items():
        if label in entry["aliases"]:
            notes_map = entry["abi_notes"]
            notes = tuple(
                note for alias, note in notes_map.items() if alias == label
            ) if isinstance(notes_map, dict) else ()
            return _resolve(canonical_id, "alias", ecosystem, raw, notes)
    return ArchitectureResolution("opaque", "opaque", None, None, ecosystem, label, (), raw)


def _resolve(
    canonical_id: str,
    resolution: str,
    ecosystem: str | None,
    raw: str,
    notes: tuple[str, ...] = (),
) -> ArchitectureResolution:
    entry = ARCH_TABLE[canonical_id]
    labels = ECOSYSTEM_LABELS.get(ecosystem or "", {})
    label = labels.get(canonical_id, canonical_id)
    return ArchitectureResolution(
        canonical_id=canonical_id,
        resolution=resolution,
        family=entry["family"],
        bits=entry["bits"],
        ecosystem=ecosystem,
        ecosystem_label=label,
        abi_notes=notes,
        raw=raw,
    )


def normalize_build_architectures(
    members: Any, ecosystem: str | None = None
) -> dict[str, Any]:
    """Normalize a build's architecture set (e.g. multi-arch OCI metadata).

    Zero members -> unknown. One distinct canonical id -> that architecture.
    Several distinct ids -> universal with normalized member architectures.
    Alias duplicates collapse to one canonical id and never create a fake
    universal build.
    """
    if not isinstance(members, list):
        return {
            "canonical_id": "unknown",
            "resolution": "unknown",
            "member_count": 0,
            "member_archs": [],
            "raw_members": members,
        }
    resolutions = [normalize_architecture(member, ecosystem) for member in members]
    canonical_ids = list(dict.fromkeys(r.canonical_id for r in resolutions))
    if not canonical_ids or canonical_ids == ["unknown"]:
        return {
            "canonical_id": "unknown",
            "resolution": "unknown",
            "member_count": len(resolutions),
            "member_archs": [],
            "raw_members": list(members),
        }
    if len(canonical_ids) == 1:
        first = resolutions[0]
        return {
            "canonical_id": first.canonical_id,
            "resolution": first.resolution,
            "member_count": len(resolutions),
            "member_archs": [first.canonical_id],
            "raw_members": list(members),
        }
    member_archs = [
        {
            "canonical_id": r.canonical_id,
            "resolution": r.resolution,
            "raw": r.raw,
        }
        for r in resolutions
        if r.canonical_id not in ("unknown", "opaque")
    ]
    return {
        "canonical_id": "universal",
        "resolution": "universal",
        "member_count": len(resolutions),
        "member_archs": member_archs,
        "raw_members": list(members),
    }


def compare_architectures(left: Any, right: Any) -> CompatibilityResult:
    """Compare two raw labels through their canonical ids; never guesses."""
    left_res = normalize_architecture(left)
    right_res = normalize_architecture(right)
    left_id = left_res.canonical_id
    right_id = right_res.canonical_id
    if left_id == "unknown" or right_id == "unknown":
        return CompatibilityResult(False, "unknown")
    if left_id == "opaque" or right_id == "opaque":
        return CompatibilityResult(False, "opaque")
    if left_id == right_id:
        if left_res.resolution == "alias" or right_res.resolution == "alias":
            return CompatibilityResult(True, "alias")
        return CompatibilityResult(True, "identical")
    if "universal" in (left_id, right_id):
        return CompatibilityResult(True, "universal_contains")
    if "noarch" in (left_id, right_id):
        return CompatibilityResult(True, "noarch")
    return CompatibilityResult(False, "distinct")
