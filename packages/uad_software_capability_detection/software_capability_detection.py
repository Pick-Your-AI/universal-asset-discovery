"""Software capability detection contract (#302, UAD-E03-WP06-T01).

A passive source adapter fixture for package, platform and installation
occurrences. Reads only authorized app/package inventory; distinguishes
inaccessible sources and aliases from removal (absence is never removal);
collapses duplicate entries; reports side-by-side versions with their
public install roots only; and never lists private user paths. The absent
API returns an empty result instead of an error.

Standard library only (Python 3.12+).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

#: Authorized read-only inventory sources (synthetic fixtures).
AUTHORIZED_SOURCES = ("synthetic-package-query", "synthetic-app-inventory", "synthetic-sysinfo")

#: Path prefixes that mark a private user path; redacted, never listed.
PRIVATE_PATH_PREFIXES = ("/Users/", "/home/", "~/", "/private/", "C:\\Users\\", "\\Users\\")


class SoftwareDetectionError(ValueError):
    """Raised on a malformed occurrence, source or document."""


@dataclass(frozen=True)
class Occurrence:
    package: str
    version: str
    platform: str
    source_namespace: str
    install_root: str | None = None
    architecture: str | None = None


@dataclass(frozen=True)
class StoredOccurrence:
    package: str
    version: str
    platform: str
    source_namespace: str
    install_root: str | None  # public roots only; private roots redacted to None
    architecture: str | None = None


@dataclass(frozen=True)
class DetectionResult:
    package: str
    platform: str | None
    installed_versions: tuple[str, ...]              # sorted, duplicates collapsed
    side_by_side: tuple[tuple[str, str | None], ...]  # distinct (version, public root) pairs
    occurrence_count: int                             # raw count including duplicates
    source_namespaces: tuple[str, ...]
    sources_inaccessible: tuple[str, ...]


def is_private_user_path(path: str) -> bool:
    if not isinstance(path, str):
        return False
    normalized = path.replace("\\", "/")
    return any(normalized.startswith(prefix.replace("\\", "/")) for prefix in PRIVATE_PATH_PREFIXES)


class SoftwareCapabilityDetector:
    """Authorized, alias-aware, removal-safe occurrence inventory."""

    def __init__(self, authorized_sources: tuple[str, ...] | None = None) -> None:
        self._authorized = set(authorized_sources or AUTHORIZED_SOURCES)
        self._occurrences: list[StoredOccurrence] = []
        self._inaccessible: set[str] = set()
        self._aliases: dict[str, str] = {}

    def add_alias(self, alias: str, canonical: str) -> None:
        if not alias or not canonical:
            raise SoftwareDetectionError("alias and canonical must be non-empty")
        if canonical not in self._authorized:
            raise SoftwareDetectionError(f"alias canonical {canonical!r} is not an authorized source")
        self._aliases[alias] = canonical

    def mark_source_inaccessible(self, namespace: str) -> None:
        self._inaccessible.add(namespace)

    def source_status(self) -> dict[str, str]:
        return {
            namespace: ("inaccessible" if namespace in self._inaccessible else "accessible")
            for namespace in sorted(self._authorized)
        }

    def ingest(self, occurrence: dict | Occurrence) -> StoredOccurrence:
        if isinstance(occurrence, dict):
            occurrence = Occurrence(**occurrence)
        if not isinstance(occurrence, Occurrence):
            raise SoftwareDetectionError("occurrence must be an Occurrence or an object")
        for field in ("package", "version", "platform", "source_namespace"):
            if not isinstance(getattr(occurrence, field), str) or not getattr(occurrence, field):
                raise SoftwareDetectionError(f"occurrence {field} must be a non-empty string")

        namespace = self._aliases.get(occurrence.source_namespace, occurrence.source_namespace)
        if namespace not in self._authorized:
            raise SoftwareDetectionError(f"unauthorized_source:{occurrence.source_namespace}")

        root = occurrence.install_root
        if root is not None and not isinstance(root, str):
            raise SoftwareDetectionError("install_root must be a string or null")
        if isinstance(root, str) and is_private_user_path(root):
            root = None  # redacted: private user paths are never stored or listed

        stored = StoredOccurrence(
            package=occurrence.package,
            version=occurrence.version,
            platform=occurrence.platform,
            source_namespace=namespace,
            install_root=root,
            architecture=occurrence.architecture,
        )
        self._occurrences.append(stored)
        return stored

    def occurrences(self, package: str | None = None) -> tuple[StoredOccurrence, ...]:
        if package is None:
            return tuple(self._occurrences)
        return tuple(entry for entry in self._occurrences if entry.package == package)

    def detect(self, package: str, platform: str | None = None) -> DetectionResult:
        entries = [
            entry for entry in self._occurrences
            if entry.package == package and (platform is None or entry.platform == platform)
        ]
        versions = tuple(sorted({entry.version for entry in entries}))
        pairs = sorted({(entry.version, entry.install_root) for entry in entries})
        side_by_side = tuple(pairs) if len(pairs) > 1 else ()
        namespaces = tuple(sorted({entry.source_namespace for entry in entries}))
        inaccessible = tuple(
            sorted(namespace for namespace in namespaces if namespace in self._inaccessible)
        )
        return DetectionResult(
            package=package,
            platform=platform,
            installed_versions=versions,
            side_by_side=side_by_side,
            occurrence_count=len(entries),
            source_namespaces=namespaces,
            sources_inaccessible=inaccessible,
        )

    def to_document(self) -> dict:
        return {
            "schema_version": CONTRACT_VERSION_STR,
            "occurrences": [
                {
                    "package": entry.package,
                    "version": entry.version,
                    "platform": entry.platform,
                    "source_namespace": entry.source_namespace,
                    "install_root": entry.install_root,
                    "architecture": entry.architecture,
                }
                for entry in self._occurrences
            ],
            "inaccessible_sources": sorted(self._inaccessible),
            "aliases": dict(self._aliases),
        }


def validate_document(document: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["document must be an object"]
    if document.get("schema_version") != CONTRACT_VERSION_STR:
        problems.append(f"schema_version must be {CONTRACT_VERSION_STR!r}")
    occurrences = document.get("occurrences")
    if not isinstance(occurrences, list):
        problems.append("occurrences must be an array")
    else:
        for index, entry in enumerate(occurrences):
            if not isinstance(entry, dict):
                problems.append(f"occurrences[{index}] must be an object")
                continue
            for field in ("package", "version", "platform", "source_namespace"):
                if not isinstance(entry.get(field), str) or not entry[field]:
                    problems.append(f"occurrences[{index}].{field} must be a non-empty string")
            if entry.get("install_root") is not None and not isinstance(entry.get("install_root"), str):
                problems.append(f"occurrences[{index}].install_root must be a string or null")
            if isinstance(entry.get("install_root"), str) and is_private_user_path(entry["install_root"]):
                problems.append(f"occurrences[{index}].install_root is a private user path")
    if not isinstance(document.get("inaccessible_sources"), list):
        problems.append("inaccessible_sources must be an array")
    if not isinstance(document.get("aliases"), dict):
        problems.append("aliases must be an object")
    return problems


def load_document(document: dict) -> SoftwareCapabilityDetector:
    problems = validate_document(document)
    if problems:
        raise SoftwareDetectionError("; ".join(problems))
    detector = SoftwareCapabilityDetector()
    for entry in document["occurrences"]:
        detector._occurrences.append(StoredOccurrence(**entry))
    detector._inaccessible = set(document["inaccessible_sources"])
    detector._aliases = dict(document["aliases"])
    return detector
