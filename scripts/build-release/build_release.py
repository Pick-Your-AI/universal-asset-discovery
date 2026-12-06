"""Provenance-bound component packaging (Python 3.12+ standard library only).

Deterministic, offline packaging of the ``api``, ``dashboard`` and
``collector`` components. A build consumes a named source SHA, a pinned
toolchain and per-component dependency locks; it emits one package per
component with per-file hashes and build metadata. A missing lock input
fails closed. Two clean builds from identical inputs are byte-identical, so
reproducibility can be verified across scratch build directories.

Build metadata intentionally contains no wall-clock timestamps: the only
identities recorded are the named source SHA, the pinned toolchain, the
dependency-lock digest and the payload digests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
import sys

COMPONENTS = ("api", "dashboard", "collector")
SCHEMA_VERSION = "1.0.0"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

#: Build manifest contract (schema_version 1.0.0):
#: {
#:   "schema_version": "1.0.0",
#:   "source": {"name": "<named source>", "sha": "<40-hex git object SHA>"},
#:   "toolchain": {"name": "python", "version": "3.12", "pinned_version": "3.12.9"},
#:   "dependency_locks": {"api": "locks/api.lock",
#:                        "dashboard": "locks/dashboard.lock",
#:                        "collector": "locks/collector.lock"}
#: }
#: Dependency-lock paths resolve relative to the manifest file's directory.


class BuildError(Exception):
    """Fatal, fail-closed build or verification error."""


class ReproducibilityError(BuildError):
    """One or more components differ between two builds."""

    def __init__(self, components: list[str]) -> None:
        self.components = sorted(set(components))
        super().__init__(
            "reproducibility failure in component(s): " + ", ".join(self.components)
        )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def load_manifest(path: Path) -> dict:
    """Load and validate the build manifest; raises BuildError (fail closed)."""
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BuildError(f"cannot read manifest {path}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise BuildError(f"manifest {path} is not a JSON object")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise BuildError(
            f"manifest schema_version must be {SCHEMA_VERSION!r}, got {manifest.get('schema_version')!r}"
        )
    source = manifest.get("source")
    if not isinstance(source, dict) or not str(source.get("name", "")).strip():
        raise BuildError("manifest must name the source (source.name)")
    sha = str(source.get("sha", ""))
    if not SHA_RE.fullmatch(sha):
        raise BuildError("source.sha must be a 40-hex git object SHA")
    toolchain = manifest.get("toolchain")
    if not isinstance(toolchain, dict):
        raise BuildError("manifest must pin a toolchain (toolchain)")
    for key in ("name", "version", "pinned_version"):
        value = str(toolchain.get(key, "")).strip()
        if not value:
            raise BuildError(f"toolchain.{key} must be pinned and non-empty")
    locks = manifest.get("dependency_locks")
    if not isinstance(locks, dict) or any(c not in locks for c in COMPONENTS):
        raise BuildError(
            "dependency_locks must map each of: " + ", ".join(COMPONENTS)
        )
    return manifest


def _component_payload_files(component_dir: Path) -> list[Path]:
    if not component_dir.is_dir():
        raise BuildError(f"component input directory missing: {component_dir}")
    files = sorted(
        path
        for path in component_dir.rglob("*")
        if path.is_file() and path.name != "build-metadata.json"
    )
    if not files:
        raise BuildError(f"component has no payload files: {component_dir}")
    return files


def build_component(
    component: str,
    *,
    manifest: dict,
    manifest_dir: Path,
    components_root: Path,
    out_dir: Path,
) -> dict:
    """Package one component; return its build metadata (also written to disk)."""
    if component not in COMPONENTS:
        raise BuildError(f"unknown component: {component!r}")
    lock_rel = manifest["dependency_locks"][component]
    lock_path = manifest_dir / lock_rel
    if not lock_path.is_file():
        raise BuildError(f"missing dependency lock for {component}: {lock_path}")
    component_input = components_root / component
    payload_files = _component_payload_files(component_input)

    package_dir = out_dir / component
    package_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict] = []
    for source in payload_files:
        rel = source.relative_to(component_input).as_posix()
        destination = package_dir / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(source.read_bytes())
        entries.append(
            {"path": rel, "sha256": _sha256_file(source), "size": source.stat().st_size}
        )
    entries.sort(key=lambda entry: entry["path"])

    payload_sha256 = _sha256_bytes(
        b"".join(
            f"{entry['sha256']}  {entry['path']}\n".encode("utf-8") for entry in entries
        )
    )
    metadata = {
        "schema_version": SCHEMA_VERSION,
        "component": component,
        "source": dict(manifest["source"]),
        "toolchain": dict(manifest["toolchain"]),
        "dependency_locks": {"file": lock_rel, "sha256": _sha256_file(lock_path)},
        "payload_sha256": payload_sha256,
        "files": entries,
    }
    (package_dir / "build-metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return metadata


def build_all(manifest_path: Path, components_root: Path, out_dir: Path) -> list[dict]:
    """Build all three components from a manifest; returns list of metadata dicts."""
    manifest = load_manifest(manifest_path)
    manifest_dir = manifest_path.resolve().parent
    # Fail closed: validate every required lock before writing any output.
    for component in COMPONENTS:
        lock_path = manifest_dir / manifest["dependency_locks"][component]
        if not lock_path.is_file():
            raise BuildError(f"missing dependency lock for {component}: {lock_path}")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        build_component(
            component,
            manifest=manifest,
            manifest_dir=manifest_dir,
            components_root=Path(components_root),
            out_dir=out,
        )
        for component in COMPONENTS
    ]


def read_build_metadata(build_dir: Path) -> dict[str, dict]:
    """Return {component: metadata} for a completed build directory."""
    result: dict[str, dict] = {}
    for component in COMPONENTS:
        metadata_path = build_dir / component / "build-metadata.json"
        if not metadata_path.is_file():
            raise BuildError(f"missing build metadata for {component} in {build_dir}")
        result[component] = json.loads(metadata_path.read_text(encoding="utf-8"))
    return result


def _package_tree(package_dir: Path) -> dict[str, bytes]:
    if not package_dir.is_dir():
        raise BuildError(f"package directory missing: {package_dir}")
    return {
        path.relative_to(package_dir).as_posix(): path.read_bytes()
        for path in sorted(package_dir.rglob("*"))
        if path.is_file()
    }


def compare_builds(build_a: Path, build_b: Path) -> list[str]:
    """Return the components whose package trees differ between two builds."""
    mismatched: list[str] = []
    for component in COMPONENTS:
        if _package_tree(build_a / component) != _package_tree(build_b / component):
            mismatched.append(component)
    return mismatched


def verify_reproducibility(build_a: Path, build_b: Path) -> dict:
    """Raise ReproducibilityError naming components when builds differ."""
    mismatched = compare_builds(build_a, build_b)
    if mismatched:
        raise ReproducibilityError(mismatched)
    return {"reproducible": True, "build_a": str(build_a), "build_b": str(build_b)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="build_release.py",
        description="Provenance-bound offline packaging and reproducibility verification.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build", help="package all components")
    build_parser.add_argument("--manifest", required=True, help="build manifest JSON")
    build_parser.add_argument(
        "--components-root", required=True, help="dir with api/, dashboard/, collector/"
    )
    build_parser.add_argument("--out-dir", required=True, help="package output dir")
    verify_parser = subparsers.add_parser(
        "verify", help="verify two build directories are reproducible"
    )
    verify_parser.add_argument("--build-a", required=True)
    verify_parser.add_argument("--build-b", required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "build":
            metadata = build_all(
                Path(args.manifest), Path(args.components_root), Path(args.out_dir)
            )
            print(
                json.dumps(
                    {item["component"]: item["payload_sha256"] for item in metadata},
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            result = verify_reproducibility(Path(args.build_a), Path(args.build_b))
            print(json.dumps(result, indent=2, sort_keys=True))
    except BuildError as exc:
        print(f"build-release: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
