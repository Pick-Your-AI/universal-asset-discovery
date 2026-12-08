#!/usr/bin/env python3
"""Deterministic Go collector cross-build and SPDX 2.3 SBOM generator (Python 3.12+ stdlib only)."""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA_PROFILE = "uad-sbom-spdx-2.3-v1"
SCHEMA_VERSION = "1.0.0"
POLICY_VERSION = "e16-wp17-v1"
REPRODUCIBILITY_MODE = "deterministic_canonical_json"
DEFAULT_SOURCE_DATE_EPOCH = 1733616000
EXPECTED_MODULE = "github.com/Pick-Your-AI/universal-asset-discovery/daemon"
MINIMUM_GO_MINOR = (1, 22)

TARGETS: tuple[tuple[str, str], ...] = (
    ("linux", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
)

FORBIDDEN_COLLECTION_KEYS = frozenset(
    {
        "tenant_id",
        "device_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
        "raw_body",
        "source_body",
        "password",
        "private_key",
        "client_secret",
        "api_key",
        "access_token",
    }
)

SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class ReproBuildError(RuntimeError):
    """Fail-closed error for Go module audit, build reproducibility, or SBOM validation."""


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload as deterministic canonical UTF-8 JSON."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    """Return sha256:<64hex> digest."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def canonical_json_sha256(payload: Any) -> str:
    """Return prefixed SHA-256 of canonical JSON."""
    return sha256_prefixed(canonical_json_bytes(payload))


def scan_forbidden_keys(payload: Any, path: str = "$") -> str | None:
    """Return dotted path if any forbidden user_data or credential key appears."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            if key_str.lower() in FORBIDDEN_COLLECTION_KEYS:
                return f"{path}.{key_str}"
            hit = scan_forbidden_keys(value, f"{path}.{key_str}")
            if hit is not None:
                return hit
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hit = scan_forbidden_keys(item, f"{path}[{idx}]")
            if hit is not None:
                return hit
    return None


def verify_go_mod_zero_external_deps(daemon_dir: Path) -> dict[str, Any]:
    """Verify daemon/go.mod declares the expected module, Go >= 1.22, and zero third-party requires."""
    go_mod_path = daemon_dir / "go.mod"
    if not go_mod_path.is_file():
        raise ReproBuildError(f"missing {go_mod_path}")
    go_sum_path = daemon_dir / "go.sum"
    if go_sum_path.exists() and go_sum_path.read_text(encoding="utf-8").strip():
        raise ReproBuildError("daemon/go.sum must not contain external dependencies")

    lines = go_mod_path.read_text(encoding="utf-8").splitlines()
    module_name: str | None = None
    go_version: str | None = None
    in_require_block = False
    requires: list[str] = []

    for raw_line in lines:
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("module "):
            module_name = line.split(None, 1)[1].strip()
        elif line.startswith("go "):
            go_version = line.split(None, 1)[1].strip()
        elif line == "require (" or line.startswith("require ("):
            in_require_block = True
        elif in_require_block:
            if line == ")":
                in_require_block = False
            else:
                requires.append(line)
        elif line.startswith("require "):
            requires.append(line.split(None, 1)[1].strip())
        elif line.startswith("replace ") or line.startswith("exclude "):
            requires.append(line)

    if module_name != EXPECTED_MODULE:
        raise ReproBuildError(
            f"daemon/go.mod module must be {EXPECTED_MODULE!r}, got {module_name!r}"
        )
    if not go_version or not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", go_version):
        raise ReproBuildError(f"invalid go version in daemon/go.mod: {go_version!r}")
    parts = tuple(int(p) for p in go_version.split(".")[:2])
    if parts < MINIMUM_GO_MINOR:
        raise ReproBuildError(f"go version must be >= 1.22, got {go_version!r}")
    if requires:
        raise ReproBuildError(
            f"daemon/go.mod must have zero external dependencies, found: {requires}"
        )

    return {
        "module": module_name,
        "go_version": go_version,
        "external_dependencies": [],
        "zero_third_party_deps": True,
    }


def compute_source_tree_digest(daemon_dir: Path) -> tuple[str, int]:
    """Compute a deterministic digest and byte count over Go source files in daemon/."""
    files = sorted(
        p
        for p in daemon_dir.rglob("*")
        if p.is_file() and (p.suffix == ".go" or p.name == "go.mod")
    )
    if not files:
        raise ReproBuildError(f"no Go source files found under {daemon_dir}")
    h = hashlib.sha256()
    total_bytes = 0
    for path in files:
        rel = path.relative_to(daemon_dir).as_posix()
        data = path.read_bytes()
        total_bytes += len(data)
        h.update(f"{rel}:{len(data)}\n".encode("utf-8"))
        h.update(data)
    return f"sha256:{h.hexdigest()}", total_bytes


def resolve_source_commit_sha(repo_root: Path) -> str:
    """Resolve current git HEAD SHA or deterministic synthetic zero SHA."""
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        sha = proc.stdout.strip().lower()
        if COMMIT_SHA_RE.fullmatch(sha):
            return sha
    return "0" * 40


def build_bom_ref(ecosystem: str, name: str, version: str, runtime_id: str, sha256_digest: str) -> str:
    if not SHA256_DIGEST_RE.fullmatch(sha256_digest):
        raise ReproBuildError(f"invalid sha256 digest {sha256_digest!r}")
    short_hex = sha256_digest.split(":", 1)[1][:12]
    return f"pkg:{ecosystem}/{name}@{version}?runtime={runtime_id}&sha256={short_hex}"


def package_sort_key(pkg: dict[str, Any]) -> tuple[str, str, str, str, str]:
    return (
        str(pkg.get("name", "")).lower(),
        str(pkg.get("version", "")),
        str(pkg.get("runtime_id", "")),
        str(pkg.get("ecosystem", "")),
        str(pkg.get("bom_ref", "")),
    )


def edge_sort_key(edge: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(edge.get("parent_bom_ref", "")),
        str(edge.get("child_bom_ref", "")),
        str(edge.get("relationship", "")),
    )


def generate_daemon_sbom(
    daemon_dir: Path,
    *,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    source_commit_sha: str | None = None,
    target_artifacts: dict[str, dict[str, Any]] | None = None,
    go_toolchain_version: str | None = None,
) -> dict[str, Any]:
    """Generate a deterministic uad-sbom-spdx-2.3-v1 SBOM for the Go collector daemon."""
    go_mod_info = verify_go_mod_zero_external_deps(daemon_dir)
    source_digest, source_bytes = compute_source_tree_digest(daemon_dir)
    repo_root = daemon_dir.parent
    commit_sha = source_commit_sha or resolve_source_commit_sha(repo_root)
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise ReproBuildError(f"invalid source_commit_sha: {commit_sha!r}")

    build_ts = datetime.fromtimestamp(source_date_epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    retrieval_date = datetime.fromtimestamp(source_date_epoch, tz=timezone.utc).strftime(
        "%Y-%m-%d"
    )
    go_ver = go_toolchain_version or f"go{go_mod_info['go_version']}"

    stdlib_digest = canonical_json_sha256(
        {"module": "std", "go_version": go_mod_info["go_version"], "cgo_enabled": "0"}
    )
    stdlib_pkg = {
        "bom_ref": build_bom_ref(
            "go", "stdlib", go_mod_info["go_version"], "go-toolchain", stdlib_digest
        ),
        "purl": f"pkg:go/stdlib@{go_mod_info['go_version']}",
        "name": "stdlib",
        "version": go_mod_info["go_version"],
        "ecosystem": "go",
        "runtime_id": "go-toolchain",
        "shipped_artifact_path": "go/stdlib",
        "hashes": {"sha256": stdlib_digest},
        "scope": "required",
        "capability_boundary": "passive_discovery",
        "supplier": {
            "name": "The Go Authors",
            "kind": "upstream_oss",
            "source_url": "https://go.dev",
            "verified": True,
        },
        "license": {
            "declared": "BSD-3-Clause",
            "concluded": "BSD-3-Clause",
            "status": "spdx_verified",
            "unknown_reason": None,
        },
        "evidence": {
            "source_manifest": "daemon/go.mod",
            "source_record_id": f"go-stdlib-{go_mod_info['go_version']}",
            "retrieval_date": retrieval_date,
            "unverified_fields": [],
        },
    }

    packages: list[dict[str, Any]] = [stdlib_pkg]
    edges: list[dict[str, str]] = []

    for goos, goarch in TARGETS:
        target_key = f"{goos}-{goarch}"
        bin_name = "uad-collector.exe" if goos == "windows" else "uad-collector"
        rel_path = f"{target_key}/{bin_name}"
        if target_artifacts and target_key in target_artifacts:
            pkg_digest = str(target_artifacts[target_key]["sha256"])
        else:
            pkg_digest = canonical_json_sha256(
                {
                    "module": EXPECTED_MODULE,
                    "source_digest": source_digest,
                    "target": target_key,
                    "go_version": go_mod_info["go_version"],
                }
            )
        pkg = {
            "bom_ref": build_bom_ref(
                "uad-first-party",
                "uad-collector",
                "0.1.0-spike",
                f"runtime-go-{target_key}",
                pkg_digest,
            ),
            "purl": "pkg:uad-first-party/uad-collector@0.1.0-spike",
            "name": "uad-collector",
            "version": "0.1.0-spike",
            "ecosystem": "uad-first-party",
            "runtime_id": f"runtime-go-{target_key}",
            "shipped_artifact_path": rel_path,
            "hashes": {"sha256": pkg_digest},
            "scope": "required",
            "capability_boundary": "passive_discovery",
            "supplier": {
                "name": "Pick-Your-AI",
                "kind": "first_party",
                "source_url": "https://github.com/Pick-Your-AI/universal-asset-discovery",
                "verified": True,
            },
            "license": {
                "declared": "MIT",
                "concluded": "MIT",
                "status": "spdx_verified",
                "unknown_reason": None,
            },
            "evidence": {
                "source_manifest": "daemon/go.mod",
                "source_record_id": f"uad-collector-{target_key}",
                "retrieval_date": retrieval_date,
                "unverified_fields": [],
            },
        }
        packages.append(pkg)
        edges.append(
            {
                "parent_bom_ref": pkg["bom_ref"],
                "child_bom_ref": stdlib_pkg["bom_ref"],
                "relationship": "DEPENDS_ON",
            }
        )

    packages.sort(key=package_sort_key)
    edges.sort(key=edge_sort_key)

    bom_refs = [p["bom_ref"] for p in packages]
    if len(bom_refs) != len(set(bom_refs)):
        raise ReproBuildError("duplicate bom_ref detected in generated SBOM")

    manifest_digest = canonical_json_sha256({"packages": packages, "dependency_graph": edges})
    dependency_graph_digest = canonical_json_sha256(edges)

    if target_artifacts and "linux-amd64" in target_artifacts:
        primary_digest = str(target_artifacts["linux-amd64"]["sha256"])
        primary_size = int(target_artifacts["linux-amd64"]["size_bytes"])
        primary_platform = "linux/amd64"
    else:
        primary_digest = source_digest
        primary_size = source_bytes
        primary_platform = "multi-target-source"

    release_id = "uad-daemon-spike-0.1.0"
    sbom_id_suffix = canonical_json_sha256(
        {
            "release_id": release_id,
            "artifact_digest": primary_digest,
            "policy_version": POLICY_VERSION,
            "manifest_digest": manifest_digest,
        }
    ).split(":", 1)[1][:16]

    sbom: dict[str, Any] = {
        "schema_profile": SCHEMA_PROFILE,
        "schema_version": SCHEMA_VERSION,
        "spdxVersion": "SPDX-2.3",
        "sbom_id": f"sbom-{release_id}-{sbom_id_suffix}",
        "policy_version": POLICY_VERSION,
        "release": {
            "release_id": release_id,
            "collector_version": "0.1.0-spike",
            "source_commit_sha": commit_sha,
            "source_date_epoch": int(source_date_epoch),
            "build_timestamp_utc": build_ts,
            "build_identity": {
                "builder": "daemon/scripts/repro_build_and_sbom.py",
                "cgo_enabled": "0",
                "go_toolchain": go_ver,
                "reproducible": True,
            },
        },
        "release_artifact": {
            "artifact_id": "uad-collector-spike",
            "artifact_name": "uad-collector",
            "artifact_version": "0.1.0-spike",
            "target_platform": primary_platform,
            "digest_algorithm": "sha256",
            "artifact_digest": primary_digest,
            "artifact_size_bytes": primary_size,
        },
        "provenance_binding": {
            "policy_version": POLICY_VERSION,
            "release_digest": primary_digest,
            "manifest_digest": manifest_digest,
            "dependency_graph_digest": dependency_graph_digest,
            "slsa_provenance_ref": "slsa-v1://uad/daemon-spike/0.1.0-spike",
        },
        "packages": packages,
        "dependency_graph": edges,
        "evidence_metadata": {
            "source_manifests": ["daemon/go.mod"],
            "generator_name": "uad-daemon-repro-sbom",
            "generator_version": "1.0.0",
            "source_date_epoch": int(source_date_epoch),
            "reproducibility_mode": REPRODUCIBILITY_MODE,
            "package_count": len(packages),
            "edge_count": len(edges),
            "license_unknown_count": 0,
            "unverified_field_count": 0,
        },
    }

    digest_payload = copy.deepcopy(sbom)
    sbom["provenance_binding"]["sbom_canonical_sha256"] = canonical_json_sha256(digest_payload)

    forbidden_hit = scan_forbidden_keys(sbom)
    if forbidden_hit is not None:
        raise ReproBuildError(f"forbidden user_data/credential key at {forbidden_hit}")

    return sbom


def _run_go_build(
    daemon_dir: Path,
    *,
    go_bin: str,
    goos: str,
    goarch: str,
    out_file: Path,
    gocache_dir: Path,
    source_date_epoch: int,
) -> bytes:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    gocache_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(
        {
            "CGO_ENABLED": "0",
            "GOOS": goos,
            "GOARCH": goarch,
            "SOURCE_DATE_EPOCH": str(source_date_epoch),
            "GOCACHE": str(gocache_dir),
            "TZ": "UTC",
            "LC_ALL": "C",
        }
    )
    proc = subprocess.run(
        [
            go_bin,
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags=-s -w -buildid=",
            "-o",
            str(out_file),
            "./cmd/uad-collector",
        ],
        cwd=str(daemon_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise ReproBuildError(
            f"go build failed for {goos}/{goarch}: {(proc.stderr or proc.stdout).strip()}"
        )
    return out_file.read_bytes()


def build_and_verify_reproducible(
    daemon_dir: Path,
    *,
    out_dir: Path,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
) -> dict[str, Any]:
    """Execute dual clean builds across linux/amd64, darwin/arm64, windows/amd64 and emit SBOM."""
    verify_go_mod_zero_external_deps(daemon_dir)
    go_bin = shutil.which("go")
    if go_bin is None:
        raise ReproBuildError("go binary not found in PATH")

    ver_proc = subprocess.run([go_bin, "version"], capture_output=True, text=True)
    if ver_proc.returncode != 0:
        raise ReproBuildError("failed to invoke go version")
    go_version_line = ver_proc.stdout.strip()

    out_dir.mkdir(parents=True, exist_ok=True)
    target_artifacts: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="uad-daemon-repro-") as tmp:
        tmp_path = Path(tmp)
        for goos, goarch in TARGETS:
            target_key = f"{goos}-{goarch}"
            bin_name = "uad-collector.exe" if goos == "windows" else "uad-collector"

            b1_file = tmp_path / "build1" / target_key / bin_name
            b2_file = tmp_path / "build2" / target_key / bin_name
            b1_bytes = _run_go_build(
                daemon_dir,
                go_bin=go_bin,
                goos=goos,
                goarch=goarch,
                out_file=b1_file,
                gocache_dir=tmp_path / "gocache1" / target_key,
                source_date_epoch=source_date_epoch,
            )
            b2_bytes = _run_go_build(
                daemon_dir,
                go_bin=go_bin,
                goos=goos,
                goarch=goarch,
                out_file=b2_file,
                gocache_dir=tmp_path / "gocache2" / target_key,
                source_date_epoch=source_date_epoch,
            )

            sha1 = sha256_prefixed(b1_bytes)
            sha2 = sha256_prefixed(b2_bytes)
            if sha1 != sha2 or b1_bytes != b2_bytes:
                raise ReproBuildError(
                    f"non-deterministic build for {target_key}: {sha1} != {sha2}"
                )

            final_bin = out_dir / target_key / bin_name
            final_bin.parent.mkdir(parents=True, exist_ok=True)
            final_bin.write_bytes(b1_bytes)
            if goos != "windows":
                final_bin.chmod(0o755)

            target_artifacts[target_key] = {
                "goos": goos,
                "goarch": goarch,
                "binary_path": f"{target_key}/{bin_name}",
                "sha256": sha1,
                "sha256_build1": sha1,
                "sha256_build2": sha2,
                "byte_identical": True,
                "size_bytes": len(b1_bytes),
            }

    sbom = generate_daemon_sbom(
        daemon_dir,
        source_date_epoch=source_date_epoch,
        target_artifacts=target_artifacts,
        go_toolchain_version=go_version_line,
    )
    sbom_bytes = canonical_json_bytes(sbom)
    sbom_path = out_dir / "sbom.spdx.json"
    sbom_path.write_bytes(sbom_bytes + b"\n")

    receipt = {
        "schema_version": "1.0.0",
        "module": EXPECTED_MODULE,
        "source_date_epoch": source_date_epoch,
        "go_version": go_version_line,
        "all_targets_byte_identical": True,
        "targets": target_artifacts,
        "sbom_path": "sbom.spdx.json",
        "sbom_sha256": sha256_prefixed(sbom_bytes),
    }
    (out_dir / "build-receipt.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Go daemon cross-build and SPDX 2.3 SBOM generator."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check-sbom-only",
        action="store_true",
        help="Validate go.mod zero-external-dep constraint and deterministic SPDX 2.3 SBOM without invoking go.",
    )
    mode.add_argument(
        "--build",
        action="store_true",
        help="Run dual clean cross-builds, verify byte-identity, and emit SPDX 2.3 SBOM.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional output directory for SBOM/binaries/receipt.",
    )
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH))),
        help="Pinned SOURCE_DATE_EPOCH integer.",
    )
    args = parser.parse_args(argv)

    daemon_dir = Path(__file__).resolve().parents[1]

    try:
        if args.check_sbom_only:
            sbom1 = generate_daemon_sbom(
                daemon_dir, source_date_epoch=args.source_date_epoch
            )
            sbom2 = generate_daemon_sbom(
                daemon_dir, source_date_epoch=args.source_date_epoch
            )
            bytes1 = canonical_json_bytes(sbom1)
            bytes2 = canonical_json_bytes(sbom2)
            if bytes1 != bytes2:
                raise ReproBuildError("SBOM generation is not deterministic across runs")
            if args.out_dir is not None:
                args.out_dir.mkdir(parents=True, exist_ok=True)
                (args.out_dir / "sbom.spdx.json").write_bytes(bytes1 + b"\n")
            summary = {
                "status": "ok",
                "mode": "check-sbom-only",
                "schema_profile": sbom1["schema_profile"],
                "spdxVersion": sbom1["spdxVersion"],
                "reproducibility_mode": sbom1["evidence_metadata"]["reproducibility_mode"],
                "source_date_epoch": sbom1["release"]["source_date_epoch"],
                "package_count": len(sbom1["packages"]),
                "sbom_canonical_sha256": sbom1["provenance_binding"]["sbom_canonical_sha256"],
                "deterministic_byte_identical": True,
            }
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0

        if args.out_dir is None:
            raise ReproBuildError("--out-dir is required with --build")
        receipt = build_and_verify_reproducible(
            daemon_dir,
            out_dir=args.out_dir,
            source_date_epoch=args.source_date_epoch,
        )
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return 0
    except ReproBuildError as exc:
        print(f"repro-build-and-sbom: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
