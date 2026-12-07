"""Independent pre-unpack artifact identity verifier (UAD-E17-WP03-T01-ST01, #1303).

Python 3.12+ standard library only, 100% offline.

Verifies a release archive's SHA-256 digest BEFORE opening or unpacking it,
checks the claimed source commit SHA and internal per-component metadata/file
digests against ``build_release.py`` contracts, and lists expected build
outputs purely from archive data without executing any package entry points.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
from typing import Any
import zipfile

_BUILD_RELEASE_PATH = Path(__file__).with_name("build_release.py")


def _load_build_release() -> Any:
    module_name = "build_release"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, _BUILD_RELEASE_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"unable to load parent module {_BUILD_RELEASE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_PARENT = _load_build_release()
COMPONENTS: tuple[str, ...] = _PARENT.COMPONENTS
SCHEMA_VERSION: str = _PARENT.SCHEMA_VERSION
SHA_RE = _PARENT.SHA_RE
BuildError = _PARENT.BuildError
_sha256_bytes = _PARENT._sha256_bytes
_sha256_file = _PARENT._sha256_file

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SUPPORTED_ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".tar", ".zip")


class ArtifactIdentityError(BuildError):
    """Fail-closed artifact identity or integrity verification error."""

    def __init__(self, reason_code: str, message: str) -> None:
        self.reason_code = reason_code
        super().__init__(f"[{reason_code}] {message}")


def normalize_sha256(value: str) -> str:
    """Validate and normalize a 64-hex or ``sha256:<64-hex>`` digest."""
    if not isinstance(value, str):
        raise ArtifactIdentityError(
            "invalid_expected_sha256", "expected SHA-256 must be a string"
        )
    text = value.strip()
    if text.startswith("sha256:"):
        text = text.removeprefix("sha256:")
    if not SHA256_HEX_RE.fullmatch(text):
        raise ArtifactIdentityError(
            "invalid_expected_sha256",
            f"expected SHA-256 must be 64 lowercase hex chars (optional sha256: prefix), got {value!r}",
        )
    return text


def validate_commit_sha(value: str) -> str:
    """Validate a 40-hex lowercase Git commit SHA claim."""
    if not isinstance(value, str) or not SHA_RE.fullmatch(value.strip()):
        raise ArtifactIdentityError(
            "invalid_expected_commit_sha",
            f"expected commit SHA must be 40 lowercase hex chars, got {value!r}",
        )
    return value.strip()


def _detect_archive_format(archive_path: Path) -> str:
    name = archive_path.name.lower()
    if name.endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    if name.endswith(".tar"):
        return "tar"
    if name.endswith(".zip"):
        return "zip"
    raise ArtifactIdentityError(
        "unsupported_archive_format",
        f"unsupported archive extension for {archive_path.name!r}; expected one of {SUPPORTED_ARCHIVE_SUFFIXES}",
    )


def _validate_member_relpath(raw_name: str) -> str:
    """Validate an archive member path against traversal and unsafe characters."""
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ArtifactIdentityError(
            "unsafe_archive_member", f"unsafe archive member name: {raw_name!r}"
        )
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if not cleaned:
        raise ArtifactIdentityError(
            "unsafe_archive_member", f"empty archive member path: {raw_name!r}"
        )
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise ArtifactIdentityError(
            "unsafe_archive_member", f"absolute archive member path: {raw_name!r}"
        )
    posix = PurePosixPath(cleaned)
    if any(part in ("", ".", "..") for part in posix.parts):
        raise ArtifactIdentityError(
            "unsafe_archive_member", f"traversal segment in archive member: {raw_name!r}"
        )
    return posix.as_posix()


def pack_release_archive(
    build_dir: Path,
    out_archive: Path,
    *,
    components: tuple[str, ...] = COMPONENTS,
) -> dict[str, Any]:
    """Deterministically pack a ``build_release.py`` output tree into an archive.

    Normalizes mtime, uid, gid, permissions, and member order so repeated runs
    produce identical archive bytes and SHA-256 digests.
    """
    build_root = Path(build_dir)
    out_path = Path(out_archive)
    fmt = _detect_archive_format(out_path)

    records: list[tuple[str, bytes]] = []
    for component in components:
        comp_dir = build_root / component
        meta_path = comp_dir / "build-metadata.json"
        if not comp_dir.is_dir() or not meta_path.is_file():
            raise ArtifactIdentityError(
                "missing_build_metadata",
                f"component {component!r} missing build-metadata.json in {build_root}",
            )
        for file_path in sorted(p for p in comp_dir.rglob("*") if p.is_file()):
            rel = file_path.relative_to(build_root).as_posix()
            records.append((rel, file_path.read_bytes()))
    records.sort(key=lambda item: item[0])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt in ("tar", "tar.gz"):
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            for rel, data in records:
                info = tarfile.TarInfo(name=rel)
                info.size = len(data)
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
        raw_tar = tar_buf.getvalue()
        if fmt == "tar.gz":
            gz_buf = io.BytesIO()
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0
            ) as gz:
                gz.write(raw_tar)
            archive_bytes = gz_buf.getvalue()
        else:
            archive_bytes = raw_tar
    else:
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel, data in records:
                zinfo = zipfile.ZipInfo(filename=rel, date_time=(1980, 1, 1, 0, 0, 0))
                zinfo.external_attr = (0o644 & 0xFFFF) << 16
                zf.writestr(zinfo, data)
        archive_bytes = zip_buf.getvalue()

    out_path.write_bytes(archive_bytes)
    return {
        "archive": str(out_path),
        "format": fmt,
        "sha256": _sha256_bytes(archive_bytes),
        "components": list(components),
        "member_count": len(records),
    }


def _read_archive_members(archive_path: Path, archive_bytes: bytes) -> dict[str, bytes]:
    """Read archive regular files into memory safely without unpacking or executing."""
    fmt = _detect_archive_format(archive_path)
    members: dict[str, bytes] = {}
    stream = io.BytesIO(archive_bytes)

    if fmt in ("tar", "tar.gz"):
        mode = "r:gz" if fmt == "tar.gz" else "r:"
        try:
            with tarfile.open(fileobj=stream, mode=mode) as tf:
                for info in tf.getmembers():
                    if info.issym() or info.islnk() or not (info.isfile() or info.isdir()):
                        raise ArtifactIdentityError(
                            "unsafe_archive_member",
                            f"non-regular tar member forbidden: {info.name!r}",
                        )
                    if info.isdir():
                        _validate_member_relpath(info.name)
                        continue
                    rel = _validate_member_relpath(info.name)
                    if rel in members:
                        raise ArtifactIdentityError(
                            "unsafe_archive_member",
                            f"duplicate archive member: {rel!r}",
                        )
                    extracted = tf.extractfile(info)
                    if extracted is None:
                        raise ArtifactIdentityError(
                            "corrupt_archive",
                            f"cannot read tar member bytes for {rel!r}",
                        )
                    members[rel] = extracted.read()
        except (tarfile.TarError, gzip.BadGzipFile, EOFError, OSError) as exc:
            raise ArtifactIdentityError(
                "corrupt_archive", f"failed to inspect tar archive: {exc}"
            ) from exc
    else:
        try:
            with zipfile.ZipFile(stream, mode="r") as zf:
                for info in zf.infolist():
                    mode_bits = (info.external_attr >> 16) & 0o170000
                    if stat.S_ISLNK(mode_bits):
                        raise ArtifactIdentityError(
                            "unsafe_archive_member",
                            f"symlink zip member forbidden: {info.filename!r}",
                        )
                    if info.is_dir():
                        _validate_member_relpath(info.filename)
                        continue
                    rel = _validate_member_relpath(info.filename)
                    if rel in members:
                        raise ArtifactIdentityError(
                            "unsafe_archive_member",
                            f"duplicate archive member: {rel!r}",
                        )
                    members[rel] = zf.read(info)
        except (zipfile.BadZipFile, EOFError, OSError) as exc:
            raise ArtifactIdentityError(
                "corrupt_archive", f"failed to inspect zip archive: {exc}"
            ) from exc

    return members


def _verify_component_metadata(
    component: str,
    comp_members: dict[str, bytes],
    *,
    expected_commit_sha: str,
    expected_source_name: str | None,
) -> dict[str, Any]:
    meta_key = f"{component}/build-metadata.json"
    if meta_key not in comp_members:
        raise ArtifactIdentityError(
            "missing_build_metadata",
            f"missing {meta_key} in archive",
        )
    try:
        metadata = json.loads(comp_members[meta_key].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ArtifactIdentityError(
            "invalid_build_metadata",
            f"invalid JSON in {meta_key}: {exc}",
        ) from exc

    if not isinstance(metadata, dict):
        raise ArtifactIdentityError(
            "invalid_build_metadata", f"{meta_key} must be a JSON object"
        )
    if metadata.get("schema_version") != SCHEMA_VERSION:
        raise ArtifactIdentityError(
            "invalid_build_metadata",
            f"{meta_key} schema_version must be {SCHEMA_VERSION!r}",
        )
    if metadata.get("component") != component:
        raise ArtifactIdentityError(
            "invalid_build_metadata",
            f"{meta_key} component mismatch: expected {component!r}, got {metadata.get('component')!r}",
        )

    source = metadata.get("source")
    if not isinstance(source, dict) or not str(source.get("name", "")).strip():
        raise ArtifactIdentityError(
            "invalid_commit_claim", f"{meta_key} missing source.name"
        )
    if expected_source_name is not None and source.get("name") != expected_source_name:
        raise ArtifactIdentityError(
            "source_name_mismatch",
            f"{meta_key} source.name {source.get('name')!r} != expected {expected_source_name!r}",
        )
    claimed_sha = str(source.get("sha", ""))
    if not SHA_RE.fullmatch(claimed_sha):
        raise ArtifactIdentityError(
            "invalid_commit_claim",
            f"{meta_key} source.sha is not a 40-hex SHA: {claimed_sha!r}",
        )
    if not hmac.compare_digest(claimed_sha, expected_commit_sha):
        raise ArtifactIdentityError(
            "commit_claim_mismatch",
            f"{meta_key} claims source.sha={claimed_sha}, expected {expected_commit_sha}",
        )

    toolchain = metadata.get("toolchain")
    if not isinstance(toolchain, dict) or any(
        not str(toolchain.get(k, "")).strip()
        for k in ("name", "version", "pinned_version")
    ):
        raise ArtifactIdentityError(
            "invalid_build_metadata", f"{meta_key} missing pinned toolchain fields"
        )

    dep_lock = metadata.get("dependency_locks")
    if (
        not isinstance(dep_lock, dict)
        or not str(dep_lock.get("file", "")).strip()
        or not SHA256_HEX_RE.fullmatch(str(dep_lock.get("sha256", "")))
    ):
        raise ArtifactIdentityError(
            "invalid_build_metadata", f"{meta_key} missing valid dependency_locks digest"
        )

    files = metadata.get("files")
    if not isinstance(files, list) or not files:
        raise ArtifactIdentityError(
            "invalid_build_metadata", f"{meta_key} must list non-empty files"
        )

    listed_paths: set[str] = set()
    verified_outputs: list[dict[str, Any]] = []
    for entry in files:
        if not isinstance(entry, dict):
            raise ArtifactIdentityError(
                "invalid_build_metadata", f"{meta_key} contains non-object file entry"
            )
        rel = _validate_member_relpath(str(entry.get("path", "")))
        if rel == "build-metadata.json" or rel in listed_paths:
            raise ArtifactIdentityError(
                "invalid_build_metadata", f"{meta_key} has invalid or duplicate file path {rel!r}"
            )
        listed_paths.add(rel)
        archive_member = f"{component}/{rel}"
        if archive_member not in comp_members:
            raise ArtifactIdentityError(
                "missing_payload_file",
                f"listed output {archive_member!r} missing from archive",
            )
        raw_bytes = comp_members[archive_member]
        actual_digest = _sha256_bytes(raw_bytes)
        expected_entry_digest = str(entry.get("sha256", ""))
        expected_size = entry.get("size")
        if (
            not SHA256_HEX_RE.fullmatch(expected_entry_digest)
            or not hmac.compare_digest(actual_digest, expected_entry_digest)
            or expected_size != len(raw_bytes)
        ):
            raise ArtifactIdentityError(
                "payload_file_tampered",
                f"payload entry {archive_member!r} failed size/sha256 verification",
            )
        verified_outputs.append(
            {
                "path": archive_member,
                "sha256": actual_digest,
                "size": len(raw_bytes),
            }
        )

    actual_non_meta = {
        key.removeprefix(f"{component}/")
        for key in comp_members
        if key != meta_key
    }
    extra_files = sorted(actual_non_meta - listed_paths)
    if extra_files:
        raise ArtifactIdentityError(
            "unexpected_payload_file",
            f"unlisted payload file(s) in {component}: {', '.join(extra_files)}",
        )

    verified_outputs.sort(key=lambda item: item["path"])
    recomputed_payload_sha256 = _sha256_bytes(
        b"".join(
            f"{entry['sha256']}  {entry['path'].removeprefix(component + '/')}\n".encode("utf-8")
            for entry in verified_outputs
        )
    )
    recorded_payload_sha256 = str(metadata.get("payload_sha256", ""))
    if not hmac.compare_digest(recomputed_payload_sha256, recorded_payload_sha256):
        raise ArtifactIdentityError(
            "payload_digest_mismatch",
            f"{meta_key} payload_sha256 {recorded_payload_sha256!r} != computed {recomputed_payload_sha256!r}",
        )

    return {
        "component": component,
        "source": dict(source),
        "toolchain": dict(toolchain),
        "dependency_locks": dict(dep_lock),
        "payload_sha256": recomputed_payload_sha256,
        "expected_outputs": [
            *verified_outputs,
            {
                "path": meta_key,
                "sha256": _sha256_bytes(comp_members[meta_key]),
                "size": len(comp_members[meta_key]),
            },
        ],
    }


def _safe_unpack(members: dict[str, bytes], unpack_dir: Path) -> None:
    target_root = Path(unpack_dir).resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    for rel, data in sorted(members.items()):
        dest = (target_root / rel).resolve()
        if not dest.is_relative_to(target_root):
            raise ArtifactIdentityError(
                "unsafe_archive_member", f"unpack path escapes root: {rel!r}"
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def verify_artifact_identity(
    archive_path: Path,
    *,
    expected_sha256: str,
    expected_commit_sha: str,
    expected_source_name: str | None = None,
    expected_components: tuple[str, ...] = COMPONENTS,
    unpack_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify archive SHA-256 before unpacking and list expected build outputs.

    Rejects tampering (byte edits or mismatched SHA-256) before inspecting or
    unpacking archive members, validates the claimed source commit SHA and
    internal component digests, and never executes any package entry points.
    """
    archive = Path(archive_path)
    norm_sha256 = normalize_sha256(expected_sha256)
    norm_commit = validate_commit_sha(expected_commit_sha)
    if not archive.is_file():
        raise ArtifactIdentityError(
            "archive_missing", f"archive does not exist: {archive}"
        )

    # Step 1: Verify raw archive SHA-256 BEFORE opening/parsing/unpacking it.
    archive_bytes = archive.read_bytes()
    actual_archive_sha256 = _sha256_bytes(archive_bytes)
    if not hmac.compare_digest(actual_archive_sha256, norm_sha256):
        raise ArtifactIdentityError(
            "archive_sha256_mismatch",
            f"archive SHA-256 {actual_archive_sha256} does not match expected {norm_sha256}",
        )

    # Step 2: Inspect archive members strictly in memory without executing code.
    members = _read_archive_members(archive, archive_bytes)

    expected_prefixes = tuple(f"{c}/" for c in expected_components)
    for rel in sorted(members):
        if not rel.startswith(expected_prefixes):
            raise ArtifactIdentityError(
                "unexpected_archive_member",
                f"archive member {rel!r} does not belong to expected components {list(expected_components)}",
            )

    # Step 3: Verify commit claim and per-component metadata/payload integrity.
    component_reports: dict[str, dict[str, Any]] = {}
    all_output_paths: list[str] = []
    source_summary: dict[str, str] | None = None

    for component in expected_components:
        prefix = f"{component}/"
        comp_members = {k: v for k, v in members.items() if k.startswith(prefix)}
        report = _verify_component_metadata(
            component,
            comp_members,
            expected_commit_sha=norm_commit,
            expected_source_name=expected_source_name,
        )
        component_reports[component] = report
        if source_summary is None:
            source_summary = dict(report["source"])
        all_output_paths.extend(entry["path"] for entry in report["expected_outputs"])

    all_output_paths.sort()

    # Step 4: Unpack ONLY if explicitly requested and all checks succeeded.
    unpacked = False
    if unpack_dir is not None:
        _safe_unpack(members, Path(unpack_dir))
        unpacked = True

    return {
        "verified": True,
        "unpacked": unpacked,
        "unpack_dir": str(unpack_dir) if unpacked and unpack_dir is not None else None,
        "entry_points_executed": False,
        "archive": str(archive),
        "archive_sha256": actual_archive_sha256,
        "expected_commit_sha": norm_commit,
        "source": source_summary or {"name": expected_source_name or "", "sha": norm_commit},
        "components": component_reports,
        "expected_outputs": all_output_paths,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_artifact_identity.py",
        description="Verify release archive SHA-256 before unpacking and list expected build outputs.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    pack_parser = subparsers.add_parser(
        "pack", help="deterministically pack a build_release output directory"
    )
    pack_parser.add_argument("--build-dir", required=True)
    pack_parser.add_argument("--out-archive", required=True)

    verify_parser = subparsers.add_parser(
        "verify", help="verify archive SHA-256, commit claim, and expected outputs"
    )
    verify_parser.add_argument("--archive", required=True)
    verify_parser.add_argument("--expected-sha256", required=True)
    verify_parser.add_argument("--expected-commit", required=True)
    verify_parser.add_argument("--expected-source-name", default=None)
    verify_parser.add_argument("--unpack-dir", default=None)

    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            result = pack_release_archive(Path(args.build_dir), Path(args.out_archive))
        else:
            result = verify_artifact_identity(
                Path(args.archive),
                expected_sha256=args.expected_sha256,
                expected_commit_sha=args.expected_commit,
                expected_source_name=args.expected_source_name,
                unpack_dir=Path(args.unpack_dir) if args.unpack_dir else None,
            )
        print(json.dumps(result, indent=2, sort_keys=True))
    except BuildError as exc:
        print(f"check-artifact-identity: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
