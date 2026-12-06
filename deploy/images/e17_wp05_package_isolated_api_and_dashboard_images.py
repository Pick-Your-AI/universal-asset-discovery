#!/usr/bin/env python3
"""OCI image packaging, inspection, allowlist, and read-only runtime verifier.

Implements UAD-E17-WP05-T01 (#1282) and UAD-E17-WP05-T01-ST01 (#1305)
using Python 3.12+ standard library only (100% offline, zero network calls).
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

IMAGES_DIR = Path(__file__).resolve().parent
REPO_ROOT = IMAGES_DIR.parents[1]
DEFAULT_MANIFEST = IMAGES_DIR / "image-manifest.json"
DEFAULT_README = IMAGES_DIR / "README.md"
RUNTIME_ENTRYPOINT = IMAGES_DIR / "e17_wp05_package_isolated_api_and_dashboard_images_runtime.py"

COMPONENTS = ("api", "dashboard")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
FROM_PINNED_RE = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(?P<ref>[^\s@]+)@(?P<digest>sha256:[0-9a-f]{64})(?:\s+AS\s+(?P<stage>[A-Za-z0-9_-]+))?$",
    re.IGNORECASE,
)
KEY_MATERIAL_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)
LITERAL_CRED_PATTERN = re.compile(
    r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
)
CONFIG_CRED_PATTERN = re.compile(
    r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*['\"]?([^\s'\"]{8,})"
)
FORBIDDEN_ENV_KEY_RE = re.compile(
    r"(?i)(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|AWS_SECRET)"
)
REQUIRED_IGNORE_PATTERNS = (
    "collectors/",
    "database/",
    "services/ingest/",
    "tests/",
    "**/test_*.py",
    "**/*fixtures*.json",
    "**/__pycache__/",
    "**/.pytest_cache/",
    "*.py[cod]",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
)


class ImagePolicyError(Exception):
    """Fail-closed OCI image specification, inventory, or runtime violation."""

    def __init__(self, code: str, violations: list[str]) -> None:
        self.code = code
        self.violations = list(violations)
        summary = "; ".join(self.violations) if self.violations else code
        super().__init__(f"{code}: {summary}")


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def load_image_manifest(path: Path | None = None) -> dict:
    """Load and validate deploy/images/image-manifest.json."""
    target = path or DEFAULT_MANIFEST
    try:
        manifest = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ImagePolicyError("invalid_manifest", [f"cannot read manifest {target}: {exc}"]) from exc

    violations: list[str] = []
    if manifest.get("schema_version") != "1.0.0":
        violations.append(f"unexpected schema_version: {manifest.get('schema_version')!r}")
    images = manifest.get("images")
    if not isinstance(images, dict) or set(images) != set(COMPONENTS):
        violations.append(f"manifest images must define exactly {list(COMPONENTS)}")
        raise ImagePolicyError("invalid_manifest", violations)

    for component in COMPONENTS:
        spec = images[component]
        stages = spec.get("stages") or []
        if len(stages) < 2:
            violations.append(f"{component}: multi-stage build requires at least 2 stages")
        for stage in stages:
            digest = str(stage.get("digest", ""))
            if not SHA256_DIGEST_RE.fullmatch(digest):
                violations.append(f"{component}: stage {stage.get('name')} digest not sha256-pinned: {digest!r}")
        user = spec.get("user") or {}
        if not isinstance(user.get("uid"), int) or user["uid"] <= 0:
            violations.append(f"{component}: user.uid must be non-root positive integer")
        if not isinstance(user.get("gid"), int) or user["gid"] <= 0:
            violations.append(f"{component}: user.gid must be non-root positive integer")
        if str(user.get("name", "")).lower() == "root":
            violations.append(f"{component}: user.name cannot be root")
        ports = spec.get("documented_ports") or []
        if not ports or not all(isinstance(p, int) and 1 <= p <= 65535 for p in ports):
            violations.append(f"{component}: documented_ports must contain valid TCP port(s)")
        if spec.get("read_only_root_filesystem") is not True:
            violations.append(f"{component}: read_only_root_filesystem must be true")
        mounts = spec.get("declared_writable_mounts") or []
        if not mounts:
            violations.append(f"{component}: declared_writable_mounts cannot be empty")
        for mount in mounts:
            if not str(mount.get("target", "")).startswith("/"):
                violations.append(f"{component}: mount target must be absolute: {mount!r}")
            if mount.get("type") != "tmpfs":
                violations.append(f"{component}: writable mount must use scoped tmpfs: {mount!r}")
    if violations:
        raise ImagePolicyError("invalid_manifest", violations)
    return manifest


def _logical_containerfile_lines(text: str) -> list[str]:
    lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1].rstrip() + " "
        else:
            buf += stripped
            lines.append(" ".join(buf.split()))
            buf = ""
    if buf.strip():
        lines.append(" ".join(buf.split()))
    return lines


def _parse_user_spec(value: str) -> tuple[str, str]:
    parts = value.strip().split(":", 1)
    if len(parts) == 1:
        return parts[0], parts[0]
    return parts[0], parts[1]


def _is_non_root_user(user_spec: str, expected_uid: int, expected_gid: int) -> bool:
    uid_s, gid_s = _parse_user_spec(user_spec)
    if uid_s in ("0", "root") or gid_s in ("0", "root"):
        return False
    return uid_s == str(expected_uid) and gid_s == str(expected_gid)


def inspect_containerfile(component: str, containerfile_path: Path, manifest: dict) -> dict:
    """Inspect a Containerfile for multi-stage digest pins, non-root user, ports, and isolation."""
    if component not in COMPONENTS:
        raise ImagePolicyError("unknown_component", [f"unknown component: {component!r}"])
    if not containerfile_path.is_file():
        raise ImagePolicyError("missing_containerfile", [f"missing Containerfile: {containerfile_path}"])

    spec = manifest["images"][component]
    lines = _logical_containerfile_lines(containerfile_path.read_text(encoding="utf-8"))
    violations: list[str] = []

    stages: list[dict] = []
    stage_lines: list[list[str]] = []
    for line in lines:
        upper = line.upper()
        if upper.startswith("FROM "):
            m = FROM_PINNED_RE.match(line)
            if not m:
                code_hint = "floating_tag" if ":latest" in line.lower() else "unpinned_base"
                violations.append(f"{code_hint}: FROM instruction is not @sha256 digest-pinned: {line}")
                stages.append({"ref": line, "digest": "", "stage": ""})
            else:
                stages.append(
                    {
                        "ref": m.group("ref"),
                        "digest": m.group("digest"),
                        "stage": (m.group("stage") or "").lower(),
                    }
                )
            stage_lines.append([])
        elif stage_lines:
            stage_lines[-1].append(line)

    if len(stages) < 2:
        violations.append(f"multi_stage_required: expected >= 2 stages, found {len(stages)}")

    expected_stages = spec["stages"]
    if len(stages) == len(expected_stages):
        for got, exp in zip(stages, expected_stages):
            if got["digest"] != exp["digest"] or got["ref"] != exp["base_ref"]:
                violations.append(
                    f"base_digest_mismatch: stage {exp['name']} expected {exp['base_ref']}@{exp['digest']}, "
                    f"got {got['ref']}@{got['digest']}"
                )

    final_lines = stage_lines[-1] if stage_lines else []
    users: list[str] = []
    exposed_ports: list[int] = []
    env_pairs: list[str] = []
    cmd_text = ""

    forbidden_copy_tokens = (
        "collectors/",
        "database/",
        "services/ingest",
        "tests/",
        "fixtures",
        ".env",
        ".pem",
        ".key",
    ) + tuple(spec["component_forbidden_prefixes"])

    for line in lines:
        upper = line.upper()
        if upper.startswith(("COPY ", "ADD ")):
            lower = line.lower()
            for token in forbidden_copy_tokens:
                if token.rstrip("/") in lower:
                    violations.append(f"privileged_source_or_forbidden_copy: '{token}' referenced in '{line}'")

    for line in final_lines:
        upper = line.upper()
        if upper.startswith("USER "):
            users.append(line[5:].strip())
        elif upper.startswith("EXPOSE "):
            for token in line[7:].split():
                port_str = token.split("/", 1)[0]
                if not port_str.isdigit():
                    violations.append(f"invalid_expose_port: {token!r}")
                else:
                    exposed_ports.append(int(port_str))
        elif upper.startswith("ENV "):
            env_pairs.append(line[4:].strip())
        elif upper.startswith("CMD "):
            cmd_text = line[4:].strip()

    expected_uid = spec["user"]["uid"]
    expected_gid = spec["user"]["gid"]
    if not users:
        violations.append("root_user_forbidden: final stage omits USER instruction")
    elif not _is_non_root_user(users[-1], expected_uid, expected_gid):
        violations.append(
            f"root_user_forbidden: final USER {users[-1]!r} must be {expected_uid}:{expected_gid}"
        )

    expected_ports = sorted(spec["documented_ports"])
    if sorted(exposed_ports) != expected_ports:
        violations.append(
            f"undocumented_port_exposed: EXPOSE {sorted(exposed_ports)} != documented {expected_ports}"
        )

    for env_spec in env_pairs:
        if FORBIDDEN_ENV_KEY_RE.search(env_spec):
            violations.append(f"packaged_credential_detected: forbidden ENV key in {env_spec!r}")

    if "--readonly-rootfs" not in cmd_text:
        violations.append("writable_rootfs_forbidden: CMD must require --readonly-rootfs")

    declared_targets = {m["target"] for m in spec["declared_writable_mounts"]}
    cmd_mounts = re.findall(r"--scratch-mount[\"'\s,]+([^\s\"'\],]+)", cmd_text)
    if set(cmd_mounts) != declared_targets:
        violations.append(
            f"undeclared_writable_mount: CMD scratch mounts {sorted(cmd_mounts)} != declared {sorted(declared_targets)}"
        )

    if violations:
        first_code = violations[0].split(":", 1)[0]
        raise ImagePolicyError(first_code, violations)

    return {
        "component": component,
        "containerfile": str(containerfile_path),
        "stages": stages,
        "user": users[-1],
        "exposed_ports": sorted(exposed_ports),
        "declared_scratch_mounts": sorted(declared_targets),
        "status": "passed",
    }


def inspect_ignore_files(images_dir: Path | None = None) -> dict:
    """Verify .containerignore and .dockerignore exclude privileged source, fixtures, caches, and secrets."""
    root = images_dir or IMAGES_DIR
    containerignore = root / ".containerignore"
    dockerignore = root / ".dockerignore"
    violations: list[str] = []
    for path in (containerignore, dockerignore):
        if not path.is_file():
            violations.append(f"missing_ignore_file: {path}")
            continue
        entries = {
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        missing = [pat for pat in REQUIRED_IGNORE_PATTERNS if pat not in entries]
        if missing:
            violations.append(f"{path.name}: missing required ignore patterns: {', '.join(missing)}")
    if violations:
        raise ImagePolicyError("incomplete_ignore_rules", violations)
    return {"containerignore": str(containerignore), "dockerignore": str(dockerignore), "status": "passed"}


def _is_ignored_repo_file(rel_posix: str) -> bool:
    name = Path(rel_posix).name
    parts = Path(rel_posix).parts
    if any(p in ("__pycache__", ".pytest_cache", ".git", ".venv", "venv", "node_modules") for p in parts):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith((".pyc", ".pyo", ".pem", ".key", ".p12", ".crt")):
        return True
    if name == ".env" or name.startswith(".env."):
        return True
    if "fixtures" in name and name.endswith(".json"):
        return True
    return False


def _add_tar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, *, mode: int, uid: int, gid: int) -> None:
    info = tarfile.TarInfo(name=arcname.lstrip("/"))
    info.size = len(data)
    info.mode = mode
    info.uid = uid
    info.gid = gid
    info.mtime = 0
    info.uname = "nonroot" if uid == 65532 else "root"
    info.gname = "nonroot" if gid == 65532 else "root"
    tf.addfile(info, io.BytesIO(data))


def _add_tar_dir(tf: tarfile.TarFile, arcname: str, *, mode: int = 0o555, uid: int = 65532, gid: int = 65532) -> None:
    info = tarfile.TarInfo(name=arcname.strip("/"))
    info.type = tarfile.DIRTYPE
    info.mode = mode
    info.uid = uid
    info.gid = gid
    info.mtime = 0
    info.uname = "nonroot" if uid == 65532 else "root"
    info.gname = "nonroot" if gid == 65532 else "root"
    tf.addfile(info)


def build_disposable_image_archive(
    component: str,
    *,
    repo_root: Path = REPO_ROOT,
    out_tar_path: Path,
    manifest: dict | None = None,
    inject_files: dict[str, bytes] | None = None,
    override_config: dict | None = None,
) -> dict:
    """Build a deterministic offline OCI-like .tar archive for candidate inspection.

    Only stages allowed runtime Python files from the target component source tree
    (excluding fixtures, tests, caches, and privileged source inventory). Supports
    inject_files and override_config for disposable negative-control testing.
    """
    loaded = manifest or load_image_manifest()
    if component not in COMPONENTS:
        raise ImagePolicyError("unknown_component", [f"unknown component: {component!r}"])
    spec = loaded["images"][component]
    source_root = repo_root / spec["source_dir"]
    if not source_root.is_dir():
        raise ImagePolicyError("missing_source_dir", [f"missing component source directory: {source_root}"])

    uid = spec["user"]["uid"]
    gid = spec["user"]["gid"]

    staged_files: dict[str, bytes] = {
        "app/uad_runtime_entrypoint.py": RUNTIME_ENTRYPOINT.read_bytes(),
        "etc/passwd": b"root:x:0:0:root:/root:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/app:/sbin/nologin\n",
        "etc/group": b"root:x:0:\nnonroot:x:65532:\n",
    }
    for path in sorted(source_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(source_root).as_posix()
        if _is_ignored_repo_file(rel):
            continue
        if not rel.endswith(".py"):
            continue
        staged_files[f"app/{spec['source_dir']}/{rel}"] = path.read_bytes()

    if inject_files:
        for rel, content in sorted(inject_files.items()):
            staged_files[rel.lstrip("/")] = content

    # Collect directory entries deterministically.
    dirs: set[str] = {"app", "etc", "tmp", "run", f"run/uad-{component}"}
    for rel_file in staged_files:
        parent = Path(rel_file).parent
        while str(parent) not in (".", ""):
            dirs.add(parent.as_posix())
            parent = parent.parent

    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as layer_tf:
        for d in sorted(dirs):
            d_uid, d_gid = (0, 0) if d in ("etc", "run") else (uid, gid)
            d_mode = 0o1777 if d == "tmp" else (0o755 if d == f"run/uad-{component}" else 0o555)
            _add_tar_dir(layer_tf, d, mode=d_mode, uid=d_uid, gid=d_gid)
        for rel_file in sorted(staged_files):
            f_uid, f_gid = (0, 0) if rel_file.startswith("etc/") else (uid, gid)
            _add_tar_bytes(
                layer_tf,
                rel_file,
                staged_files[rel_file],
                mode=0o444,
                uid=f_uid,
                gid=f_gid,
            )

    layer_bytes = layer_buf.getvalue()
    layer_digest = _sha256_bytes(layer_bytes)

    oci_config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "User": f"{uid}:{gid}",
            "ExposedPorts": {f"{p}/tcp": {} for p in spec["documented_ports"]},
            "Env": [
                "PYTHONDONTWRITEBYTECODE=1",
                "PYTHONUNBUFFERED=1",
                f"UAD_COMPONENT={component}",
                "UAD_READONLY_ROOTFS=1",
            ],
            "WorkingDir": "/app",
            "ReadonlyRootfs": True,
            "Mounts": [
                {
                    "Destination": m["target"],
                    "Type": m["type"],
                    "ReadOnly": m["read_only"],
                    "Options": list(m["options"]),
                }
                for m in spec["declared_writable_mounts"]
            ],
            "Entrypoint": ["/usr/bin/python3", "/app/uad_runtime_entrypoint.py"],
            "Cmd": [
                "--component",
                component,
                "--host",
                "0.0.0.0",
                "--port",
                str(spec["documented_ports"][0]),
                "--readonly-rootfs",
                *[arg for m in spec["declared_writable_mounts"] for arg in ("--scratch-mount", m["target"])],
            ],
            "Labels": {
                "org.uad.work_item": loaded["work_item"],
                "org.uad.component": component,
            },
        },
        "base_digests": [
            {"stage": s["name"], "base_ref": s["base_ref"], "digest": s["digest"]}
            for s in spec["stages"]
        ],
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    }
    if override_config:
        for section in ("config",):
            if section in override_config and isinstance(override_config[section], dict):
                oci_config[section].update(override_config[section])
        for key, value in override_config.items():
            if key != "config":
                oci_config[key] = value

    config_bytes = (json.dumps(oci_config, indent=2, sort_keys=True) + "\n").encode("utf-8")
    config_digest = _sha256_bytes(config_bytes)
    oci_manifest = [
        {
            "Config": "config.json",
            "RepoTags": [f"{spec['image_name']}:pinned"],
            "Layers": ["layer.tar"],
        }
    ]
    manifest_bytes = (json.dumps(oci_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    out_tar_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar_path, mode="w") as outer_tf:
        _add_tar_bytes(outer_tf, "config.json", config_bytes, mode=0o444, uid=0, gid=0)
        _add_tar_bytes(outer_tf, "layer.tar", layer_bytes, mode=0o444, uid=0, gid=0)
        _add_tar_bytes(outer_tf, "manifest.json", manifest_bytes, mode=0o444, uid=0, gid=0)

    return {
        "component": component,
        "tar_path": str(out_tar_path),
        "config_sha256": config_digest,
        "layer_sha256": layer_digest,
        "file_count": len(staged_files),
    }


def _matches_any_glob(rel_path: str, patterns: list[str]) -> bool:
    name = Path(rel_path).name
    return any(fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(name, pat) for pat in patterns)


def _classify_layer_member(rel_path: str, is_dir: bool, content: bytes, component: str, manifest: dict) -> list[tuple[str, str]]:
    """Return list of (violation_code, message) for one OCI layer member."""
    spec = manifest["images"][component]
    norm = rel_path.lstrip("/")
    if not norm or norm == ".":
        return []
    parts = Path(norm).parts
    name = Path(norm).name
    findings: list[tuple[str, str]] = []

    # 1. Privileged source inventory & cross-component separation
    priv_prefixes = ("collectors/", "app/collectors/", "database/", "app/database/", "services/ingest/", "app/services/ingest/")
    if any(norm.startswith(p) for p in priv_prefixes) or any(norm.startswith(p) for p in spec["component_forbidden_prefixes"]):
        findings.append(("privileged_source_inventory_detected", f"forbidden inventory path in image: {norm}"))

    # 2. Package index & dependency caches
    cache_prefixes = (
        "var/lib/apt/lists/",
        "var/cache/apt/",
        "var/cache/apk/",
        "var/cache/dnf/",
        "var/cache/yum/",
        "root/.cache/",
        "tmp/pip-",
    )
    if (
        any(norm.startswith(p) for p in cache_prefixes)
        or any(p in ("__pycache__", ".pytest_cache", ".cache", "node_modules", ".venv", "venv") for p in parts)
        or name.endswith((".pyc", ".pyo", ".whl"))
    ):
        findings.append(("package_index_cache_detected", f"package index or dependency cache in image: {norm}"))

    # 3. Unexpected fixture data or test files
    if (
        norm.startswith(("tests/", "app/tests/"))
        or "fixtures" in name and name.endswith(".json")
        or name.endswith(".fixture.json")
        or (name.startswith("test_") and name.endswith(".py"))
    ):
        findings.append(("unexpected_fixture_data", f"unexpected fixture or test file in image: {norm}"))

    # 4. Packaged credentials or key material
    if (
        norm in ("etc/shadow", "root/.ssh")
        or norm.startswith("root/.ssh/")
        or name == ".env"
        or name.startswith(".env.")
        or name.endswith((".pem", ".key", ".p12", ".crt", ".jks"))
    ):
        findings.append(("credential_file_detected", f"credential or key file packaged in image: {norm}"))

    if not is_dir and content:
        try:
            text = content.decode("utf-8", errors="ignore")
        except Exception:
            text = ""
        patterns = (*KEY_MATERIAL_PATTERNS, LITERAL_CRED_PATTERN if norm.endswith(".py") else CONFIG_CRED_PATTERN)
        for rx in patterns:
            if rx.search(text):
                findings.append(("packaged_credential_detected", f"credential-like content inside {norm}"))
                break

    # 5. Filesystem allowlist check (ST01)
    allow = spec["filesystem_allowlist"]
    if is_dir:
        allowed_dir = (
            norm in allow["allowed_directories"]
            or any(norm.startswith(prefix.rstrip("/")) for prefix in allow["allowed_prefixes"])
        )
        if not allowed_dir:
            findings.append(("path_not_in_allowlist", f"directory not in allowlist: {norm}"))
    else:
        allowed_file = (
            norm in allow["exact_files"]
            or (
                any(norm.startswith(prefix) for prefix in allow["allowed_prefixes"])
                and norm.endswith(".py")
                and not _matches_any_glob(norm, manifest["global_forbidden_file_patterns"])
            )
        )
        if not allowed_file:
            findings.append(("path_not_in_allowlist", f"file not in allowlist: {norm}"))

    return findings


def inspect_and_verify_image_archive(
    tar_path: Path,
    component: str,
    *,
    manifest: dict | None = None,
) -> dict:
    """Inspect a candidate OCI .tar archive against user, ports, mounts, caches, creds, and allowlist."""
    loaded = manifest or load_image_manifest()
    if component not in COMPONENTS:
        raise ImagePolicyError("unknown_component", [f"unknown component: {component!r}"])
    if not tar_path.is_file():
        raise ImagePolicyError("missing_image_archive", [f"missing archive: {tar_path}"])

    spec = loaded["images"][component]
    violations: list[tuple[str, str]] = []

    with tarfile.open(tar_path, mode="r") as outer_tf:
        names = set(outer_tf.getnames())
        for req in ("config.json", "layer.tar", "manifest.json"):
            if req not in names:
                raise ImagePolicyError("invalid_oci_archive", [f"missing {req} in {tar_path}"])
        oci_config = json.loads(outer_tf.extractfile("config.json").read().decode("utf-8"))
        layer_bytes = outer_tf.extractfile("layer.tar").read()

    cfg = oci_config.get("config") or {}

    # User check
    user_str = str(cfg.get("User", "")).strip()
    if not user_str or not _is_non_root_user(user_str, spec["user"]["uid"], spec["user"]["gid"]):
        violations.append(("root_user_forbidden", f"OCI User must be non-root {spec['user']['uid']}:{spec['user']['gid']}, got {user_str!r}"))

    # Exposed ports check
    exposed = sorted((cfg.get("ExposedPorts") or {}).keys())
    expected_exposed = sorted(f"{p}/tcp" for p in spec["documented_ports"])
    if exposed != expected_exposed:
        violations.append(("undocumented_port_exposed", f"ExposedPorts {exposed} != documented {expected_exposed}"))

    # Readonly rootfs check
    if cfg.get("ReadonlyRootfs") is not True:
        violations.append(("writable_rootfs_forbidden", "OCI config ReadonlyRootfs must be true"))

    # Declared writable mounts only check (ST01)
    expected_mounts = {m["target"] for m in spec["declared_writable_mounts"]}
    actual_mounts = cfg.get("Mounts") or []
    actual_targets = {m.get("Destination") for m in actual_mounts if not m.get("ReadOnly", True)}
    undeclared = sorted(t for t in actual_targets if t not in expected_mounts)
    missing_mounts = sorted(expected_mounts - actual_targets)
    if undeclared:
        violations.append(("undeclared_writable_mount", f"undeclared writable mount(s): {', '.join(undeclared)}"))
    if missing_mounts:
        violations.append(("missing_scratch_mount", f"missing declared scratch mount(s): {', '.join(missing_mounts)}"))

    # Base digests check (ST01)
    recorded_digests = oci_config.get("base_digests") or []
    expected_digests = [
        {"stage": s["name"], "base_ref": s["base_ref"], "digest": s["digest"]}
        for s in spec["stages"]
    ]
    if recorded_digests != expected_digests:
        violations.append(("base_digest_mismatch", f"recorded base_digests {recorded_digests} != expected {expected_digests}"))

    # Env credential check
    for env_entry in cfg.get("Env") or []:
        if FORBIDDEN_ENV_KEY_RE.search(str(env_entry)):
            violations.append(("packaged_credential_detected", f"forbidden Env entry: {env_entry!r}"))

    # Filesystem inventory check
    member_paths: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r") as layer_tf:
        for member in layer_tf.getmembers():
            member_paths.append(member.name)
            content = b""
            if member.isfile():
                extracted = layer_tf.extractfile(member)
                content = extracted.read() if extracted is not None else b""
            violations.extend(
                _classify_layer_member(member.name, member.isdir(), content, component, loaded)
            )

    if violations:
        # Preserve priority order so specific security classifications surface clearly.
        priority = (
            "privileged_source_inventory_detected",
            "package_index_cache_detected",
            "unexpected_fixture_data",
            "credential_file_detected",
            "packaged_credential_detected",
            "root_user_forbidden",
            "undocumented_port_exposed",
            "writable_rootfs_forbidden",
            "undeclared_writable_mount",
            "missing_scratch_mount",
            "base_digest_mismatch",
            "path_not_in_allowlist",
        )
        codes = {code for code, _ in violations}
        primary = next((c for c in priority if c in codes), violations[0][0])
        raise ImagePolicyError(primary, [f"{code}: {msg}" for code, msg in violations])

    return {
        "component": component,
        "user": user_str,
        "exposed_ports": exposed,
        "readonly_rootfs": True,
        "writable_mounts": sorted(actual_targets),
        "base_digests": recorded_digests,
        "member_count": len(member_paths),
        "status": "verified",
    }


def _set_tree_readonly(root: Path) -> list[tuple[Path, int]]:
    saved_modes: list[tuple[Path, int]] = []
    # Files first, then directories bottom-up.
    for path in sorted(root.rglob("*")):
        if path.is_file():
            saved_modes.append((path, stat.S_IMODE(path.stat().st_mode)))
            os.chmod(path, 0o444)
    dirs = sorted((p for p in root.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True)
    for d in [*dirs, root]:
        saved_modes.append((d, stat.S_IMODE(d.stat().st_mode)))
        os.chmod(d, 0o555)
    return saved_modes


def _restore_tree_modes(saved_modes: list[tuple[Path, int]]) -> None:
    # Restore directories top-down first so files inside become writable/removable.
    for path, mode in sorted(saved_modes, key=lambda item: len(item[0].parts)):
        if path.exists():
            os.chmod(path, mode if mode & 0o700 else 0o755)


def verify_runtime_readonly_and_probes(
    component: str,
    *,
    tmp_dir: Path,
    manifest: dict | None = None,
) -> dict:
    """Start the isolated runtime with a read-only rootfs and verify probes + unwritable paths."""
    loaded = manifest or load_image_manifest()
    if component not in COMPONENTS:
        raise ImagePolicyError("unknown_component", [f"unknown component: {component!r}"])

    ro_root = tmp_dir / f"{component}-ro-root"
    (ro_root / "app").mkdir(parents=True, exist_ok=True)
    (ro_root / "etc").mkdir(parents=True, exist_ok=True)
    shutil.copy2(RUNTIME_ENTRYPOINT, ro_root / "app" / "uad_runtime_entrypoint.py")
    (ro_root / "etc" / "passwd").write_text("nonroot:x:65532:65532:nonroot:/app:/sbin/nologin\n", encoding="utf-8")

    tmp_scratch = tmp_dir / f"{component}-scratch-tmp"
    run_scratch = tmp_dir / f"{component}-scratch-run"
    tmp_scratch.mkdir(parents=True, exist_ok=True)
    run_scratch.mkdir(parents=True, exist_ok=True)

    saved_modes = _set_tree_readonly(ro_root)
    proc: subprocess.Popen[str] | None = None
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        cmd = [
            sys.executable,
            "-B",
            str(RUNTIME_ENTRYPOINT),
            "--component",
            component,
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--uid",
            str(loaded["images"][component]["user"]["uid"]),
            "--readonly-rootfs",
            "--root-dir",
            str(ro_root),
            "--scratch-mount",
            f"/tmp={tmp_scratch}",
            "--scratch-mount",
            f"/run/uad-{component}={run_scratch}",
            "--ipc-fd",
            str(child_sock.fileno()),
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(child_sock.fileno(),),
        )
        child_sock.close()
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        if not ready_line:
            stderr_out = proc.stderr.read() if proc.stderr else ""
            raise ImagePolicyError("runtime_startup_failed", [stderr_out or "no startup output"])
        listening = json.loads(ready_line)
        port = int(listening["port"])

        probes: dict[str, dict] = {}
        ipc_conn: http.client.HTTPConnection | None = None
        probe_transport = "tcp_loopback"
        for name, route in loaded["images"][component]["probes"].items():
            if probe_transport == "tcp_loopback":
                url = f"http://127.0.0.1:{port}{route}"
                try:
                    with urllib.request.urlopen(url, timeout=3.0) as resp:
                        if resp.status != 200:
                            raise ImagePolicyError("probe_failed", [f"{route} returned HTTP {resp.status}"])
                        probes[name] = json.loads(resp.read().decode("utf-8"))
                        continue
                except urllib.error.URLError as exc:
                    if not isinstance(exc.reason, PermissionError):
                        raise
                    probe_transport = "socketpair_ipc"

            if ipc_conn is None:
                ipc_conn = http.client.HTTPConnection("127.0.0.1", timeout=3.0)
                ipc_conn.sock = parent_sock
            ipc_conn.request("GET", route)
            resp = ipc_conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise ImagePolicyError("probe_failed", [f"{route} returned HTTP {resp.status}"])
            probes[name] = json.loads(body.decode("utf-8"))

        # Verify declared scratch mount is writable.
        scratch_probe = run_scratch / "probe-write-ok.txt"
        scratch_probe.write_text("scratch-ok\n", encoding="utf-8")

        # Verify intentionally unwritable path inside read-only rootfs rejects writes.
        unwritable_target = ro_root / "app" / "intentionally-unwritable.txt"
        unwritable_blocked = False
        if os.geteuid() != 0:
            try:
                unwritable_target.write_text("should-fail\n", encoding="utf-8")
            except PermissionError:
                unwritable_blocked = True
        else:
            mode = stat.S_IMODE((ro_root / "app").stat().st_mode)
            unwritable_blocked = (mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
        if not unwritable_blocked or unwritable_target.exists():
            raise ImagePolicyError(
                "unwritable_path_failed",
                [f"expected unwritable root path {unwritable_target} to reject writes"],
            )

        return {
            "component": component,
            "pid": proc.pid,
            "port": port,
            "probe_transport": probe_transport,
            "probes": probes,
            "scratch_write_verified": scratch_probe.is_file(),
            "unwritable_path_blocked": True,
            "unwritable_target": str(unwritable_target),
        }
    finally:
        for sock in (parent_sock, child_sock):
            try:
                sock.close()
            except OSError:
                pass
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        _restore_tree_modes(saved_modes)


def verify_readme_doc_sync(readme_path: Path = DEFAULT_README, manifest: dict | None = None) -> list[dict]:
    """Verify deploy/images/README.md image-spec-table matches image-manifest.json."""
    loaded = manifest or load_image_manifest()
    text = readme_path.read_text(encoding="utf-8")
    m = re.search(
        r"<!-- BEGIN image-spec-table -->\s*(.*?)\s*<!-- END image-spec-table -->",
        text,
        re.DOTALL,
    )
    if not m:
        raise ImagePolicyError("doc_sync_failed", ["missing BEGIN/END image-spec-table markers in README.md"])

    rows: list[dict] = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line.startswith("|") or line.startswith("| Component") or line.startswith("| ---"):
            continue
        cells = [c.strip().strip("`") for c in line.strip("|").split("|")]
        if len(cells) != 7:
            raise ImagePolicyError("doc_sync_failed", [f"unexpected README table row: {line}"])
        rows.append(
            {
                "component": cells[0],
                "containerfile": cells[1],
                "user": cells[2],
                "ports": cells[3],
                "readonly": cells[4],
                "mounts": cells[5],
                "probes": cells[6],
            }
        )

    if [r["component"] for r in rows] != list(COMPONENTS):
        raise ImagePolicyError("doc_sync_failed", [f"README components mismatch: {rows}"])

    for row in rows:
        comp = row["component"]
        spec = loaded["images"][comp]
        expected_user = f"{spec['user']['uid']}:{spec['user']['gid']} (`{spec['user']['name']}`)"
        expected_ports = ", ".join(f"{p}/tcp" for p in spec["documented_ports"])
        expected_mounts = ", ".join(f"`{m['target']}`" for m in spec["declared_writable_mounts"])
        if row["containerfile"] != spec["containerfile"]:
            raise ImagePolicyError("doc_sync_failed", [f"{comp}: containerfile mismatch"])
        if row["ports"] != expected_ports:
            raise ImagePolicyError("doc_sync_failed", [f"{comp}: ports {row['ports']} != {expected_ports}"])
        if row["readonly"] != "true":
            raise ImagePolicyError("doc_sync_failed", [f"{comp}: readonly must be true"])
        if row["user"].replace("`", "") != expected_user.replace("`", ""):
            raise ImagePolicyError("doc_sync_failed", [f"{comp}: user {row['user']} != {expected_user}"])
        if row["mounts"].replace("`", "") != expected_mounts.replace("`", ""):
            raise ImagePolicyError("doc_sync_failed", [f"{comp}: mounts {row['mounts']} != {expected_mounts}"])
    return rows


def verify_all(repo_root: Path = REPO_ROOT) -> dict:
    """Run all offline verification checks across api and dashboard images."""
    manifest = load_image_manifest(repo_root / "deploy/images/image-manifest.json")
    ignore_status = inspect_ignore_files(repo_root / "deploy/images")
    doc_rows = verify_readme_doc_sync(repo_root / "deploy/images/README.md", manifest)

    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="uad-images-verify-") as tmp:
        tmp_path = Path(tmp)
        for comp in COMPONENTS:
            cf_result = inspect_containerfile(comp, repo_root / manifest["images"][comp]["containerfile"], manifest)
            tar_path = tmp_path / f"{comp}.tar"
            build_res = build_disposable_image_archive(comp, repo_root=repo_root, out_tar_path=tar_path, manifest=manifest)
            archive_res = inspect_and_verify_image_archive(tar_path, comp, manifest=manifest)
            runtime_res = verify_runtime_readonly_and_probes(comp, tmp_dir=tmp_path, manifest=manifest)
            results[comp] = {
                "containerfile": cf_result,
                "archive_build": build_res,
                "archive_inspection": archive_res,
                "runtime_readonly": runtime_res,
            }

    return {
        "status": "passed",
        "ignore_files": ignore_status,
        "doc_sync_rows": len(doc_rows),
        "components": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify-all", help="Verify Containerfiles, OCI archives, allowlists, and read-only runtimes")
    args = parser.parse_args(argv)
    if args.command == "verify-all":
        try:
            report = verify_all()
        except ImagePolicyError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
