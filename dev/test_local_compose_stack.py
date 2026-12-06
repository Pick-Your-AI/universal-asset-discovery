"""Offline validator for dev/compose.yaml (UAD-E17-WP01-T01, #1278).

Python 3.12+ standard library only. Verifies pinned image tags+digests,
healthchecks on every service, disposable restart/volume isolation,
loopback-only port bindings, non-root users and read-only root filesystems,
and zero committed production secrets. A live `docker compose config`
validation runs only when the docker CLI is available; otherwise it is
skipped cleanly (no container is ever started by these tests).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_PATH = ROOT / "dev" / "compose.yaml"
COMPOSE = COMPOSE_PATH.read_text(encoding="utf-8")

EXPECTED_IMAGES = {
    "postgres": "postgres:16.8-alpine@sha256:b0193ab17e40d8292932955de12d15f065ac9520ac382f6e661a52068e4c27b1",
    "api": "python:3.12.9-alpine@sha256:f4f1137b6225c023d81901a4cfd746ffe0e194f05512a4e031f8d1fe5bd3f8db",
    "dashboard": "python:3.12.9-alpine@sha256:f4f1137b6225c023d81901a4cfd746ffe0e194f05512a4e031f8d1fe5bd3f8db",
}
SERVICES = tuple(EXPECTED_IMAGES)
DIGEST_RE = re.compile(r"^[0-9a-z][0-9a-z.\-_]*:[0-9a-zA-Z.\-]+@sha256:[0-9a-f]{64}$")
PORT_RE = re.compile(r'^\s*-\s*"127\.0\.0\.1:\d+:\d+"\s*$', re.M)
IMAGE_RE = re.compile(r"^\s+image:\s*(\S+)\s*$", re.M)
RESTART_RE = re.compile(r"^\s+restart:\s*\"no\"\s*$", re.M)


def _service_block(name):
    match = re.search(rf"^  {name}:\n(.*?)(?=^  \w+:|\Z)", COMPOSE, re.M | re.S)
    assert match is not None, f"service {name} not found"
    return match.group(1)


def test_project_and_services_are_named():
    assert "name: uad-dev\n" in COMPOSE
    for name in SERVICES:
        assert re.search(rf"^  {name}:\s*$", COMPOSE, re.M), name


def test_every_image_is_pinned_by_tag_and_digest():
    images = IMAGE_RE.findall(COMPOSE)
    assert len(images) == len(SERVICES), images
    for image in images:
        assert DIGEST_RE.fullmatch(image), image
        assert any(image == expected for expected in EXPECTED_IMAGES.values()), image
    # No floating tags anywhere.
    assert not re.search(r"image:\s*\S+:(latest|16|3\.12)\s*$", COMPOSE)


def test_every_service_has_a_healthcheck():
    for name in SERVICES:
        block = _service_block(name)
        assert "healthcheck:" in block, name
        assert "test:" in block and "interval:" in block and "timeout:" in block, name
        assert "retries:" in block, name


def test_healthcheck_dependency_chain_is_ordered():
    assert "condition: service_healthy" in COMPOSE
    api_block = _service_block("api")
    dashboard_block = _service_block("dashboard")
    assert "postgres:\n        condition: service_healthy" in api_block
    assert "api:\n        condition: service_healthy" in dashboard_block


def test_disposable_isolation():
    assert len(RESTART_RE.findall(COMPOSE)) == len(SERVICES)
    assert "  uad_dev_pgdata:\n    name: uad_dev_pgdata\n" in COMPOSE
    # Host bind mounts must all be read-only; the data volume is the only
    # writable state, and `down -v` removes exactly that volume.
    host_mounts = re.findall(r"^\s+-\s+(?:\./|\.\./)[^\n]+$", COMPOSE, re.M)
    assert host_mounts, "expected read-only host bind mounts"
    for mount in host_mounts:
        assert mount.rstrip().endswith(":ro"), mount


def test_loopback_only_port_bindings():
    ports = PORT_RE.findall(COMPOSE)
    assert len(ports) == 3, ports
    assert "0.0.0.0" not in COMPOSE
    assert "network_mode" not in COMPOSE


def test_services_run_as_non_root():
    assert 'user: "postgres"' in _service_block("postgres")
    for name in ("api", "dashboard"):
        block = _service_block(name)
        assert 'user: "65532:65532"' in block, name
        assert "read_only: true" in block, name
    assert 'user: "root"' not in COMPOSE and "user: 0" not in COMPOSE


def test_no_privileged_escalation():
    for banned in ("privileged", "cap_add", "CAP_SYS_ADMIN", "/var/run/docker.sock"):
        assert banned not in COMPOSE, banned


def test_zero_committed_production_secrets():
    # The password comes from an environment default that is explicitly
    # synthetic: no literal secret value is committed.
    assert "POSTGRES_PASSWORD: ${UAD_DEV_PG_PASSWORD:-uad-dev-throwaway}" in COMPOSE
    assert re.search(r"^\s+POSTGRES_PASSWORD:\s*\$", COMPOSE, re.M)
    assert not re.search(r"^\s+POSTGRES_PASSWORD:\s*[A-Za-z0-9]", COMPOSE, re.M)
    for banned in ("-----BEGIN", "AKIA", "ghp_", "gho_", "ghs_", "xoxb-", "sk-live-", "AIza"):
        assert banned not in COMPOSE, banned
    statements = re.sub(r"#[^\n]*", "", COMPOSE)
    assert "prod" not in statements.lower()


def test_bootstrap_and_smoke_assets_exist():
    assert (ROOT / "dev" / "init-schemas.sql").is_file()
    assert (ROOT / "dev" / "smoke.py").is_file()
    assert (ROOT / "dev" / "README.md").is_file()


def test_smoke_app_is_passive_only():
    source = (ROOT / "dev" / "smoke.py").read_text(encoding="utf-8")
    assert "UAD_ALLOW_WORKLOAD_START" in source
    assert '"workload_started": False' in source


def test_compose_config_validates_when_docker_available():
    if shutil.which("docker") is None:
        pytest.skip("docker CLI unavailable")
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_PATH), "config", "-q"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr or result.stdout
