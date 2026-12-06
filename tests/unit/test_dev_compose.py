"""Contract checks for dev/compose.yaml (UAD-E17-WP01-T01).

Policy: pinned PostgreSQL image, loopback-only port bindings, no production secrets.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "dev" / "compose.yaml"


def compose_text() -> str:
    return COMPOSE.read_text(encoding="utf-8")


def test_compose_file_exists():
    assert COMPOSE.is_file(), COMPOSE


def test_dev_readme_exists():
    assert (ROOT / "dev" / "README.md").is_file()


def test_postgres_image_pinned():
    text = compose_text()
    assert re.search(r"^    image: postgres:16\.8-alpine\s*$", text, re.M)
    assert not re.search(r":latest\b", text)


def test_postgres_bound_to_loopback_only():
    text = compose_text()
    bindings = [
        item
        for item in re.findall(r"^\s*- \"?([^\"\s]+)\"?\s*$", text, re.M)
        if re.fullmatch(r"[^:]+:\d+:\d+", item)
    ]
    assert bindings, "expected a host port binding"
    assert bindings == ["127.0.0.1:54329:5432"], bindings
    assert "0.0.0.0" not in text
    assert "network_mode" not in text


def test_zero_production_secrets():
    text = compose_text()
    password = re.search(r"POSTGRES_PASSWORD:\s*([^\s#]+)", text)
    assert password, "dev stack must declare a throwaway password"
    assert "throwaway" in password.group(1), password.group(1)
    assert not re.search(r"\$\{[^}]+\}", text), "no environment interpolation allowed"
    assert not re.search(r"(?i)\bprod(?:uction)?\b", text)
    assert not re.search(r"^\s*secrets:\s*$", text, re.M)
    assert "env_file" not in text


def test_migrations_mount_for_initdb():
    text = compose_text()
    assert re.search(r"\.\./database/migrations:/docker-entrypoint-initdb\.d:ro", text)


def test_named_data_volume():
    text = compose_text()
    assert re.search(r"- uad_dev_pgdata:/var/lib/postgresql/data\s*$", text, re.M)
    assert re.search(r"^  uad_dev_pgdata:\s*$", text, re.M)
