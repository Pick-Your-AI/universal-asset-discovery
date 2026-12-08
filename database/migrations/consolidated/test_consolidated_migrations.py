"""Static and optional live PostgreSQL 16 verification for consolidated migrations."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import sys

import pytest

CONSOLIDATED_DIR = Path(__file__).resolve().parent
VERIFIER_PATH = CONSOLIDATED_DIR / "verify_consolidated.py"


def _load_verifier():
    name = "verify_consolidated_db_suite"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()


def test_consolidated_migrations_static_checks() -> None:
    """Validate consolidated SQL ordering, role scoping, RLS, and enumerations offline."""
    assert v.validate_directory(CONSOLIDATED_DIR) == []


@pytest.mark.skipif(
    not (os.environ.get("UAD_TEST_PG_DSN") or os.environ.get("UAD_TEST_PG_CONTAINER")),
    reason="live PostgreSQL 16 environment variable not configured",
)
def test_consolidated_migrations_live_postgres_16() -> None:
    """Apply consolidated migrations 0000..0012 in a disposable PG 16 database."""
    summary = v.run_live(
        CONSOLIDATED_DIR,
        container=os.environ.get("UAD_TEST_PG_CONTAINER"),
        dsn=os.environ.get("UAD_TEST_PG_DSN"),
    )
    assert summary["applied_files"] == 13
    assert summary["tables"] >= 29
    assert summary["history_inserts"]["inserted"] == 2
    assert summary["history_inserts"]["rejected"] == 3
