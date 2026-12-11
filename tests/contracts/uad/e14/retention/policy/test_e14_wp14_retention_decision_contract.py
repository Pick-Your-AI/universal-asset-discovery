"""Offline contract checks for the E14-14 retention decision function (UAD-E14-WP14, #1065).

Checks database/retention/policy/retention_decision.sql against the contract
docs/architecture/contracts/e14-14-retention-policy.md and the engine
database/retention/retention_policy.py. No database is needed. The live parity
test is database/retention/policy/test_retention_decision_sql.py.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[6]
POLICY_DIR = ROOT / "database" / "retention" / "policy"
FORWARD = (POLICY_DIR / "retention_decision.sql").read_text(encoding="utf-8")
ROLLBACK = (POLICY_DIR / "retention_decision_rollback.sql").read_text(encoding="utf-8")
CONTRACT = (ROOT / "docs" / "architecture" / "contracts" / "e14-14-retention-policy.md").read_text(encoding="utf-8")
SIGNATURE = "user_data.retention_decide(uuid, text, uuid, uuid, timestamptz, timestamptz)"


def _engine():
    name = "retention_policy_e14_wp14_contract"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "database" / "retention" / "retention_policy.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return sys.modules[name]


def _code(sql: str) -> str:
    """SQL without comments, upper case, for keyword checks."""
    return re.sub(r"--[^\n]*", "", sql).upper()


def test_function_is_read_only_stable_invoker_with_pinned_search_path():
    code = _code(FORWARD)
    assert "CREATE FUNCTION USER_DATA.RETENTION_DECIDE(" in code
    assert re.search(r"\bSTABLE\b", code)
    assert "SECURITY INVOKER" in code and "SECURITY DEFINER" not in code
    assert "SET SEARCH_PATH = PG_CATALOG, PG_TEMP" in code
    for verb in ("INSERT ", "UPDATE ", "DELETE ", "TRUNCATE", "ALTER TABLE", "DROP "):
        assert verb not in code, verb


def test_function_reads_only_policy_consent_and_hold_tables():
    tables = set(re.findall(r"\bFROM\s+USER_DATA\.(\w+)", _code(FORWARD)))
    assert tables == {"RETENTION_POLICIES", "CONSENTS", "LEGAL_HOLDS"}
    for payload in ("PAYLOAD", "CIPHERTEXT", "RAW_OBSERVATIONS", "RAW_ENVELOPES", "OBSERVATIONS "):
        assert payload not in _code(FORWARD).replace("USER_DATA.RETENTION", ""), payload


def test_decision_order_is_hold_then_consent_then_ttl():
    code = _code(FORWARD)
    hold = code.index("USER_DATA.LEGAL_HOLDS")
    consent = code.index("USER_DATA.CONSENTS")
    ttl = code.index("EXTRACT(EPOCH FROM P_CREATED_AT)")
    assert hold < consent < ttl
    assert code.index("RETURN 'HELD'") < code.index("RETURN 'EXPIRED_CONSENT'") < code.index("RETURN 'EXPIRED_TTL'")


def test_sql_classes_and_actions_match_engine():
    rp = _engine()
    code = _code(FORWARD)
    for cls in rp.RetentionClass:
        assert f"'{cls.value.upper()}'" in code, cls
    consent_line = re.search(r"P_RECORD_CLASS IN \(([^)]*)\) THEN\s+IF P_DEVICE_ID", code).group(1)
    assert {s.strip(" '").lower() for s in consent_line.split(",")} == {c.value for c in rp.CONSENT_SCOPED}
    returned = set(re.findall(r"RETURN '(\w+)'", code))
    assert {r.lower() for r in returned} == {a.value for a in rp.Action}


def test_fails_closed_without_complete_policy():
    code = _code(FORWARD)
    assert "IF V_POLICY_COUNT <> 4 THEN" in code
    assert "RAISE EXCEPTION 'RETENTION_DECIDE: NO COMPLETE RETENTION POLICY" in code
    assert len(_engine().RetentionClass) == 4


def test_execute_is_granted_only_to_retention_worker():
    code = _code(FORWARD)
    assert f"REVOKE ALL ON FUNCTION {SIGNATURE.upper()} FROM PUBLIC;" in code
    grants = re.findall(r"GRANT EXECUTE ON FUNCTION [^;]*?TO\s+(\w+)", code, flags=re.S)
    assert grants == ["UAD_RETENTION_WORKER"]
    assert "SET LOCAL ROLE UAD_MIGRATOR;" in code and "RESET ROLE;" in code


def test_rollback_drops_exactly_the_function():
    code = _code(ROLLBACK)
    assert f"DROP FUNCTION IF EXISTS {SIGNATURE.upper()};" in code
    assert code.count("DROP ") == 1


def test_contract_names_the_function_and_its_tests():
    assert "database/retention/policy/" in CONTRACT
    assert "user_data.retention_decide" in CONTRACT
    assert "test_retention_decide_matches_engine_on_postgres_16" in CONTRACT
    live = (POLICY_DIR / "test_retention_decision_sql.py").read_text(encoding="utf-8")
    assert "def test_retention_decide_matches_engine_on_postgres_16" in live
    assert (ROOT / "tests" / "fixtures" / "uad" / "e14" / "retention" / "policy" / "cases.json").is_file()
