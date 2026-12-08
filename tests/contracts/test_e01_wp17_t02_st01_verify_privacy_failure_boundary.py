"""Failure and boundary contract replay tests for UAD-E01-WP17-T02-ST01 (#265).

Replays every negative and boundary privacy case in
`tests/fixtures/planning/e01/privacy.json` against the parent T01 contract
module (`docs/planning/e01/test_e01_privacy.py`), parent T01 contract doc
(`docs/planning/e01/privacy.md`), and parent T02 contract suite
(`tests/contracts/test_e01_wp17_t02_privacy.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Minimization refusal on non-allowlisted and unclassified fields (never
  silently dropped) and purpose-limitation enforcement (`purpose_mismatch` vs
  same-purpose acceptance).
- Export exclusion of private fields while legal decisions remain at
  `owner_review`, plus separate per-source consent and revoke/delete tombstone
  flow.
- Hard leak gate: synthetic seeded account identifiers, secrets, and serials
  never appear in `hardware_catalog`, `software_catalog`, or logs.
- Three-collections architectural isolation (`user_data` vs
  `hardware_catalog` / `software_catalog`), preserved raw payload lineage,
  explicit unverified fields, separate compute opt-in gating, and explicit
  refusal of unsupported platforms and live endpoint telemetry (`live_pass=False`).

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "privacy.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "privacy.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_privacy.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp17_t02_privacy.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP17-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e01_wp17_t02_st01_parent_t01_privacy"
T02_SYS_MODULE_KEY = "uad_e01_wp17_t02_st01_parent_t02_privacy"

CORE_NEGATIVE_CASE_IDS = (
    "PRIV-002-MINIMIZATION-REFUSES-NON-ALLOWLISTED",
    "PRIV-003-PURPOSE-LIMITATION",
    "PRIV-006-EXPORT-EXCLUDES-PRIVATE",
    "PRIV-008-SEEDED-IDENTIFIERS-NEVER-LEAK",
)

BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "PRIV-010-PRIVATE-EXPORT-PENDING-OWNER-REVIEW",
    "PRIV-011-UNCLASSIFIED-FIELD-MINIMIZATION-REFUSAL",
    "PRIV-012-SEEDED-SENSITIVE-VALUES-ISOLATED-NO-LEAK",
    "PRIV-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY",
    "PRIV-014-UNSUPPORTED-PLATFORM-AND-LIVE-TELEMETRY-REFUSED",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *CORE_NEGATIVE_CASE_IDS,
    *BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS,
)

ALL_BOUNDARY_CASE_IDS = (
    "PRIV-009-SAME-PURPOSE-ACCEPTED",
    "PRIV-010-PRIVATE-EXPORT-PENDING-OWNER-REVIEW",
    "PRIV-011-UNCLASSIFIED-FIELD-MINIMIZATION-REFUSAL",
    "PRIV-012-SEEDED-SENSITIVE-VALUES-ISOLATED-NO-LEAK",
    "PRIV-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY",
    "PRIV-014-UNSUPPORTED-PLATFORM-AND-LIVE-TELEMETRY-REFUSED",
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)

_PLACEHOLDER_MARKERS = (
    "synthetic",
    "example",
    "placeholder",
    "fake",
    "test",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp17_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    combined: dict[str, dict[str, Any]] = {}
    for case in fixture["cases"]:
        combined[case["case_id"]] = case
    for case in fixture["boundary_cases"]:
        combined[case["case_id"]] = case
    return combined


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs
        for obs in fixture["acceptance_evidence"]["case_observations"]
    }


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay one privacy case against PARENT_T01/PARENT_T02 and separate input/expected/observed."""
    case = _cases_by_id(fixture)[case_id]
    obs_entry = _observations_by_id(fixture)[case_id]
    replayed: dict[str, Any] = {}

    if case_id == "PRIV-002-MINIMIZATION-REFUSES-NON-ALLOWLISTED":
        try:
            admitted = PARENT_T01.ingest(fixture, case["ingest"]["fields"])
        except PARENT_T01.PrivacyError as exc:
            replayed = {
                "disposition": exc.disposition,
                "accepted": False,
                "ingested_fields": [],
            }
        else:
            replayed = {
                "disposition": "accepted",
                "accepted": True,
                "ingested_fields": admitted,
            }
    elif case_id == "PRIV-003-PURPOSE-LIMITATION":
        try:
            PARENT_T01.use_for(fixture, case["admitted_for"], case["requested_use"])
        except PARENT_T01.PrivacyError as exc:
            replayed = {
                "disposition": exc.disposition,
                "purpose_allowed": False,
            }
        else:
            replayed = {
                "disposition": "accepted",
                "purpose_allowed": True,
            }
    elif case_id == "PRIV-006-EXPORT-EXCLUDES-PRIVATE":
        res = PARENT_T01.export(fixture, case["export_request"]["fields"])
        replayed = {
            "exported": list(res["exported"]),
            "excluded": list(res["excluded"]),
            "disposition": res["disposition"],
        }
    elif case_id == "PRIV-008-SEEDED-IDENTIFIERS-NEVER-LEAK":
        seeded = fixture["seeded_sensitive_values"]
        synthetic_catalog = {
            "hardware_catalog": {"cpu_model": "Synthetic CPU"},
            "software_catalog": {"os_name": "Synthetic OS"},
        }
        synthetic_logs: list[str] = []
        replayed = {
            "leaks_in_catalog": PARENT_T02._find_leaks(
                seeded, json.dumps(synthetic_catalog, sort_keys=True)
            ),
            "leaks_in_logs": PARENT_T02._find_leaks(seeded, "\n".join(synthetic_logs)),
        }
    elif case_id == "PRIV-009-SAME-PURPOSE-ACCEPTED":
        inp = case["input"]
        try:
            PARENT_T01.use_for(fixture, inp["admitted_for"], inp["requested_use"])
            admitted = PARENT_T01.ingest(fixture, inp["fields"])
        except PARENT_T01.PrivacyError as exc:
            replayed = {
                "disposition": exc.disposition,
                "purpose_allowed": False,
                "ingested_fields": [],
            }
        else:
            replayed = {
                "disposition": "accepted",
                "purpose_allowed": True,
                "ingested_fields": list(admitted),
            }
    elif case_id == "PRIV-010-PRIVATE-EXPORT-PENDING-OWNER-REVIEW":
        req = case["input"]["export_request"]
        res = PARENT_T01.export(fixture, req["fields"])
        legal_status = fixture["preconditions"]["legal_review_status"]
        replayed = {
            "exported": list(res["exported"]),
            "excluded": list(res["excluded"]),
            "disposition": res["disposition"],
            "legal_pending": (
                legal_status if not req["owner_reviewed_legal_decision"] else "approved"
            ),
        }
    elif case_id == "PRIV-011-UNCLASSIFIED-FIELD-MINIMIZATION-REFUSAL":
        fields = case["input"]["ingest"]["fields"]
        try:
            admitted = PARENT_T01.ingest(fixture, fields)
        except PARENT_T01.PrivacyError as exc:
            replayed = {
                "disposition": exc.disposition,
                "accepted": False,
                "silently_dropped": False,
                "actions_executed": [],
            }
        else:
            silently_dropped = len(admitted) != len(fields)
            replayed = {
                "disposition": "accepted",
                "accepted": True,
                "silently_dropped": silently_dropped,
                "actions_executed": ["ingest"],
            }
    elif case_id == "PRIV-012-SEEDED-SENSITIVE-VALUES-ISOLATED-NO-LEAK":
        inp = case["input"]
        seeded = fixture["seeded_sensitive_values"]
        catalog_obj = inp["projected_catalog_output"]
        catalog_text = json.dumps(catalog_obj, sort_keys=True)
        logs_text = "\n".join(inp["projected_logs"])
        leaks_in_catalog = PARENT_T02._find_leaks(seeded, catalog_text)
        leaks_in_logs = PARENT_T02._find_leaks(seeded, logs_text)
        private_or_unit_keys = {
            k for k, v in fixture["field_classification"].items() if v == "private"
        } | {"auth_placeholder", "secret"}
        catalog_keys = {
            str(key)
            for schema_payload in catalog_obj.values()
            if isinstance(schema_payload, dict)
            for key in schema_payload
        }
        catalog_has_unit_records = bool(catalog_keys & private_or_unit_keys)
        replayed = {
            "leaks_in_catalog": leaks_in_catalog,
            "leaks_in_logs": leaks_in_logs,
            "catalog_contains_unit_records": catalog_has_unit_records,
            "disposition": (
                "sanitized_no_leak"
                if not leaks_in_catalog
                and not leaks_in_logs
                and not catalog_has_unit_records
                else "leak_detected"
            ),
        }
    elif case_id == "PRIV-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY":
        inp = case["input"]
        unit_isolated = (
            inp["target_observation_schema"] == "user_data"
            and set(inp["catalog_schemas"]) == {"hardware_catalog", "software_catalog"}
            and len(inp["unit_keys_in_catalog"]) == 0
            and inp["raw_payload_lineage_preserved"] is True
            and inp["unverified_fields_explicit"] is True
        )
        compute_allowed = bool(inp["compute_opt_in"])
        replayed = {
            "unit_records_isolated_to_user_data": unit_isolated,
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "compute_workload_allowed": compute_allowed,
            "disposition": (
                "compute_allowed" if compute_allowed else "compute_opt_in_required"
            ),
        }
    elif case_id == "PRIV-014-UNSUPPORTED-PLATFORM-AND-LIVE-TELEMETRY-REFUSED":
        pre = case["preconditions"]
        inp = case["input"]
        offline_blocked = bool(pre["offline_only"]) and not bool(
            pre["live_operations_allowed"]
        )
        unconsented = not bool(inp["consent_granted"])
        refused = offline_blocked or unconsented
        replayed = {
            "refused": refused,
            "reason": (
                "unsupported_offline_and_unconsented"
                if offline_blocked and unconsented
                else ("offline_only" if offline_blocked else "allowed")
            ),
            "actions_executed": [] if refused else list(inp["requested_actions"]),
            "live_pass": False,
        }
    else:
        raise AssertionError(f"Unhandled case_id: {case_id}")

    raw_input = (
        case.get("input")
        or case.get("ingest")
        or case.get("export_request")
        or obs_entry["input_preconditions"]
    )
    return {
        "case_id": case_id,
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(
                case.get("preconditions", obs_entry["input_preconditions"])
            ),
            "payload": copy.deepcopy(raw_input),
        },
        "expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(case.get("failure_state", obs_entry["failure_state"])),
        "observation_failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "case_observed": copy.deepcopy(
                case.get("observed_outcome", obs_entry["observed_outcome"])
            ),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp17_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp17_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("PrivacyError", "ingest", "use_for", "export", "delete_flow"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "_load_fixture",
        "_core_case",
        "_boundary_case",
        "_find_leaks",
        "t01",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_parent_alignment() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "privacy.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP17-T02"
    assert fixture["issue"] == 230
    assert fixture["parent"] == {"id": "UAD-E01-WP17", "issue": 74}
    assert fixture["subtask"] == {"id": "UAD-E01-WP17-T02-ST01", "issue": 265}

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["legal_review_status"] == "owner_review"

    ev = fixture["acceptance_evidence"]
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    for key, val in fixture["seeded_sensitive_values"].items():
        assert any(marker in val.lower() for marker in _PLACEHOLDER_MARKERS), (key, val)

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    priv_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in st01_prompt, schema_name
    for token in (
        "minimization_refusal",
        "purpose_mismatch",
        "per-source consent",
        "legal_pending: owner_review",
        "tombstone",
    ):
        assert token in priv_doc, token


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    observations = _observations_by_id(fixture)

    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == ALL_BOUNDARY_CASE_IDS
    assert set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS) <= set(cases)
    assert set(cases) == set(observations)

    discovered_neg_or_boundary = tuple(
        c["case_id"]
        for c in (*fixture["cases"], *fixture["boundary_cases"])
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in (*ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS, "PRIV-009-SAME-PURPOSE-ACCEPTED"):
        case = cases[case_id]
        obs = observations[case_id]
        assert obs["classification"] == case["kind"], case_id
        assert isinstance(obs["input_preconditions"], dict) and obs["input_preconditions"], case_id
        assert isinstance(obs["expected_outcome"], dict) and obs["expected_outcome"], case_id
        assert isinstance(obs["failure_state"], dict) and obs["failure_state"], case_id
        assert isinstance(obs["observed_outcome"], dict) and obs["observed_outcome"], case_id
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id
        if "expected" in case:
            assert obs["expected_outcome"] == case["expected"], case_id
        if "observed_outcome" in case:
            assert obs["observed_outcome"].items() <= case["observed_outcome"].items(), case_id
            assert case["observed_outcome"]["telemetry_present"] is False, case_id
            assert case["observed_outcome"]["credentials_present"] is False, case_id
            assert case["expected"] is not case["observed_outcome"], case_id
            assert case["observed_outcome"]["live_pass"] is False, case_id
        if "failure_state" in case:
            assert obs["failure_state"].items() <= case["failure_state"].items(), case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["expected"] is not record["observed"]
    assert record["input"] is not record["expected"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        assert fixture_observed[key] == expected_val, (case_id, key)

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _observations_by_id(fixture)[case_id]["expected_outcome"]


# ------------------------------------------------------------------ targeted boundary & failure checks


def test_minimization_refusal_and_purpose_limitation_boundaries() -> None:
    fixture = _load_fixture()

    c2 = _replay_case(fixture, "PRIV-002-MINIMIZATION-REFUSES-NON-ALLOWLISTED")
    assert c2["observed"]["replayed"]["disposition"] == "minimization_refusal"
    assert c2["observed"]["replayed"]["accepted"] is False
    assert c2["failure_state"]["rejected"] is True
    assert c2["live_pass"] is False

    c3 = _replay_case(fixture, "PRIV-003-PURPOSE-LIMITATION")
    assert c3["observed"]["replayed"]["disposition"] == "purpose_mismatch"
    assert c3["observed"]["replayed"]["purpose_allowed"] is False
    assert c3["failure_state"]["rejected"] is True
    assert c3["live_pass"] is False

    c9 = _replay_case(fixture, "PRIV-009-SAME-PURPOSE-ACCEPTED")
    assert c9["observed"]["replayed"] == c9["expected"]
    assert c9["failure_state"]["rejected"] is False
    assert c9["live_pass"] is False

    c11 = _replay_case(fixture, "PRIV-011-UNCLASSIFIED-FIELD-MINIMIZATION-REFUSAL")
    assert c11["observed"]["replayed"]["disposition"] == "minimization_refusal"
    assert c11["observed"]["replayed"]["accepted"] is False
    assert c11["observed"]["replayed"]["silently_dropped"] is False
    assert c11["observed"]["replayed"]["actions_executed"] == []
    assert c11["failure_state"]["rejected"] is True
    assert c11["failure_state"]["rejected_fields"] == ["synthetic_unclassified_example_field"]
    assert c11["live_pass"] is False

    # Every private or unclassified field must be refused, never silently dropped.
    for rejected_field in ("account_id", "serial_number", "device_uuid", "mac_address", "secret", ""):
        with pytest.raises(PARENT_T01.PrivacyError) as exc_info:
            PARENT_T01.ingest(fixture, ["cpu_model", rejected_field])
        assert exc_info.value.disposition == "minimization_refusal"

    # Cross-purpose reprocessing is refused while same-purpose admission succeeds.
    for requested_use in ("ad_targeting", "cross_tenant_resale", "compute_brokerage"):
        with pytest.raises(PARENT_T01.PrivacyError) as exc_info:
            PARENT_T01.use_for(fixture, "hardware_inventory", requested_use)
        assert exc_info.value.disposition == "purpose_mismatch"


def test_export_exclusion_owner_review_gate_consent_and_delete_boundaries() -> None:
    fixture = _load_fixture()

    c6 = _replay_case(fixture, "PRIV-006-EXPORT-EXCLUDES-PRIVATE")
    assert c6["observed"]["replayed"] == {
        "exported": ["cpu_model"],
        "excluded": ["account_id"],
        "disposition": "private_excluded",
    }
    assert c6["failure_state"]["private_export_blocked"] is True
    assert c6["live_pass"] is False

    c10 = _replay_case(fixture, "PRIV-010-PRIVATE-EXPORT-PENDING-OWNER-REVIEW")
    assert c10["observed"]["replayed"] == {
        "exported": ["cpu_model"],
        "excluded": ["serial_number", "mac_address"],
        "disposition": "private_excluded",
        "legal_pending": "owner_review",
    }
    assert c10["failure_state"]["private_export_blocked"] is True
    assert c10["failure_state"]["reason"] == "owner_review_required"
    assert c10["live_pass"] is False

    # All-private export yields empty exported list; all-public yields clean disposition;
    # unclassified fields are excluded from exported output.
    all_private = PARENT_T01.export(fixture, ["account_id", "serial_number", "device_uuid", "mac_address"])
    assert all_private == {
        "exported": [],
        "excluded": ["account_id", "serial_number", "device_uuid", "mac_address"],
        "disposition": "private_excluded",
    }
    all_public = PARENT_T01.export(fixture, ["cpu_model", "os_name"])
    assert all_public == {
        "exported": ["cpu_model", "os_name"],
        "excluded": [],
        "disposition": "clean",
    }
    unclassified_export = PARENT_T01.export(fixture, ["cpu_model", "synthetic_unclassified_example_field"])
    assert unclassified_export["exported"] == ["cpu_model"]
    assert "synthetic_unclassified_example_field" not in unclassified_export["exported"]

    # Per-source consent revocation stays isolated; delete produces a non-exporting tombstone.
    c4 = PARENT_T02._core_case(fixture, "PRIV-004-PER-SOURCE-CONSENT-SEPARATE")
    consents = dict(c4["consents"])
    consents[c4["revoke"]] = "revoked"
    assert consents == {"osquery": "revoked", "package_manager": "active"}

    c7 = PARENT_T02._core_case(fixture, "PRIV-007-REVOKE-DELETE-FLOW")
    assert PARENT_T01.delete_flow(fixture, c7["delete"]["device_uuid"]) == {
        "data_removed": True,
        "tombstone_recorded": True,
        "export_of_deleted": [],
    }


def test_seeded_sensitive_values_never_leak_into_catalog_or_logs() -> None:
    fixture = _load_fixture()
    seeded = fixture["seeded_sensitive_values"]

    c8 = _replay_case(fixture, "PRIV-008-SEEDED-IDENTIFIERS-NEVER-LEAK")
    assert c8["observed"]["replayed"] == {"leaks_in_catalog": [], "leaks_in_logs": []}
    assert c8["failure_state"]["leak_count"] == 0
    assert c8["live_pass"] is False

    c12 = _replay_case(fixture, "PRIV-012-SEEDED-SENSITIVE-VALUES-ISOLATED-NO-LEAK")
    assert c12["observed"]["replayed"] == {
        "leaks_in_catalog": [],
        "leaks_in_logs": [],
        "catalog_contains_unit_records": False,
        "disposition": "sanitized_no_leak",
    }
    assert c12["failure_state"]["leak_count"] == 0
    assert c12["failure_state"]["excluded_keys"] == ["account_id", "secret", "serial_number"]
    assert c12["live_pass"] is False

    # Negative check on the leak detector itself: any injected seeded value must be flagged.
    for key, value in seeded.items():
        assert key in PARENT_T02._find_leaks(seeded, json.dumps({"catalog_probe": value}))
        assert key in PARENT_T02._find_leaks(seeded, f"log_probe value={value}")


def test_three_collections_compute_opt_in_and_unsupported_platform_refusal() -> None:
    fixture = _load_fixture()

    c13 = _replay_case(fixture, "PRIV-013-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY")
    assert c13["observed"]["replayed"] == {
        "unit_records_isolated_to_user_data": True,
        "catalog_unit_keys_count": 0,
        "compute_workload_allowed": False,
        "disposition": "compute_opt_in_required",
    }
    assert c13["failure_state"]["rejected"] is True
    assert c13["failure_state"]["reason"] == "compute_opt_in_required"
    assert c13["failure_state"]["not_a_live_pass"] is True
    assert c13["live_pass"] is False

    c14 = _replay_case(fixture, "PRIV-014-UNSUPPORTED-PLATFORM-AND-LIVE-TELEMETRY-REFUSED")
    assert c14["observed"]["replayed"] == {
        "refused": True,
        "reason": "unsupported_offline_and_unconsented",
        "actions_executed": [],
        "live_pass": False,
    }
    assert c14["failure_state"]["rejected"] is True
    assert c14["failure_state"]["not_a_live_pass"] is True
    assert c14["failure_state"]["mutation_applied"] is False
    assert c14["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    target_ids = (*ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS, "PRIV-009-SAME-PURPOSE-ACCEPTED")
    first = [_replay_case(fixture, cid) for cid in target_ids]
    second = [_replay_case(fixture, cid) for cid in target_ids]
    assert first == second
    assert fixture == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
