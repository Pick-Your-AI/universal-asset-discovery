"""Contract tests for E01 software-requirements acceptance evidence (UAD-E01-WP05-T02, #185).

Covers UAD-E01-WP05-T02 (#185) and UAD-E01-WP05-T02-ST01 (#210):
- Validates tests/fixtures/planning/e01/software-requirements.json preserves the
  T01 contract keys (`contract_version`, `aliases`, `products`, `installs`) while
  recording separate `input`, `expected`, and `observed` blocks for every
  positive, negative, and boundary case.
- Replays every fixture case through the parent T01 contract module
  (`docs/planning/e01/test_e01_software_requirements.py`) and enforces the
  three-collections boundary (`software_catalog` vs `user_data`), source
  lineage, explicit unverified fields, compute opt-in gating, and failure states.
- Verifies package aliases, portable apps, side-by-side editions, two installs
  of one product, license-unknown validity, bare-version non-identity,
  unsupported platforms, and permission-denied refusal (never a live pass).
- Standard library only (Python >= 3.12); 100% offline, zero secrets/telemetry.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "software-requirements.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "software-requirements.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_software_requirements.py"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_STATUSES = frozenset({"valid", "refused", "unsupported", "inaccessible"})
UNIT_ONLY_KEYS = (
    "install_location",
    "observed_at",
    "source_record_id",
    "source_id",
    "raw_value",
)
ORDERED_REQUIRED_INSTALL_FIELDS = ("vendor", "product_name", "version", "platform")

FORBIDDEN_SECRET_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "device_id",
        "device_uuid",
        "serial_number",
        "mac_address",
        "ip_address",
        "user_email",
        "hostname",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


def _load_parent_contract() -> Any:
    """Load the parent T01 software-requirements module via importlib."""
    spec = importlib.util.spec_from_file_location(
        "e01_wp05_t01_software_requirements", PARENT_CONTRACT_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _walk_keys(obj: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            keys.append(str(key).lower())
            keys.extend(_walk_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def _is_nonempty_str(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def replay_software_case(case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically replay one software-requirements fixture case offline."""
    inp = case["input"]
    pre = inp["preconditions"]
    aliases: dict[str, str] = inp.get("aliases", {})
    products: list[dict[str, Any]] = inp.get("products", [])
    installs: list[dict[str, Any]] = inp.get("installs", [])

    platform = pre.get("platform")
    supported = pre.get("supported_platforms", [])
    if platform != "multi" and platform not in supported:
        return {
            "status": "unsupported",
            "failure_state": "unsupported_platform",
            "identities": [],
            "install_count": len(installs),
            "license_valid": True,
            "installs_valid": False,
            "error_codes": [f"unsupported_platform:{platform}"],
        }

    if pre.get("permission") == "denied":
        source_id = pre.get("source_id", "unknown_source")
        return {
            "status": "inaccessible",
            "failure_state": "permission_denied",
            "identities": [],
            "install_count": len(installs),
            "license_valid": True,
            "installs_valid": False,
            "error_codes": [f"permission_denied:{source_id}"],
        }

    error_codes: list[str] = []
    failure_state: str | None = None
    license_valid = True

    for product in products:
        if not PARENT.license_is_valid(product):
            license_valid = False
            error_codes.append(f"invalid_empty_license:{product.get('product_name')}")
            if failure_state is None:
                failure_state = "invalid_empty_license"
        if product.get("collection") == "software_catalog":
            for unit_key in UNIT_ONLY_KEYS:
                if unit_key in product:
                    error_codes.append(f"unit_record_in_software_catalog:{unit_key}")
                    if failure_state is None:
                        failure_state = "unit_record_in_software_catalog"

    installs_valid = bool(installs)
    valid_installs: list[dict[str, Any]] = []
    for install in installs:
        if not PARENT.install_evidence_is_valid(install):
            installs_valid = False
            for field in ORDERED_REQUIRED_INSTALL_FIELDS:
                if install.get(field) in (None, "") or (
                    isinstance(install.get(field), str) and not install[field].strip()
                ):
                    error_codes.append(f"missing_install_context:{field}")
            if failure_state is None:
                failure_state = "missing_install_context"
            continue

        if install.get("package_manager") is None and not _is_nonempty_str(
            install.get("install_location")
        ):
            installs_valid = False
            error_codes.append("portable_missing_install_location")
            if failure_state is None:
                failure_state = "portable_missing_install_location"
            continue

        valid_installs.append(install)

    grouped = PARENT.group_by_identity(valid_installs, aliases)
    identities = [list(identity) for identity in grouped.keys()]

    status = "refused" if error_codes else "valid"
    result: dict[str, Any] = {
        "status": status,
        "failure_state": failure_state,
        "identities": identities,
        "install_count": len(installs),
        "license_valid": license_valid,
        "installs_valid": installs_valid,
        "error_codes": error_codes,
    }

    if "editions" in case["expected"]:
        result["editions"] = [i["edition"] for i in valid_installs]
    if "install_locations" in case["expected"]:
        result["install_locations"] = [i["install_location"] for i in valid_installs]
    if "compute_participation_allowed" in case["expected"]:
        result["compute_participation_allowed"] = bool(pre.get("compute_opt_in", False))
    return result


# ----------------------------------------------------------------- structure


def test_fixture_preserves_t01_contract_and_adds_t02_metadata() -> None:
    """Preserves all T01 top-level keys while adding T02 metadata and cases."""
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "planning.e01.software-requirements.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    # Existing T01 keys remain intact for backwards compatibility
    assert set(fixture["aliases"]) >= {"python3", "libreoffice-impress", "libreoffice-writer"}
    assert len(fixture["products"]) == 3
    assert len(fixture["installs"]) == 6
    for product in fixture["products"]:
        assert PARENT.license_is_valid(product)
    for install in fixture["installs"]:
        assert PARENT.install_evidence_is_valid(install)

    cases = fixture["cases"]
    assert len(cases) >= 13
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in software-requirements.json"

    for case in cases:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert set(("case_id", "kind", "description", "input", "expected", "observed")) <= case.keys()
        pre = case["input"]["preconditions"]
        assert pre["live_network"] is False, case["case_id"]
        assert pre["synthetic_only"] is True, case["case_id"]
        assert pre["compute_opt_in"] is False, case["case_id"]
        assert case["expected"]["status"] in ALLOWED_STATUSES, case["case_id"]
        assert case["observed"]["status"] in ALLOWED_STATUSES, case["case_id"]
        assert case["observed"]["live_pass"] is False, case["case_id"]
        assert (
            case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass"
        ), case["case_id"]


def test_fixture_covers_positive_negative_and_boundary_kinds() -> None:
    """Positive, negative, and boundary acceptance cases are all represented."""
    cases = _load_fixture()["cases"]
    kinds = {c["kind"] for c in cases}
    assert kinds == ALLOWED_KINDS
    assert len([c for c in cases if c["kind"] == "positive"]) >= 4
    assert len([c for c in cases if c["kind"] == "negative"]) >= 5
    assert len([c for c in cases if c["kind"] == "boundary"]) >= 3


# --------------------------------------------------------------- case replay


def test_replay_all_cases_matches_expected_and_observed() -> None:
    """Replaying every case matches both expected and recorded observed blocks."""
    fixture = _load_fixture()
    for case in fixture["cases"]:
        case_id = case["case_id"]
        replayed = replay_software_case(case)
        expected = case["expected"]
        observed = case["observed"]

        for key in (
            "status",
            "failure_state",
            "identities",
            "install_count",
            "license_valid",
            "installs_valid",
            "error_codes",
        ):
            assert replayed[key] == expected[key], (case_id, key)
            assert replayed[key] == observed[key], (case_id, key)

        for optional_key in ("editions", "install_locations", "compute_participation_allowed"):
            if optional_key in expected:
                assert replayed[optional_key] == expected[optional_key], (case_id, optional_key)
                assert replayed[optional_key] == observed[optional_key], (case_id, optional_key)


# ------------------------------------------------------------ core invariants


def test_package_aliases_and_side_by_side_editions() -> None:
    """Aliases resolve to one product identity while preserving side-by-side editions/installs."""
    fixture = _load_fixture()

    alias_case = _case_by_id(fixture, "SW-001-PACKAGE-ALIASES-RESOLVE")
    replayed_alias = replay_software_case(alias_case)
    assert replayed_alias["status"] == "valid"
    assert replayed_alias["identities"] == [["python software foundation", "python"]]
    assert replayed_alias["install_count"] == 2

    editions_case = _case_by_id(fixture, "SW-002-SIDE-BY-SIDE-EDITIONS")
    replayed_editions = replay_software_case(editions_case)
    assert replayed_editions["status"] == "valid"
    assert replayed_editions["identities"] == [["the document foundation", "libreoffice"]]
    assert replayed_editions["editions"] == ["Community", "Enterprise"]

    norm_case = _case_by_id(fixture, "SW-012-ALIAS-CASE-WHITESPACE-BOUNDARY")
    replayed_norm = replay_software_case(norm_case)
    assert replayed_norm["status"] == "valid"
    assert replayed_norm["identities"] == [["python software foundation", "python"]]
    assert replayed_norm["install_count"] == 2


def test_portable_apps_and_two_installs_of_one_product() -> None:
    """Portable apps (null package_manager + install_location) and two installs coexist."""
    fixture = _load_fixture()

    portable_two = _case_by_id(fixture, "SW-003-PORTABLE-APPS-TWO-INSTALLS")
    replayed = replay_software_case(portable_two)
    assert replayed["status"] == "valid"
    assert replayed["identities"] == [["example corp", "sidecar"]]
    assert replayed["install_count"] == 2
    assert replayed["install_locations"] == ["C:\\tools\\sidecar", "D:\\portable\\sidecar"]

    same_ver_two = _case_by_id(fixture, "SW-013-SAME-VERSION-TWO-INSTALLS-BOUNDARY")
    replayed_same = replay_software_case(same_ver_two)
    assert replayed_same["status"] == "valid"
    assert replayed_same["identities"] == [["example corp", "sidecar"]]
    assert replayed_same["install_count"] == 2

    missing_loc = _case_by_id(fixture, "SW-007-PORTABLE-MISSING-LOCATION")
    replayed_missing = replay_software_case(missing_loc)
    assert replayed_missing["status"] == "refused"
    assert replayed_missing["failure_state"] == "portable_missing_install_location"


def test_version_tokens_never_global_identity_and_context_required() -> None:
    """Bare version tokens without vendor/product_name are refused and never merge products."""
    fixture = _load_fixture()

    bare_case = _case_by_id(fixture, "SW-005-BARE-VERSION-NOT-IDENTITY")
    replayed = replay_software_case(bare_case)
    assert replayed["status"] == "refused"
    assert replayed["failure_state"] == "missing_install_context"
    assert len(replayed["identities"]) == 2
    assert "missing_install_context:vendor" in replayed["error_codes"]
    assert "missing_install_context:product_name" in replayed["error_codes"]

    missing_ctx = _case_by_id(fixture, "SW-006-MISSING-VERSION-AND-PLATFORM")
    replayed_ctx = replay_software_case(missing_ctx)
    assert replayed_ctx["status"] == "refused"
    assert replayed_ctx["error_codes"] == [
        "missing_install_context:version",
        "missing_install_context:platform",
    ]


def test_license_unknown_boundary() -> None:
    """Null and 'unknown' licenses pass, while whitespace-only empty strings fail."""
    fixture = _load_fixture()
    case = _case_by_id(fixture, "SW-011-LICENSE-UNKNOWN-VS-EMPTY-BOUNDARY")
    products = case["input"]["products"]
    assert PARENT.license_is_valid(products[0]) is True
    assert PARENT.license_is_valid(products[1]) is True
    assert PARENT.license_is_valid(products[2]) is False

    replayed = replay_software_case(case)
    assert replayed["status"] == "refused"
    assert replayed["failure_state"] == "invalid_empty_license"
    assert replayed["license_valid"] is False


def test_unsupported_platform_and_permission_denied_never_absent_or_live_pass() -> None:
    """ST01 negative cases distinguish unsupported platform and permission denied."""
    fixture = _load_fixture()

    unsupported = _case_by_id(fixture, "SW-008-UNSUPPORTED-PLATFORM")
    rep_unsup = replay_software_case(unsupported)
    assert rep_unsup["status"] == "unsupported"
    assert rep_unsup["failure_state"] == "unsupported_platform"
    assert unsupported["observed"]["live_pass"] is False

    denied = _case_by_id(fixture, "SW-009-PERMISSION-DENIED")
    rep_denied = replay_software_case(denied)
    assert rep_denied["status"] == "inaccessible"
    assert rep_denied["failure_state"] == "permission_denied"
    assert rep_denied["status"] != "absent"
    assert denied["observed"]["live_pass"] is False


def test_three_collections_separation_lineage_and_compute_opt_in() -> None:
    """software_catalog excludes unit records, preserves lineage, and requires compute opt-in."""
    fixture = _load_fixture()

    clean_case = _case_by_id(fixture, "SW-004-THREE-COLLECTIONS-AND-OPT-IN")
    rep_clean = replay_software_case(clean_case)
    assert rep_clean["status"] == "valid"
    assert rep_clean["compute_participation_allowed"] is False
    install = clean_case["input"]["installs"][0]
    for lineage_key in ("source_id", "source_record_id", "observed_at", "raw_value"):
        assert install.get(lineage_key), lineage_key
    assert clean_case["input"]["products"][0]["unverified_fields"] == ["license"]
    assert install["unverified_fields"] == ["edition"]

    leak_case = _case_by_id(fixture, "SW-010-CATALOG-UNIT-RECORD-LEAK-REFUSED")
    rep_leak = replay_software_case(leak_case)
    assert rep_leak["status"] == "refused"
    assert rep_leak["failure_state"] == "unit_record_in_software_catalog"
    assert "unit_record_in_software_catalog:install_location" in rep_leak["error_codes"]


# --------------------------------------------------------------- hygiene / doc


def test_fixture_commits_no_secrets_or_telemetry_and_aligns_with_docs() -> None:
    """Zero credentials/telemetry in fixture and alignment with software-requirements docs."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "token:", "password"):
        assert marker not in raw, marker

    fixture = json.loads(raw)
    leaked = set(_walk_keys(fixture)) & FORBIDDEN_SECRET_AND_TELEMETRY_KEYS
    assert not leaked, f"forbidden secret/telemetry keys in fixture: {sorted(leaked)}"

    doc = DOC_PATH.read_text(encoding="utf-8").lower()
    for term in ("software_catalog", "user_data", "package aliases", "portable apps", "two installs"):
        assert term in doc, term

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8").lower()
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections, collection
