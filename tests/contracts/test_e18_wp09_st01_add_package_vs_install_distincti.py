"""Offline ST01 contract tests for package-vs-install distinction (UAD-E18-WP09-T01-ST01, #1373).

Verifies the parent T01 contract suite
(``tests/contracts/test_e18_wp09_verify_package_edition_version_i.py``) and
fixtures against the ST01 fixture and negative-control bundle at
``tests/fixtures/quality/e18-wp09-st01/add_package_vs_install_distincti.json``:
  - One canonical package SKU in ``software_catalog`` installed on two
    synthetic devices in ``user_data`` with distinct collection evidence
    produces exactly ONE canonical package identity, TWO distinct device
    installations, and ZERO inferred license entitlement.
  - Injects a frozen UTC clock (``2026-01-15T12:00:00Z``) with monotonic
    logical tick counters, fixed integer PRNG seed, canonical sorted JSON
    digests, and fail-closed mocked socket/process/sleep spies.
  - Enforces three-collection boundaries (``user_data``,
    ``hardware_catalog``, ``software_catalog``), preserved source payload
    lineage, explicit unverified fields, passive-only discovery invariants,
    QA F0 offline-synthetic policy alignment, and fail-closed negative
    controls.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
from typing import Any, Mapping

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e18_wp09_verify_package_edition_version_i.py"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "e18" / "software-matching" / "e18-wp09-software-identity-fixtures.json"
)
ST01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp09-st01" / "add_package_vs_install_distincti.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP09-T01-ST01.md"


def _load_parent_test_module() -> Any:
    """Load parent T01 contract module, registering sys.modules key before exec_module."""
    mod_name = "uad_e18_wp09_st01_parent_contracts"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_test_module()
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
FROZEN_CLOCK_BASE = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


@dataclass
class LogicalTickClock:
    """Deterministic frozen UTC clock driven strictly by logical tick increments."""

    base: datetime = FROZEN_CLOCK_BASE
    tick: int = 0
    step_seconds: int = 5

    def timestamp_at_tick(self, tick: int) -> str:
        assert tick >= self.tick, f"logical tick must be monotonic: {tick} < {self.tick}"
        self.tick = tick
        dt = self.base + timedelta(seconds=tick * self.step_seconds)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(payload: Any) -> str:
    """Serialize payload as canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Verify ST01 synthetic metadata, collection boundaries, and zero home-path leakage."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only must be true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials must be false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted must be false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only must be true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted must be false")

    boundaries = fixture.get("collection_boundaries") or {}
    if boundaries.get("unit_observations_schema") != "user_data":
        errors.append("unit_observations_schema must be 'user_data'")
    if boundaries.get("installations_schema") != "user_data":
        errors.append("installations_schema must be 'user_data'")
    if boundaries.get("hardware_catalog_accepts_unit_records") is not False:
        errors.append("hardware_catalog_accepts_unit_records must be false")
    if boundaries.get("software_catalog_accepts_unit_records") is not False:
        errors.append("software_catalog_accepts_unit_records must be false")
    if boundaries.get("unverified_fields_explicit") is not True:
        errors.append("unverified_fields_explicit must be true")

    serialized = _canonical_json(fixture)
    if PARENT.LOCAL_HOME_PATH_RE.search(serialized):
        errors.append("fixture contains local home path")
    return errors


def _validate_package_vs_install_distinction(control: Mapping[str, Any]) -> list[str]:
    """Validate package-vs-install invariants for a two-device control record."""
    errors: list[str] = []
    sku = control["canonical_package_sku"]
    installs = control["device_installations"]
    if len(installs) != 2:
        errors.append(f"expected exactly 2 device_installations, got {len(installs)}")
        return errors

    if len({inst["installation_id"] for inst in installs}) != 2:
        errors.append("installations must preserve 2 distinct installation_id values")
    if len({inst["envelope"]["device_id"] for inst in installs}) != 2:
        errors.append("installations must represent 2 distinct device_id values")
    if len({inst["envelope"]["observation_id"] for inst in installs}) != 2:
        errors.append("installations must preserve 2 distinct observation_id values")
    if len({inst["envelope"]["source_id"] for inst in installs}) != 2:
        errors.append("installations must carry 2 distinct source_id values")
    if len({inst["envelope"]["collector_version"] for inst in installs}) != 2:
        errors.append("installations must carry 2 distinct collector_version values")
    if len({inst["envelope"]["raw_value"]["source_table"] for inst in installs}) != 2:
        errors.append("installations must carry 2 distinct raw_value.source_table values")

    for idx, inst in enumerate(installs):
        if inst.get("collection_scope") != "user_data":
            errors.append(f"install[{idx}] collection_scope must be user_data")
        if inst.get("passive_only") is not True:
            errors.append(f"install[{idx}] passive_only must be true")
        if inst.get("compute_opt_in_granted") is not False:
            errors.append(f"install[{idx}] compute_opt_in_granted must be false")

    if sku.get("license_state") != "unconfirmed":
        errors.append("canonical_package_sku license_state must remain unconfirmed")
    return errors


def _build_catalog_dataset_for_sku(sku: Mapping[str, Any]) -> dict[str, Any]:
    """Build a minimal relational software_catalog dataset for one canonical package SKU."""
    return {
        "publishers": [
            {
                "id": sku["catalog_publisher_id"],
                "name": sku["publisher_id"],
                "evidence": [
                    {
                        "source": "synthetic:publisher-registry",
                        "observed_at": FROZEN_CLOCK_UTC,
                    }
                ],
            }
        ],
        "products": [
            {
                "id": sku["catalog_product_id"],
                "publisher_id": sku["catalog_publisher_id"],
                "name": sku["title"],
                "evidence": [
                    {
                        "source": "synthetic:publisher-catalog",
                        "observed_at": FROZEN_CLOCK_UTC,
                    }
                ],
            }
        ],
        "editions": [
            {
                "id": sku["edition_id"],
                "product_id": sku["catalog_product_id"],
                "name": sku["edition_name"],
                "evidence": [
                    {
                        "source": "synthetic:publisher-editions",
                        "observed_at": FROZEN_CLOCK_UTC,
                    }
                ],
            }
        ],
        "releases": [
            {
                "id": sku["release_id"],
                "product_id": sku["catalog_product_id"],
                "edition_id": sku["edition_id"],
                "version_raw": sku["version"],
                "version_scheme": sku["version_scheme"],
                "version_state": sku["version_state"],
                "effective_from": FROZEN_CLOCK_UTC,
                "evidence": [
                    {
                        "source": "synthetic:release-feed",
                        "observed_at": FROZEN_CLOCK_UTC,
                    }
                ],
            }
        ],
        "packages": [
            {
                "id": sku["canonical_purl"],
                "release_id": sku["release_id"],
                "os": sku["os"],
                "arch": sku["arch"],
                "evidence": [
                    {
                        "source": "synthetic:package-index",
                        "observed_at": FROZEN_CLOCK_UTC,
                    }
                ],
            }
        ],
        "license_claims": [copy.deepcopy(dict(sku["catalog_license_claim"]))],
    }


@pytest.fixture
def offline_spies(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any network socket, subprocess, or wall-clock sleep is invoked."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, parent alignment, and QA policy oracle
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_parent_alignment(offline_spies: list[str]) -> None:
    assert PARENT_TEST_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP09-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP09-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP09"
    assert ST01_FIXTURE["issue"] == 1373
    assert ST01_FIXTURE["parent_issue"] == 1351
    assert ST01_FIXTURE["epic_issue"] == 1330
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    # QA policy oracle alignment: F0 offline-synthetic only.
    evidence = ST01_FIXTURE["evidence_record"]
    assert evidence["tier"] == "F0"
    assert evidence["evidence_grade"] == "offline-synthetic"
    assert evidence["actual_environment"] == "offline"
    assert PARENT.POLICY_ORACLE.evaluate_policy_record(evidence, max_age_days=30) == []

    # Parent ST01 fixture aligns with our primary Debian positive control SKU & devices.
    parent_st01 = PARENT_FIXTURE["package_vs_install_st01"]
    primary_pos = ST01_FIXTURE["positive_controls"][0]
    assert primary_pos["parent_st01_aligned"] is True
    assert parent_st01["canonical_package_sku"]["canonical_purl"] == (
        primary_pos["canonical_package_sku"]["canonical_purl"]
    )
    assert [i["installation_id"] for i in parent_st01["device_installations"]] == [
        i["installation_id"] for i in primary_pos["device_installations"]
    ]

    # Zero local home paths in ST01 fixture or this test file.
    for path in (ST01_FIXTURE_PATH, Path(__file__)):
        assert not PARENT.LOCAL_HOME_PATH_RE.search(path.read_text(encoding="utf-8")), path.name

    assert offline_spies == []


# ---------------------------------------------------------------------------
# 2. Positive controls: 1 canonical package identity, 2 installs, 0 entitlement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_one_package_sku_two_devices_no_entitlement(
    control: Mapping[str, Any],
    offline_spies: list[str],
) -> None:
    assert _validate_package_vs_install_distinction(control) == []

    sku = control["canonical_package_sku"]
    installs = control["device_installations"]

    # 1. All raw PURL variants collapse to ONE canonical package_id in software_catalog.
    pkg_store = PARENT.SW_PKG_VALIDATOR.PackageIdentifierStore()
    observed_pkg_ids: list[str] = []
    observed_canonical_purls: list[str] = []
    for raw_purl in sku["raw_purl_variants"]:
        stored = pkg_store.apply(
            {
                "operation": "store_package",
                "target_collection": "software_catalog",
                "purl": raw_purl,
                "raw_version": sku["version"],
                "ecosystem_qualifier": sku["ecosystem"],
            }
        )
        assert stored["disposition"] == "accepted"
        pkg = stored["record"]["package"]
        observed_pkg_ids.append(pkg["package_id"])
        observed_canonical_purls.append(pkg["canonical_purl"])

    assert len(set(observed_pkg_ids)) == 1
    assert set(observed_canonical_purls) == {sku["canonical_purl"]}
    assert len(pkg_store.packages) == 1

    # Relational software_catalog dataset validates with 1 package and 0 leaks.
    dataset = _build_catalog_dataset_for_sku(sku)
    assert PARENT.SW_CATALOG_MODEL.validate(dataset) == []
    assert len(dataset["packages"]) == 1

    # 2. Independent licensing claim stays held (no inferred entitlement, even if public_access=True).
    lic_store = PARENT.SW_LICENSING.LicensingStore()
    lic_res = lic_store.apply(copy.deepcopy(dict(sku["license_claim"])))
    assert lic_res["disposition"] == "accepted"
    assert lic_res["claim"]["license_kind"] == sku["expected_license_kind"]
    assert lic_res["claim"]["redistribution_decision"]["decision"] == sku["expected_redistribution_decision"]
    assert lic_res["claim"]["concluded_review"] is None

    # 3. Validate frozen UTC clock + logical tick sequence and observation v1 envelope.
    clock = LogicalTickClock(
        base=FROZEN_CLOCK_BASE,
        tick=ST01_FIXTURE["logical_tick_start"],
        step_seconds=int(control["tick_step_seconds"]),
    )
    for inst in installs:
        env = inst["envelope"]
        assert env["observed_at"] == clock.timestamp_at_tick(int(inst["observed_tick"]))
        assert env["ingested_at"] == clock.timestamp_at_tick(int(inst["ingested_tick"]))
        assert env["normalized_value"]["license_entitlement_inferred"] is False
        assert "license_entitlement" in env["normalized_value"]["unverified_fields"]
        PARENT._assert_observation_envelope_conforms(env)

    # 4. Resolve both device installations via SoftwareIngestMatcher.
    matcher = PARENT._build_ingest_matcher(
        {
            "products": [
                {
                    "product_id": sku["product_id"],
                    "name": sku["title"],
                    "publisher_id": sku["publisher_id"],
                    "ecosystem": sku["ecosystem"],
                    "license_state": "unconfirmed",
                }
            ],
            "version_operations": [
                {
                    "operation": "register_version",
                    "target_collection": "software_catalog",
                    "version_id": sku["version_id"],
                    "product_id": sku["product_id"],
                    "raw_version": sku["version"],
                    "ecosystem": sku["ecosystem"],
                }
            ],
            "alias_operations": [],
        }
    )

    resolved: list[dict[str, Any]] = [
        matcher.match(copy.deepcopy(inst["catalog_query_input"])) for inst in installs
    ]

    # Assert ONE canonical package identity, TWO installations, ZERO inferred entitlement.
    assert len(pkg_store.packages) == 1
    assert len(resolved) == 2
    assert {r["product_id"] for r in resolved} == {sku["product_id"]}
    assert {r["version_id"] for r in resolved} == {sku["version_id"]}
    assert len({r["device_id"] for r in resolved}) == 2
    assert len({r["tenant_id"] for r in resolved}) == 2
    assert len({r["observation_id"] for r in resolved}) == 2
    assert len({r["unit_identifiers"]["installation_id"] for r in resolved}) == 2
    assert len({r["unit_identifiers"]["collection_evidence"] for r in resolved}) == 2
    assert all(r["license_state"] == "unconfirmed" for r in resolved)
    assert all(r["quality_state"] == "observed" for r in resolved)

    # Queries sent to software_catalog never leak unit/tenant/device/installation keys.
    assert len(matcher.queries) == 2
    assert all(PARENT.SW_INGEST_MATCHING.find_forbidden_keys(q) == [] for q in matcher.queries)
    assert offline_spies == []


def test_st01_seeded_prng_canonical_sorted_json_order_invariance(offline_spies: list[str]) -> None:
    """Observation arrival order & key permutation never alter canonical identity or outcomes."""
    rng = random.Random(ST01_FIXTURE["prng_seed"])
    control = ST01_FIXTURE["positive_controls"][0]
    sku = control["canonical_package_sku"]

    def _run_once(shuffled_purls: list[str], shuffled_installs: list[dict[str, Any]]) -> dict[str, Any]:
        pkg_store = PARENT.SW_PKG_VALIDATOR.PackageIdentifierStore()
        for purl in shuffled_purls:
            res = pkg_store.apply(
                {
                    "operation": "store_package",
                    "target_collection": "software_catalog",
                    "purl": purl,
                    "raw_version": sku["version"],
                    "ecosystem_qualifier": sku["ecosystem"],
                }
            )
            assert res["disposition"] == "accepted"

        matcher = PARENT._build_ingest_matcher(
            {
                "products": [
                    {
                        "product_id": sku["product_id"],
                        "name": sku["title"],
                        "publisher_id": sku["publisher_id"],
                        "ecosystem": sku["ecosystem"],
                        "license_state": "unconfirmed",
                    }
                ],
                "version_operations": [
                    {
                        "operation": "register_version",
                        "target_collection": "software_catalog",
                        "version_id": sku["version_id"],
                        "product_id": sku["product_id"],
                        "raw_version": sku["version"],
                        "ecosystem": sku["ecosystem"],
                    }
                ],
                "alias_operations": [],
            }
        )
        by_install = {}
        for inst in shuffled_installs:
            q = copy.deepcopy(inst["catalog_query_input"])
            res = matcher.match(q)
            by_install[res["unit_identifiers"]["installation_id"]] = res

        canonical_packages = {
            pid: {
                k: v
                for k, v in rec["package"].items()
                if k != "purl"  # raw purl preserves last-ingested lineage; canonical_purl & package_id are invariant
            }
            for pid, rec in pkg_store.packages.items()
        }
        return {
            "package_count": len(pkg_store.packages),
            "canonical_packages": canonical_packages,
            "installations": by_install,
        }

    purls_a = list(sku["raw_purl_variants"])
    installs_a = copy.deepcopy(control["device_installations"])
    digest_a = _canonical_sha256(_run_once(purls_a, installs_a))

    purls_b = list(reversed(sku["raw_purl_variants"]))
    installs_b = copy.deepcopy(control["device_installations"])
    rng.shuffle(installs_b)
    for inst in installs_b:
        keys = list(inst["catalog_query_input"].keys())
        rng.shuffle(keys)
        inst["catalog_query_input"] = {k: inst["catalog_query_input"][k] for k in keys}
    digest_b = _canonical_sha256(_run_once(purls_b, installs_b))

    assert digest_a == digest_b
    assert offline_spies == []


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls
# ---------------------------------------------------------------------------


def test_st01_negative_controls_fail_closed(offline_spies: list[str]) -> None:
    controls = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}
    assert len(controls) == 12
    pos = ST01_FIXTURE["positive_controls"][0]
    sku = pos["canonical_package_sku"]

    # 1. Collapsing two installations to the same installation_id fails validation.
    c1 = controls["neg-collapse-two-installs-same-installation-id"]
    collapsed_inst = copy.deepcopy(pos)
    collapsed_inst["device_installations"][1]["installation_id"] = (
        collapsed_inst["device_installations"][0]["installation_id"]
    )
    errs1 = _validate_package_vs_install_distinction(collapsed_inst)
    assert any(c1["expected_error_substring"] in e for e in errs1), errs1

    # 2. Collapsing two devices to the same device_id fails validation.
    c2 = controls["neg-collapse-two-devices-same-device-id"]
    collapsed_dev = copy.deepcopy(pos)
    collapsed_dev["device_installations"][1]["envelope"]["device_id"] = (
        collapsed_dev["device_installations"][0]["envelope"]["device_id"]
    )
    errs2 = _validate_package_vs_install_distinction(collapsed_dev)
    assert any(c2["expected_error_substring"] in e for e in errs2), errs2

    # 3. Identical collection evidence source_id fails distinction validation.
    c3 = controls["neg-identical-collection-evidence-sources"]
    same_src = copy.deepcopy(pos)
    same_src["device_installations"][1]["envelope"]["source_id"] = (
        same_src["device_installations"][0]["envelope"]["source_id"]
    )
    errs3 = _validate_package_vs_install_distinction(same_src)
    assert any(c3["expected_error_substring"] in e for e in errs3), errs3

    # 4. Approving redistribution without review is refused.
    c4 = controls["neg-set-decision-without-review-refused"]
    lic_store = PARENT.SW_LICENSING.LicensingStore()
    assert lic_store.apply(copy.deepcopy(sku["license_claim"]))["disposition"] == "accepted"
    no_review = lic_store.apply(
        {
            "operation": "set_decision",
            "license_claim_id": sku["license_claim"]["license_claim_id"],
            "decision": "approved",
            "reason": "synthetic inferred entitlement probe",
            "actor": "reviewer-synthetic",
            "at": FROZEN_CLOCK_UTC,
        }
    )
    assert no_review == {
        "disposition": c4["expected_disposition"],
        "reason": c4["expected_reason"],
    }

    # 5. Inferred license_rights claim in SoftwareEditionsStore never infers entitlement.
    c5 = controls["neg-inferred-license-rights-stays-unknown"]
    ed_store = PARENT.SW_EDITIONS.SoftwareEditionsStore()
    prod_id = ed_store.apply(
        {
            "operation": "register_product",
            "target_collection": "software_catalog",
            "publisher_id": sku["publisher_id"],
            "product_slug": sku["product_slug"],
            "title": sku["title"],
            "registered_at": FROZEN_CLOCK_UTC,
            "evidence": [
                {
                    "source_id": "synthetic:publisher-doc",
                    "source_type": "publisher_doc",
                    "recorded_at": FROZEN_CLOCK_UTC,
                }
            ],
        }
    )["record"]["product"]["product_id"]
    inferred_rel = ed_store.apply(
        {
            "operation": "qualify_release",
            "target_collection": "software_catalog",
            "product_id": prod_id,
            "version": sku["version"],
            "platform": "linux",
            "claims": [
                {
                    "claim_id": "c-st01-inferred-license",
                    "axis": "license_rights",
                    "value": "free",
                    "claim_origin": "inferred",
                    "source_id": "synthetic:device-install-count-heuristic",
                    "recorded_at": FROZEN_CLOCK_UTC,
                }
            ],
        }
    )
    assert inferred_rel["variant"]["qualifiers"]["license_rights"]["value"] == c5["expected_value"]
    assert inferred_rel["variant"]["qualifiers"]["license_rights"]["status"] == c5["expected_status"]

    # 6. Relational catalog model rejects 'resolved' license claim without valid SPDX expression.
    c6 = controls["neg-catalog-resolved-license-forbidden-without-spdx"]
    bad_lic_dataset = _build_catalog_dataset_for_sku(sku)
    bad_lic_dataset["license_claims"][0]["status"] = "resolved"
    errs6 = PARENT.SW_CATALOG_MODEL.validate(bad_lic_dataset)
    assert any(c6["expected_error_substring"] in e for e in errs6), errs6

    # 7. PackageIdentifierStore refuses unit/device/tenant/installation/serial keys.
    c7 = controls["neg-package-store-refuses-unit-identifiers"]
    pkg_store = PARENT.SW_PKG_VALIDATOR.PackageIdentifierStore()
    sample_inst = pos["device_installations"][0]
    forbidden_values = {
        "device_id": sample_inst["envelope"]["device_id"],
        "tenant_id": sample_inst["tenant_id"],
        "installation_id": sample_inst["installation_id"],
        "serial_number": "SYNTH-SERIAL-PLACEHOLDER",
    }
    for bad_key in c7["forbidden_keys"]:
        refused = pkg_store.apply(
            {
                "operation": "store_package",
                "target_collection": "software_catalog",
                "purl": sku["canonical_purl"],
                "raw_version": sku["version"],
                "ecosystem_qualifier": sku["ecosystem"],
                bad_key: forbidden_values[bad_key],
            }
        )
        assert refused["disposition"] == c7["expected_disposition"]
        assert refused["reason"] == c7["expected_reason"]
        assert bad_key in refused["forbidden_fields"]

    # 8. PackageIdentifierStore refuses user_data as target_collection.
    c8 = controls["neg-package-store-refuses-user-data-collection"]
    wrong_col = pkg_store.apply(
        {
            "operation": "store_package",
            "target_collection": c8["target_collection"],
            "purl": sku["canonical_purl"],
            "raw_version": sku["version"],
            "ecosystem_qualifier": sku["ecosystem"],
        }
    )
    assert wrong_col == {
        "disposition": c8["expected_disposition"],
        "reason": c8["expected_reason"],
    }

    # 9. Relational software_catalog model rejects unit/device leaks.
    c9 = controls["neg-catalog-model-detects-device-leak"]
    leaked_dataset = _build_catalog_dataset_for_sku(sku)
    leaked_dataset["packages"][0]["device_id"] = sample_inst["envelope"]["device_id"]
    errs9 = PARENT.SW_CATALOG_MODEL.validate(leaked_dataset)
    assert any(c9["expected_error_substring"] in e for e in errs9), errs9

    # 10. Relational software_catalog model rejects non-canonical PURL.
    c10 = controls["neg-catalog-model-refuses-non-canonical-purl"]
    non_canon_dataset = _build_catalog_dataset_for_sku(sku)
    non_canon_dataset["packages"][0]["id"] = sku["raw_purl_variants"][0]
    non_canon_dataset["license_claims"][0]["subject_id"] = sku["raw_purl_variants"][0]
    errs10 = PARENT.SW_CATALOG_MODEL.validate(non_canon_dataset)
    assert any(c10["expected_error_substring"] in e for e in errs10), errs10

    # 11. SoftwareIngestMatcher refuses observations missing required provenance fields.
    c11 = controls["neg-ingest-observation-missing-provenance-refused"]
    matcher = PARENT._build_ingest_matcher(
        {
            "products": [
                {
                    "product_id": sku["product_id"],
                    "name": sku["title"],
                    "publisher_id": sku["publisher_id"],
                    "ecosystem": sku["ecosystem"],
                    "license_state": "unconfirmed",
                }
            ],
            "version_operations": [],
            "alias_operations": [],
        }
    )
    for missing_field in c11["missing_fields"]:
        bad_obs = copy.deepcopy(sample_inst["catalog_query_input"])
        bad_obs.pop(missing_field)
        with pytest.raises(PARENT.SW_INGEST_MATCHING.ObservationRefused):
            matcher.match(bad_obs)

    # 12. Policy oracle rejects unsupported_capability=True marked as pass.
    c12 = controls["neg-unsupported-capability-marked-pass-rejected"]
    bad_policy = {
        **ST01_FIXTURE["evidence_record"],
        "id": "E18-WP09-ST01-UNSUPPORTED-PROBE",
        "unsupported_capability": True,
        "status": "pass",
    }
    assert c12["expected_error"] in PARENT.POLICY_ORACLE.evaluate_policy_record(bad_policy)
    assert offline_spies == []


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["hygiene_negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["hygiene_negative_controls"]],
)
def test_st01_hygiene_negative_controls_fail_closed(control: Mapping[str, Any]) -> None:
    mutated = copy.deepcopy(ST01_FIXTURE)
    parts = control["field"].split(".")
    target: Any = mutated
    for part in parts[:-1]:
        target = target[int(part)] if part.isdigit() else target[part]
    last = parts[-1]
    bad_value = (
        "/".join(control["bad_value_parts"])
        if "bad_value_parts" in control
        else control["bad_value"]
    )
    target[int(last) if last.isdigit() else last] = bad_value

    errors = _verify_st01_hygiene(mutated)
    assert any(control["expected_error_substring"] in err for err in errors), errors
