"""Offline tests for hardware catalog deduplication contract (UAD-E08-WP24-T01, #602).

Standard library only; Python 3.12+. Imported by dotted package name with
PYTHONPATH=packages.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from uad_hardware_catalog_deduplication import (
    ALGORITHM_REVISION,
    COLLECTION,
    CONTRACT_VERSION,
    HardwareCatalogDeduplicator,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_hardware_catalog_deduplication").is_dir()

FIXTURE_PATH = (
    REPO_ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "hardware-catalog"
    / "catalog-deduplication.json"
)


def _product(
    product_id: str,
    name: str = "Synthetic Product",
    manufacturer_id: str = "mfg-synth-1",
    identifiers: list[dict] | None = None,
    revision: dict | None = None,
    specs: list[dict] | None = None,
    license_state: str = "synthetic",
) -> dict:
    payload: dict = {
        "product_id": product_id,
        "name": name,
        "manufacturer_id": manufacturer_id,
        "license_state": license_state,
    }
    if identifiers is not None:
        payload["identifiers"] = identifiers
    if revision is not None:
        payload["revision"] = revision
    if specs is not None:
        payload["specs"] = specs
    return {
        "operation": "register_product",
        "target_collection": COLLECTION,
        "product": payload,
    }


def _evidence(kind: str = "equivalent_identifier", license_state: str = "synthetic") -> dict:
    return {
        "kind": kind,
        "source_id": "synthetic:dedup-test",
        "recorded_at": "2026-02-15T00:00:00Z",
        "license_state": license_state,
        "verification_state": "verified",
    }


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert CONTRACT_VERSION == "1.0.0"

    for case in fixture["cases"]:
        case_id = case["name"]
        dedup = HardwareCatalogDeduplicator()
        for idx, op in enumerate(case["ops"]):
            result = dedup.apply(op)
            expect = case["expects"][idx]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{idx}]"
            assert result["reason"] == expect["reason"], f"{case_id} op[{idx}]"
            for key in (
                "merge_id",
                "status",
                "canonical_id",
                "impacted_references",
                "original_product_id",
                "original_target_id",
                "redirect_chain",
                "preserved",
                "candidates",
                "restored_product_id",
                "preserved_references",
            ):
                if key in expect:
                    assert result.get(key) == expect[key], f"{case_id} op[{idx}] key={key}"
            if "trace_status" in expect:
                assert result["trace"]["status"] == expect["trace_status"], f"{case_id} op[{idx}]"


def test_equivalent_duplicates_stage_accept_and_trace_without_losing_observations() -> None:
    dedup = HardwareCatalogDeduplicator()
    assert dedup.apply(_product(
        "prod-synth-eq-1",
        name="Synth Accelerator One",
        identifiers=[{"type": "pci", "vendor_id": "10de", "device_id": "2805", "subsystem_vendor": "1458", "subsystem_device": "4109"}],
        revision={"label": "A1", "status": "confirmed", "scope": "silicon"},
        specs=[{"name": "memory_gb", "value": 16, "unit": "GB", "verification_state": "unverified"}],
    ))["disposition"] == "accepted"
    assert dedup.apply(_product(
        "prod-synth-eq-2",
        name="Synthetic Accelerator One",
        identifiers=[{"type": "pci", "vendor_id": "10de", "device_id": "2805", "subsystem_vendor": "1458", "subsystem_device": "4109"}],
        revision={"label": "A1", "status": "confirmed", "scope": "silicon"},
    ))["disposition"] == "accepted"

    assert dedup.apply({
        "operation": "register_alias",
        "target_collection": COLLECTION,
        "alias": {
            "alias_id": "alias-synth-eq",
            "raw_form": "Legacy Accelerator One",
            "target_id": "prod-synth-eq-1",
            "source_id": "synthetic:alias-registry",
            "recorded_at": "2026-02-15T00:00:00Z",
        },
    })["disposition"] == "accepted"
    assert dedup.apply({
        "operation": "register_reference",
        "target_collection": COLLECTION,
        "reference": {
            "reference_id": "ref-synth-obs-1",
            "product_id": "prod-synth-eq-1",
            "reference_kind": "historical_observation_summary",
            "source_id": "synthetic:obs-log",
            "recorded_at": "2026-02-15T00:01:00Z",
        },
    })["disposition"] == "accepted"

    staged = dedup.apply({
        "operation": "stage_merge",
        "target_collection": COLLECTION,
        "source_id": "prod-synth-eq-1",
        "target_id": "prod-synth-eq-2",
        "evidence": _evidence("equivalent_identifier"),
    })
    assert staged["disposition"] == "accepted"
    assert staged["status"] == "staged"
    assert dedup.canonical("prod-synth-eq-1") == "prod-synth-eq-1"  # staged never auto-applies

    accepted = dedup.apply({
        "operation": "accept_merge",
        "target_collection": COLLECTION,
        "merge_id": staged["merge_id"],
        "approved_by": "synthetic-curator",
        "approved_at": "2026-02-15T00:05:00Z",
    })
    assert accepted["disposition"] == "accepted"
    assert accepted["canonical_id"] == "prod-synth-eq-2"
    assert accepted["impacted_references"] == ["ref-synth-obs-1"]

    # Source product record, specs, provenance, and historical reference remain intact.
    assert "prod-synth-eq-1" in dedup.products
    assert dedup.products["prod-synth-eq-1"]["status"] == "merged"
    assert dedup.products["prod-synth-eq-1"]["specs"][0]["verification_state"] == "unverified"

    ref_lookup = dedup.apply({
        "operation": "resolve_reference",
        "target_collection": COLLECTION,
        "reference_id": "ref-synth-obs-1",
    })
    assert ref_lookup["original_product_id"] == "prod-synth-eq-1"
    assert ref_lookup["canonical_id"] == "prod-synth-eq-2"
    assert ref_lookup["preserved"] is True

    trace = dedup.apply({
        "operation": "trace_merge",
        "target_collection": COLLECTION,
        "merge_id": staged["merge_id"],
    })
    assert trace["trace"]["algorithm_revision"] == ALGORITHM_REVISION
    assert trace["trace"]["impacted_references"] == ["ref-synth-obs-1"]
    assert trace["trace"]["retained_source"]["product_id"] == "prod-synth-eq-1"


def test_ties_and_differing_revisions_prevent_auto_merge() -> None:
    dedup = HardwareCatalogDeduplicator()
    shared_pci = [{"type": "pci", "vendor_id": "10de", "device_id": "2805"}]
    for pid in ("prod-tie-src", "prod-tie-a", "prod-tie-b"):
        dedup.apply(_product(
            pid,
            identifiers=shared_pci,
            revision={"label": "A0", "status": "confirmed", "scope": "silicon"},
        ))

    tie_res = dedup.apply({
        "operation": "auto_merge",
        "target_collection": COLLECTION,
        "source_id": "prod-tie-src",
        "target_id": "prod-tie-a",
        "approved_at": "2026-02-15T01:00:00Z",
        "evidence": _evidence(),
    })
    assert tie_res["disposition"] == "refused"
    assert tie_res["reason"] == "tied_candidates"
    assert tie_res["candidates"] == ["prod-tie-a", "prod-tie-b"]

    # Explicit candidate_ids tie also prevents stage_merge and auto_merge.
    explicit_tie = dedup.apply({
        "operation": "stage_merge",
        "target_collection": COLLECTION,
        "source_id": "prod-tie-src",
        "candidate_ids": ["prod-tie-a", "prod-tie-b"],
        "evidence": _evidence(),
    })
    assert explicit_tie["disposition"] == "refused"
    assert explicit_tie["reason"] == "tied_candidates"

    # Differing revision label, scope, and unconfirmed revision all prevent auto-merge.
    rev_dedup = HardwareCatalogDeduplicator()
    usb_ident = [{"type": "usb", "vendor_id": "4321", "product_id": "dcba"}]
    rev_dedup.apply(_product("rev-a0", identifiers=usb_ident, revision={"label": "A0", "status": "confirmed", "scope": "silicon"}))
    rev_dedup.apply(_product("rev-b0", identifiers=usb_ident, revision={"label": "B0", "status": "confirmed", "scope": "silicon"}))
    rev_dedup.apply(_product("rev-board", identifiers=usb_ident, revision={"label": "A0", "status": "confirmed", "scope": "board"}))
    rev_dedup.apply(_product("rev-unconf", identifiers=usb_ident, revision={"label": "A0", "status": "unconfirmed", "scope": "silicon"}))
    rev_dedup.apply(_product("rev-unconf-2", identifiers=usb_ident, revision={"label": "A0", "status": "unconfirmed", "scope": "silicon"}))

    for src, tgt in (("rev-a0", "rev-b0"), ("rev-a0", "rev-board"), ("rev-a0", "rev-unconf"), ("rev-unconf", "rev-unconf-2")):
        res = rev_dedup.apply({
            "operation": "auto_merge",
            "target_collection": COLLECTION,
            "source_id": src,
            "target_id": tgt,
            "approved_at": "2026-02-15T01:00:00Z",
            "evidence": _evidence(),
        })
        assert res["disposition"] == "refused", f"{src}->{tgt}"
        assert res["reason"] == "differing_revision_claims", f"{src}->{tgt}"


def test_conflicting_identifiers_refused_including_partial_overlap() -> None:
    dedup = HardwareCatalogDeduplicator()
    dedup.apply(_product(
        "prod-conf-1",
        identifiers=[
            {"type": "pci", "vendor_id": "10de", "device_id": "2805", "subsystem_vendor": "1458", "subsystem_device": "4109"},
            {"type": "usb", "vendor_id": "1234", "product_id": "aaaa"},
        ],
    ))
    dedup.apply(_product(
        "prod-conf-2",
        identifiers=[
            {"type": "pci", "vendor_id": "10de", "device_id": "2805", "subsystem_vendor": "1458", "subsystem_device": "4109"},
            {"type": "usb", "vendor_id": "1234", "product_id": "bbbb"},
        ],
    ))
    res = dedup.apply({
        "operation": "stage_merge",
        "target_collection": COLLECTION,
        "source_id": "prod-conf-1",
        "target_id": "prod-conf-2",
        "evidence": _evidence(),
    })
    assert res["disposition"] == "refused"
    assert res["reason"] == "conflicting_identifiers"


def test_cyclic_redirects_and_staged_rollback_with_historical_references() -> None:
    dedup = HardwareCatalogDeduplicator()
    for pid in ("cyc-a", "cyc-b", "cyc-c"):
        dedup.apply(_product(pid))

    # Self-redirect refused.
    assert dedup.apply({
        "operation": "apply_redirect",
        "target_collection": COLLECTION,
        "source_id": "cyc-a",
        "target_id": "cyc-a",
    })["reason"] == "invalid_redirect_shape"

    assert dedup.apply({"operation": "apply_redirect", "target_collection": COLLECTION, "source_id": "cyc-a", "target_id": "cyc-b"})["disposition"] == "accepted"
    assert dedup.apply({"operation": "apply_redirect", "target_collection": COLLECTION, "source_id": "cyc-b", "target_id": "cyc-c"})["disposition"] == "accepted"
    cycle = dedup.apply({"operation": "apply_redirect", "target_collection": COLLECTION, "source_id": "cyc-c", "target_id": "cyc-a"})
    assert cycle["disposition"] == "refused"
    assert cycle["reason"] == "redirect_cycle"

    # Rollback of a staged (not yet accepted) merge preserves everything and leaves no redirect.
    dedup2 = HardwareCatalogDeduplicator()
    usb = [{"type": "usb", "vendor_id": "9999", "product_id": "1111"}]
    dedup2.apply(_product("rb-src", identifiers=usb))
    dedup2.apply(_product("rb-tgt", identifiers=usb))
    dedup2.apply({
        "operation": "register_reference",
        "target_collection": COLLECTION,
        "reference": {
            "reference_id": "ref-rb-staged",
            "product_id": "rb-src",
            "reference_kind": "catalog_link",
            "source_id": "synthetic:ref",
            "recorded_at": "2026-02-15T02:00:00Z",
        },
    })
    staged = dedup2.apply({
        "operation": "stage_merge",
        "target_collection": COLLECTION,
        "source_id": "rb-src",
        "target_id": "rb-tgt",
        "evidence": _evidence(),
    })
    rolled = dedup2.apply({
        "operation": "rollback_merge",
        "target_collection": COLLECTION,
        "merge_id": staged["merge_id"],
        "rolled_back_by": "synthetic-curator",
        "rolled_back_at": "2026-02-15T02:10:00Z",
        "reason": "proposal_withdrawn",
    })
    assert rolled["disposition"] == "accepted"
    assert rolled["restored_product_id"] == "rb-src"
    assert rolled["preserved_references"] == ["ref-rb-staged"]
    assert dedup2.apply({
        "operation": "accept_merge",
        "target_collection": COLLECTION,
        "merge_id": staged["merge_id"],
        "approved_by": "synthetic-curator",
        "approved_at": "2026-02-15T02:15:00Z",
    })["reason"] == "invalid_merge_state"


def test_forbidden_keys_source_bytes_and_read_only_lookups() -> None:
    dedup = HardwareCatalogDeduplicator()
    dedup.apply(_product("ro-1", identifiers=[{"type": "pci", "vendor_id": "10de", "device_id": "2805"}]))

    # Structural 4-hex PCI device_id is permitted, while non-PCI device_id and serials are refused.
    for key, val in (
        ("serial_number", "SYNTH-TEST-SN-1"),
        ("unit_serial", "SYNTH-TEST-UNIT-1"),
        ("device_uuid", "11111111-1111-4111-8111-111111111111"),
        ("tenant_id", "tenant-test-001"),
        ("observation_id", "obs-test-001"),
        ("device_id", "non-pci-device-id"),
    ):
        res = dedup.apply({
            "operation": "register_product",
            "target_collection": COLLECTION,
            "product": {
                "product_id": "bad-prod",
                "name": "Bad",
                "manufacturer_id": "mfg-synth",
                key: val,
            },
        })
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key
        assert key in res["forbidden_fields"], key

    for sb_key in ("raw_source_bytes", "source_bytes", "unapproved_source_bytes"):
        res = dedup.apply({
            "operation": "register_product",
            "target_collection": COLLECTION,
            "product": {
                "product_id": "bytes-prod",
                "name": "Bytes",
                "manufacturer_id": "mfg-synth",
                sb_key: "synthetic-bytes",
            },
        })
        assert res["disposition"] == "refused", sb_key
        assert res["reason"] == "unapproved_source_bytes", sb_key

    snapshot_products = copy.deepcopy(dedup.products)
    snapshot_redirects = copy.deepcopy(dedup.redirects)
    lookup = dedup.apply({"operation": "resolve_reference", "target_collection": COLLECTION, "product_id": "ro-1"})
    assert lookup["disposition"] == "accepted"
    assert lookup["canonical_id"] == "ro-1"
    assert dedup.products == snapshot_products
    assert dedup.redirects == snapshot_redirects


def test_deterministic_replay_produces_identical_outputs() -> None:
    ops = [
        _product("det-1", identifiers=[{"type": "usb", "vendor_id": "aaaa", "product_id": "0001"}]),
        _product("det-2", identifiers=[{"type": "usb", "vendor_id": "aaaa", "product_id": "0001"}]),
        {
            "operation": "register_reference",
            "target_collection": COLLECTION,
            "reference": {
                "reference_id": "ref-det-1",
                "product_id": "det-1",
                "reference_kind": "catalog_link",
                "source_id": "synthetic:det",
                "recorded_at": "2026-02-15T03:00:00Z",
            },
        },
        {
            "operation": "auto_merge",
            "target_collection": COLLECTION,
            "source_id": "det-1",
            "target_id": "det-2",
            "approved_at": "2026-02-15T03:01:00Z",
            "evidence": _evidence(),
        },
        {"operation": "trace_merge", "target_collection": COLLECTION, "merge_id": "merge-1"},
    ]

    run_a = [HardwareCatalogDeduplicator()]
    out_a = [run_a[0].apply(op) for op in ops]
    run_b = [HardwareCatalogDeduplicator()]
    out_b = [run_b[0].apply(op) for op in ops]
    assert out_a == out_b
