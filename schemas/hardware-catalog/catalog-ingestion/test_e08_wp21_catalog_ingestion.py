"""Offline tests for UAD Hardware Catalog Ingestion contract (UAD-E08-WP21-T01, #599).

Validates schema.v1.json, replays tests/fixtures/uad/hardware-catalog/catalog-ingestion.json,
verifies doc/fixture parity, and tests valid, changed, malformed, and unknown-license
synthetic feeds plus duplicated snapshot replay, deterministic product history,
field-level snapshot provenance, licensing/source-byte guards, and zero unit identifiers.

Standard library only (Python 3.12+); 100% offline; zero real device/unit data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp21_catalog_ingestion.py"
_SPEC = importlib.util.spec_from_file_location("e08_wp21_catalog_ingestion", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

HardwareCatalogIngestionStore = _MOD.HardwareCatalogIngestionStore
compute_snapshot_checksum = _MOD.compute_snapshot_checksum
find_forbidden_keys = _MOD.find_forbidden_keys
APPROVED_LICENSE_STATES = _MOD.APPROVED_LICENSE_STATES
ALL_LICENSE_STATES = _MOD.ALL_LICENSE_STATES
ALL_REDISTRIBUTION_STATUSES = _MOD.ALL_REDISTRIBUTION_STATUSES
VALID_CATEGORIES = _MOD.VALID_CATEGORIES
VALID_VERIFICATION_STATES = _MOD.VALID_VERIFICATION_STATES

SCHEMA_PATH = HERE / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-ingestion.json"
)
SPEC_DOC_PATH = (
    REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "catalog-ingestion.md"
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _assert_stage_conforms(stage: dict[str, Any], schema: dict[str, Any]) -> None:
    stage_schema = schema["$defs"]["stage_record"]
    assert set(stage.keys()) == set(stage_schema["required"])
    assert stage["status"] in stage_schema["properties"]["status"]["enum"]
    assert isinstance(stage["eligible"], bool)
    assert stage["published"] is False
    assert stage["source_bytes_published"] is False
    assert isinstance(stage["promoted"], bool)
    assert set(stage["retrieval"].keys()) == set(schema["$defs"]["retrieval_pin"]["required"])
    assert set(stage["attribution"].keys()) == set(schema["$defs"]["attribution"]["required"])
    assert set(stage["redistribution"].keys()) == set(
        schema["$defs"]["redistribution_policy"]["required"]
    )


def _assert_product_conforms(product: dict[str, Any], schema: dict[str, Any]) -> None:
    prod_schema = schema["$defs"]["product_record"]
    defs = schema["$defs"]
    assert set(product.keys()) == set(prod_schema["required"])
    assert product["contract_version"] == "1.0.0"
    assert product["collection"] == "hardware_catalog"
    assert UUID_RE.fullmatch(product["product_uuid"])
    assert product["category"] in defs["category"]["enum"]
    assert product["published"] is True
    assert product["source_bytes_published"] is False
    assert len(product["revisions"]) >= 1
    for rev in product["revisions"]:
        assert set(rev.keys()) == set(defs["revision_entry"]["required"])
        assert rev["revision_status"] in defs["revision_entry"]["properties"]["revision_status"]["enum"]
    for spec in product["specs"]:
        assert set(spec.keys()) == set(defs["spec_entry"]["required"])
        assert spec["verification_state"] in defs["verification_state"]["enum"]
    assert len(product["field_provenance"]) >= 1
    fp_req = set(defs["field_provenance_entry"]["required"])
    for fp_key, entry in product["field_provenance"].items():
        assert set(entry.keys()) == fp_req, fp_key
        assert HEX64_RE.fullmatch(entry["checksum"])
        assert entry["mapping_version"] == "1.0.0"
        assert entry["redistribution_status"] in ("cleared", "synthetic")
        assert entry["license_state"] in defs["approved_license_state"]["enum"]
        assert entry["verification_state"] in defs["verification_state"]["enum"]
    assert len(product["product_history"]) >= 1
    hist_req = set(defs["history_entry"]["required"])
    for hist in product["product_history"]:
        assert set(hist.keys()) == hist_req
        assert hist["event_type"] in ("initial_import", "snapshot_update")
        assert HEX64_RE.fullmatch(hist["checksum"])


def _make_row(
    *,
    row_id: str,
    snapshot_id: str,
    product_id: str,
    display_name: str,
    category: str = "cpu",
    revision_label: str | None = "A0",
    revision_status: str = "evidenced",
    redistribution_status: str = "synthetic",
    license_state: str = "rights_cleared_synthetic",
    terms: str | None = None,
    claim_origin: str = "submitted",
    mapping_version: str = "1.0.0",
    specs: list[dict[str, Any]] | None = None,
    identifiers: list[dict[str, Any]] | None = None,
    checksum_override: str | None = None,
) -> dict[str, Any]:
    revision = {
        "revision_id": (
            f"uad-hw-rev:{product_id.split(':')[-1]}/{revision_label.lower()}"
            if revision_status == "evidenced" and revision_label
            else f"uad-hw-rev:{product_id.split(':')[-1]}/unresolved"
        ),
        "revision_label": revision_label if revision_status == "evidenced" else None,
        "revision_status": revision_status,
    }
    snapshot = {
        "product_id": product_id,
        "manufacturer_id": "mfr-synth-test",
        "model_slug": product_id.split(":")[-1],
        "display_name": display_name,
        "category": category,
        "revision": revision,
        "identifiers": identifiers or [],
        "specs": specs or [],
    }
    return {
        "row_id": row_id,
        "snapshot_id": snapshot_id,
        "mapping_version": mapping_version,
        "checksum": checksum_override if checksum_override is not None else compute_snapshot_checksum(snapshot),
        "retrieval": {
            "source_url": f"https://catalog.synthetic.invalid/feeds/{snapshot_id}.json",
            "pinned_ref": f"git:synthetic-pin-{snapshot_id}",
            "retrieved_at": "2026-02-01T00:00:00Z",
            "retrieval_method": "pinned_mirror",
        },
        "attribution": {
            "source_id": "src-synth-test",
            "issuer_id": "issuer:synthetic-test",
            "claim_origin": claim_origin,
            "attributed_by": "synthetic-curator",
        },
        "redistribution": {
            "redistribution_status": redistribution_status,
            "license_state": license_state,
            "spdx_license": "Synthetic-Test" if redistribution_status == "synthetic" else "MIT",
            "terms": terms,
        },
        "snapshot": snapshot,
    }


def test_schema_contract_structure() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    defs = schema["$defs"]
    assert set(defs["redistribution_status"]["enum"]) == set(ALL_REDISTRIBUTION_STATUSES)
    assert set(defs["license_state"]["enum"]) == set(ALL_LICENSE_STATES)
    assert set(defs["approved_license_state"]["enum"]) == set(APPROVED_LICENSE_STATES)
    assert set(defs["category"]["enum"]) == set(VALID_CATEGORIES)
    assert set(defs["verification_state"]["enum"]) == set(VALID_VERIFICATION_STATES)
    assert defs["stage_record"]["properties"]["source_bytes_published"]["const"] is False
    assert defs["stage_record"]["properties"]["published"]["const"] is False
    assert defs["product_record"]["properties"]["source_bytes_published"]["const"] is False


def test_spec_doc_covers_all_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    doc_text = SPEC_DOC_PATH.read_text(encoding="utf-8")
    for case in fixture["cases"]:
        assert case["case_id"] in doc_text, f"{case['case_id']} missing from spec doc"


def test_e08_wp21_catalog_ingestion_fixture_cases() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = HardwareCatalogIngestionStore()

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]

        if "input" in case:
            res = store.apply(copy.deepcopy(case["input"]))
            assert res["disposition"] == expected["disposition"], case_id
            assert res["reason"] == expected["reason"], case_id

            if "source_bytes_published" in expected:
                assert res.get("source_bytes_published") is expected["source_bytes_published"], case_id
            if "summary" in expected:
                assert res["summary"] == expected["summary"], case_id
            if "row_statuses" in expected:
                assert [r["status"] for r in res["row_results"]] == expected["row_statuses"], case_id
            if "quarantine_reasons" in expected:
                assert [r["quarantine_reasons"] for r in res["row_results"]] == expected["quarantine_reasons"], case_id
            if "promoted_count" in expected:
                assert len(res["promoted"]) == expected["promoted_count"], case_id
            if "refusal_count" in expected:
                assert len(res["refusals"]) == expected["refusal_count"], case_id
            if "refusal_reasons" in expected:
                assert [r["reason"] for r in res["refusals"]] == expected["refusal_reasons"], case_id
            if "forbidden_fields" in expected:
                assert res["forbidden_fields"] == expected["forbidden_fields"], case_id
            if "products_check" in expected:
                for pcheck in expected["products_check"]:
                    prod = store.products[pcheck["product_id"]]
                    _assert_product_conforms(prod, schema)
                    assert len(prod["product_history"]) == pcheck["history_length"], case_id
                    assert prod["snapshot_lineage"] == pcheck["snapshot_lineage"], case_id
                    if "unverified_spec" in pcheck:
                        spec = next(s for s in prod["specs"] if s["spec_name"] == pcheck["unverified_spec"])
                        assert spec["verification_state"] == "unverified", case_id
                    if pcheck.get("unresolved_revision"):
                        assert prod["revisions"][0]["revision_status"] == "unresolved", case_id
                        assert prod["revisions"][0]["revision_label"] is None, case_id
                    if "unknown_spec" in pcheck:
                        spec = next(s for s in prod["specs"] if s["spec_name"] == pcheck["unknown_spec"])
                        assert spec["verification_state"] == "unknown", case_id
                        assert spec["value"] is None, case_id
            if "product_history_lengths" in expected:
                for pid, hist_len in expected["product_history_lengths"].items():
                    assert len(store.products[pid]["product_history"]) == hist_len, case_id
            if "absent_products" in expected:
                for pid in expected["absent_products"]:
                    assert pid not in store.products, case_id
            if "preserved_display_name" in expected:
                info = expected["preserved_display_name"]
                assert store.products[info["product_id"]]["display_name"] == info["display_name"], case_id
        else:
            results = [store.apply(copy.deepcopy(op)) for op in case["input_sequence"]]
            last = results[-1]
            if "stage_status" in expected:
                assert results[0]["row_results"][0]["status"] == expected["stage_status"], case_id
            if "promoted_count" in expected:
                assert len(results[1]["promoted"]) == expected["promoted_count"], case_id
            if "product_id" in expected:
                prod = store.products[expected["product_id"]]
                _assert_product_conforms(prod, schema)
                assert len(prod["product_history"]) == expected["history_length"], case_id
                assert [r["revision_label"] for r in prod["revisions"]] == expected["revision_labels"], case_id
                assert prod["snapshot_lineage"] == expected["snapshot_lineage"], case_id
                for fp_key, snap_id in expected["field_snapshot_checks"].items():
                    assert prod["field_provenance"][fp_key]["snapshot_id"] == snap_id, case_id
            if "verification" in expected:
                assert last["disposition"] == expected["disposition"], case_id
                assert last["reason"] == expected["reason"], case_id
                for k, v in expected["verification"].items():
                    assert last["verification"][k] == v, f"{case_id}: {k}"

    state = store.snapshot_catalog_state()["state"]["document"]
    for stage in state["stages"]:
        _assert_stage_conforms(stage, schema)
    for product in state["products"]:
        _assert_product_conforms(product, schema)
        ver = store.apply({"operation": "verify_provenance", "product_id": product["product_id"]})
        assert ver["verification"]["all_fields_linked_to_eligible_snapshot"] is True
        assert ver["verification"]["unit_identifiers_present"] is False
        assert ver["verification"]["source_bytes_published"] is False


def test_valid_changed_malformed_unknown_license_and_replay_lifecycle() -> None:
    store = HardwareCatalogIngestionStore()

    valid_row = _make_row(
        row_id="r-valid",
        snapshot_id="snap-life-1",
        product_id="uad-hw-prod:synth-life-cpu",
        display_name="Synthetic Life CPU",
        specs=[
            {
                "spec_name": "base_clock",
                "spec_type": "frequency",
                "value": 3200,
                "unit": "MHz",
                "condition": {"clock_mode": "base"},
                "verification_state": "verified",
            },
            {
                "spec_name": "boost_clock",
                "spec_type": "frequency",
                "value": 4400,
                "unit": "MHz",
                "condition": {"clock_mode": "boost"},
                "verification_state": "unverified",
            },
        ],
    )
    unknown_lic_row = _make_row(
        row_id="r-unknown-lic",
        snapshot_id="snap-life-unk",
        product_id="uad-hw-prod:synth-life-unk",
        display_name="Synthetic Unknown Lic",
        redistribution_status="unknown",
        license_state="unknown_license",
    )
    malformed_row = _make_row(
        row_id="r-bad-chk",
        snapshot_id="snap-life-badchk",
        product_id="uad-hw-prod:synth-life-badchk",
        display_name="Synthetic Bad Checksum",
        checksum_override="a" * 64,
    )

    stage_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {
            "feed_id": "feed-life-1",
            "rows": [valid_row, unknown_lic_row, malformed_row],
        },
    })
    assert stage_res["summary"] == {
        "staged_eligible": 1,
        "quarantined": 2,
        "duplicate_snapshot": 0,
        "refused": 0,
    }

    promote_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": [r["stage_id"] for r in stage_res["row_results"]],
        "promoted_by": "curator:synthetic-test",
        "promoted_at": "2026-02-01T01:00:00Z",
    })
    assert len(promote_res["promoted"]) == 1
    assert len(promote_res["refusals"]) == 2
    assert all(r["reason"] == "row_quarantined" for r in promote_res["refusals"])

    digest_before_replay = store.snapshot_catalog_state()["state"]["catalog_digest"]

    # Duplicated snapshot replay: idempotent, zero history growth, unchanged digest
    replay_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-life-1-replay", "rows": [valid_row]},
    })
    assert replay_res["summary"]["duplicate_snapshot"] == 1
    assert replay_res["row_results"][0]["idempotent"] is True
    assert store.snapshot_catalog_state()["state"]["catalog_digest"] == digest_before_replay

    # Changed snapshot: appends history while keeping A0 & previous snapshot_id
    changed_row = _make_row(
        row_id="r-changed",
        snapshot_id="snap-life-2",
        product_id="uad-hw-prod:synth-life-cpu",
        display_name="Synthetic Life CPU",
        revision_label="A1",
        specs=[
            {
                "spec_name": "base_clock",
                "spec_type": "frequency",
                "value": 3400,
                "unit": "MHz",
                "condition": {"clock_mode": "base"},
                "verification_state": "verified",
            }
        ],
    )
    changed_stage = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-life-2", "rows": [changed_row]},
    })
    changed_promote = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": [changed_stage["row_results"][0]["stage_id"]],
        "promoted_by": "curator:synthetic-test",
        "promoted_at": "2026-02-02T01:00:00Z",
    })
    prod = changed_promote["promoted"][0]["product"]
    assert len(prod["product_history"]) == 2
    assert prod["product_history"][0]["event_type"] == "initial_import"
    assert prod["product_history"][1]["event_type"] == "snapshot_update"
    assert prod["product_history"][1]["previous_snapshot_id"] == "snap-life-1"
    assert prod["field_provenance"]["specs.base_clock[clock_mode=base]"]["snapshot_id"] == "snap-life-2"
    assert prod["field_provenance"]["specs.boost_clock[clock_mode=boost]"]["snapshot_id"] == "snap-life-1"


def test_deterministic_replay_identical_across_stores() -> None:
    rows = [
        _make_row(
            row_id="r-det-1",
            snapshot_id="snap-det-1",
            product_id="uad-hw-prod:synth-det-1",
            display_name="Synthetic Det 1",
        ),
        _make_row(
            row_id="r-det-2",
            snapshot_id="snap-det-2",
            product_id="uad-hw-prod:synth-det-2",
            display_name="Synthetic Det 2",
            revision_status="unresolved",
        ),
    ]

    digests: list[str] = []
    for replay_count in (1, 3):
        store = HardwareCatalogIngestionStore()
        for idx in range(replay_count):
            res = store.apply({
                "target_collection": "hardware_catalog",
                "operation": "stage_feed",
                "feed": {"feed_id": "feed-det", "rows": copy.deepcopy(rows)},
            })
            if idx == 0:
                store.apply({
                    "target_collection": "hardware_catalog",
                    "operation": "promote_staged",
                    "stage_ids": [r["stage_id"] for r in res["row_results"]],
                    "promoted_by": "curator:synthetic-det",
                    "promoted_at": "2026-02-01T01:00:00Z",
                })
            else:
                assert res["summary"]["duplicate_snapshot"] == 2
                # Re-promoting already-promoted stages is also idempotent
                re_prom = store.apply({
                    "target_collection": "hardware_catalog",
                    "operation": "promote_staged",
                    "stage_ids": [r["stage_id"] for r in res["row_results"]],
                    "promoted_by": "curator:synthetic-det",
                    "promoted_at": "2026-02-01T02:00:00Z",
                })
                assert all(p["idempotent"] is True for p in re_prom["promoted"])
        digests.append(store.snapshot_catalog_state()["state"]["catalog_digest"])

    assert digests[0] == digests[1]


def test_all_accepted_fields_point_to_eligible_snapshot() -> None:
    store = HardwareCatalogIngestionStore()
    row = _make_row(
        row_id="r-prov",
        snapshot_id="snap-prov-1",
        product_id="uad-hw-prod:synth-prov-board",
        display_name="Synthetic Provenance Board",
        category="motherboard",
        identifiers=[
            {"type": "usb", "vendor_id": "2b3c", "product_id": "0011"},
            {"type": "pci", "vendor_id": "1abc", "device_id": "2805"},
        ],
        specs=[
            {
                "spec_name": "memory_slots",
                "spec_type": "count",
                "value": 4,
                "unit": "count",
                "condition": {"channel": "dual"},
                "verification_state": "verified",
            }
        ],
    )
    stage_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-prov", "rows": [row]},
    })
    sid = stage_res["row_results"][0]["stage_id"]
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": [sid],
        "promoted_by": "curator:synthetic-prov",
        "promoted_at": "2026-02-01T01:00:00Z",
    })
    ver = store.apply({"operation": "verify_provenance", "product_id": "uad-hw-prod:synth-prov-board"})
    assert ver["verification"]["all_fields_linked_to_eligible_snapshot"] is True
    assert ver["verification"]["field_count"] == 8
    assert ver["verification"]["snapshot_ids"] == ["snap-prov-1"]


def test_unit_identifiers_rejected_at_any_depth_while_pci_device_id_allowed() -> None:
    store = HardwareCatalogIngestionStore()
    for bad_key in (
        "serial_number",
        "unit_serial",
        "device_uuid",
        "tenant_id",
        "user_id",
        "observation_id",
        "installation_id",
        "mac_address",
        "hostname",
        "smbios_uuid",
        "device_id",
    ):
        row = _make_row(
            row_id="r-leak",
            snapshot_id="snap-leak",
            product_id="uad-hw-prod:synth-leak",
            display_name="Synthetic Leak",
        )
        row["snapshot"]["nested_meta"] = {bad_key: "synthetic-bad-val"}
        res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-leak", "rows": [row]},
        })
        assert res["disposition"] == "refused", bad_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", bad_key
        assert bad_key in res["forbidden_fields"], bad_key

    assert len(store.stages) == 0

    # Structural 4-hex PCI device_id inside pci identifier is permitted
    pci_row = _make_row(
        row_id="r-pci-ok",
        snapshot_id="snap-pci-ok",
        product_id="uad-hw-prod:synth-pci-ok",
        display_name="Synthetic PCI OK",
        category="gpu",
        identifiers=[{"type": "pci", "vendor_id": "1abc", "device_id": "2805"}],
    )
    ok_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-pci-ok", "rows": [pci_row]},
    })
    assert ok_res["disposition"] == "accepted"
    assert ok_res["summary"]["staged_eligible"] == 1
    assert find_forbidden_keys(pci_row) == []


def test_sha256_prefix_and_boundary_error_paths() -> None:
    store = HardwareCatalogIngestionStore()

    # sha256: prefix is accepted and normalized to 64-hex
    row = _make_row(
        row_id="r-prefix",
        snapshot_id="snap-prefix",
        product_id="uad-hw-prod:synth-prefix",
        display_name="Synthetic Prefix",
    )
    row["checksum"] = f"sha256:{row['checksum']}"
    res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-prefix", "rows": [row]},
    })
    assert res["summary"]["staged_eligible"] == 1

    # Duplicate content from same source with different snapshot_id -> idempotent duplicate_snapshot
    dup_diff_id = copy.deepcopy(row)
    dup_diff_id["snapshot_id"] = "snap-prefix-mirror-2"
    dup_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-prefix-2", "rows": [dup_diff_id]},
    })
    assert dup_res["summary"]["duplicate_snapshot"] == 1

    # Unstageable malformed row (not a dict / missing row_id)
    bad_rows_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-bad-rows", "rows": ["not-a-dict", {"row_id": ""}]},
    })
    assert bad_rows_res["summary"]["refused"] == 2
    assert [r["reason"] for r in bad_rows_res["row_results"]] == ["malformed_row", "malformed_row"]

    # Boundary refusals
    assert store.apply("bad-op")["reason"] == "invalid_operation"  # type: ignore[arg-type]
    assert store.apply({"target_collection": "hardware_catalog", "operation": "nope"})["reason"] == "unknown_operation"
    assert store.apply({"target_collection": "software_catalog", "operation": "stage_feed"})["reason"] == "forbidden_target_collection"
    assert store.apply({"target_collection": "hardware_catalog", "operation": "promote_staged", "stage_ids": []})["reason"] == "invalid_promote_shape"
    unknown_prom = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "promote_staged",
        "stage_ids": ["stage-9999"],
        "promoted_by": "curator:synthetic-1",
        "promoted_at": "2026-02-01T00:00:00Z",
    })
    assert unknown_prom["refusals"] == [{"stage_id": "stage-9999", "reason": "unknown_stage_id"}]
    assert store.apply({"operation": "get_stage", "stage_id": "stage-9999"})["reason"] == "unknown_stage_id"
    assert store.apply({"operation": "get_product", "product_id": "uad-hw-prod:missing"})["reason"] == "unknown_product"
    assert store.apply({"operation": "verify_provenance", "product_id": "uad-hw-prod:missing"})["reason"] == "unknown_product"

    # Unapproved source bytes refused
    for byte_key in ("raw_source_bytes", "source_bytes", "raw_html", "raw_pdf_bytes"):
        byte_res = store.apply({
            "target_collection": "hardware_catalog",
            "operation": "stage_feed",
            "feed": {"feed_id": "feed-bytes", "rows": [{byte_key: "synthetic-bytes"}]},
        })
        assert byte_res["disposition"] == "refused"
        assert byte_res["reason"] == "unapproved_source_bytes_refused"


def test_smbios_placeholders_and_invalid_identifiers_quarantined() -> None:
    store = HardwareCatalogIngestionStore()
    rows = [
        _make_row(
            row_id="r-ph-1",
            snapshot_id="snap-ph-1",
            product_id="uad-hw-prod:synth-ph-1",
            display_name="Default string",
        ),
        _make_row(
            row_id="r-ph-2",
            snapshot_id="snap-ph-2",
            product_id="uad-hw-prod:synth-ph-2",
            display_name="Valid Name",
            identifiers=[{"type": "smbios_product", "manufacturer": "Not Specified", "product": "Board X"}],
        ),
        _make_row(
            row_id="r-bad-usb",
            snapshot_id="snap-bad-usb",
            product_id="uad-hw-prod:synth-bad-usb",
            display_name="Valid USB Name",
            identifiers=[{"type": "usb", "vendor_id": "zzzz", "product_id": "1234"}],
        ),
        _make_row(
            row_id="r-bad-rev",
            snapshot_id="snap-bad-rev",
            product_id="uad-hw-prod:synth-bad-rev",
            display_name="Valid Rev Name",
            revision_status="unresolved",
        ),
    ]
    # Force an unresolved revision carrying a guessed label (must quarantine)
    rows[3]["snapshot"]["revision"]["revision_label"] = "guessed-B0"
    rows[3]["checksum"] = compute_snapshot_checksum(rows[3]["snapshot"])

    res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "stage_feed",
        "feed": {"feed_id": "feed-bad-shapes", "rows": rows},
    })
    assert res["summary"]["quarantined"] == 4
    assert res["row_results"][0]["quarantine_reasons"] == ["smbios_placeholder"]
    assert res["row_results"][1]["quarantine_reasons"] == ["smbios_placeholder"]
    assert res["row_results"][2]["quarantine_reasons"] == ["malformed_snapshot"]
    assert res["row_results"][3]["quarantine_reasons"] == ["malformed_snapshot"]
