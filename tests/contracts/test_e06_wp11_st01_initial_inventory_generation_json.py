"""Offline contract tests for UAD-E06-WP11-T01-ST01 (#536).

Replays the synthetic Phase 1 passive fixture at
``tests/fixtures/uad/initial-inventory/initial-inventory-generation.json``
against ``tests/integration/compute/initial-inventory-generation/e06_initial_inventory_generation.py``
and validates every planned positive, negative/refusal, and edge case:

- All 5 documented ST01 cases (``ig-01-dual-source-host``,
  ``ig-02-single-source-host``, ``ig-03-orphan-observations``,
  ``ig-04-cross-tenant-denial``, ``ig-05-out-of-order-replays``) produce exact
  golden reports and byte-identical deterministic JSON exports
- One row per authorized device sorted by ``(tenant_id, device_uuid)``
- Source evidence preserves ``source_id``, ``source_record_id``,
  ``adapter_version``, ``schema_version``, ``observed_at``, and ``ingested_at``
  verbatim
- Optional facets (``cpu``, ``gpu``, ``compute``, ``catalog``, ``benchmark``)
  are rendered when present or explicitly ``None`` and named in
  ``unavailable_facets``
- Orphan observations without a matching authorized ``(tenant_id, device_uuid)``
  view are listed separately with ``no_device_view``, never silently merged;
  view-bound observations are excluded from ``orphans``
- Cross-tenant views are denied with ``cross_tenant_denied`` and never rendered
- Out-of-order replays and shuffled views/orphans yield byte-identical reports
- Malformed ``generated_at``, views, ``source_links``, and orphans fail closed
  with ``InventoryRenderError``
- Passive Phase 1 boundaries and three-collections ``user_data`` isolation hold

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "initial-inventory-generation.json"
)
MODULE_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "initial-inventory-generation"
    / "e06_initial_inventory_generation.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "initial-inventory-generation"
    / "test_e06_initial_inventory_generation.py"
)
SPEC_DOC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "initial-inventory-generation.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP11-T01-ST01.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP11-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_IG_MOD = _load_module("uad_e06_wp11_st01_initial_inventory_generation", MODULE_PATH)

InventoryRenderError = _IG_MOD.InventoryRenderError
InventoryRenderer = _IG_MOD.InventoryRenderer
OPTIONAL_FACETS: tuple[str, ...] = _IG_MOD.OPTIONAL_FACETS
SCHEMA_VERSION: str = _IG_MOD.SCHEMA_VERSION
first_value = _IG_MOD.first_value
render_facet = _IG_MOD.render_facet
render_row = _IG_MOD.render_row

EXPECTED_CASE_IDS = (
    "ig-01-dual-source-host",
    "ig-02-single-source-host",
    "ig-03-orphan-observations",
    "ig-04-cross-tenant-denial",
    "ig-05-out-of-order-replays",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"ftplib", "http", "httpx", "requests", "smtplib", "socket", "ssl", "subprocess", "urllib"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_PII_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth_token",
        "client_secret",
        "hardware_serial",
        "ip_address",
        "mac_address",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "refresh_token",
        "secret",
        "serial_number",
        "user_email",
    }
)


def _load_fixture() -> tuple[dict[str, Any], str]:
    raw_bytes = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return json.loads(raw_bytes.decode("utf-8")), digest


def _walk_keys(obj: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            keys.append(str(key))
            keys.extend(_walk_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            keys.extend(_walk_keys(item))
    return keys


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    renderer = InventoryRenderer(authorized_tenants=case["authorized_tenants"])
    return renderer.render(
        case["generated_at"],
        copy.deepcopy(case["views"]),
        copy.deepcopy(case.get("orphans", [])),
    )


FIXTURE_DATA, FIXTURE_SHA256 = _load_fixture()
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def test_fixture_metadata_digest_and_passive_hygiene() -> None:
    """Verify fixture metadata, deterministic SHA-256 digest, and zero secret/PII leakage."""
    assert FIXTURE_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    assert len(FIXTURE_SHA256) == 64
    assert re.fullmatch(r"[0-9a-f]{64}", FIXTURE_SHA256)

    reloaded, second_digest = _load_fixture()
    assert second_digest == FIXTURE_SHA256
    assert reloaded["synthetic_only"] is True
    assert reloaded["contains_real_pii_or_serials"] is False
    assert reloaded["schema_version"] == "1.0.0"
    assert isinstance(reloaded["description"], str) and "synthetic" in reloaded["description"].lower()

    dumped = json.dumps(reloaded)
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in dumped, f"missing passive Phase 1 marker: {phrase}"

    for path in (FIXTURE_PATH, MODULE_PATH, SPEC_DOC_PATH, ST01_PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern} in {path}"

    keys = {k.lower() for k in _walk_keys(reloaded)}
    assert not (keys & FORBIDDEN_CREDENTIAL_AND_PII_KEYS), keys & FORBIDDEN_CREDENTIAL_AND_PII_KEYS


def test_module_is_offline_stdlib_only() -> None:
    """Verify the target harness module uses only offline stdlib modules."""
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), imported & FORBIDDEN_OFFLINE_IMPORTS


def test_documented_st01_cases_and_spec_alignment() -> None:
    """Verify all ST01 planned cases exist in the fixture and align with prompt/spec docs."""
    case_ids = tuple(case["case_id"] for case in CASES)
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert case_ids == EXPECTED_CASE_IDS

    st01_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    t01_text = T01_PROMPT_PATH.read_text(encoding="utf-8")
    spec_text = SPEC_DOC_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/uad/initial-inventory/initial-inventory-generation.json" in st01_text
    assert "tests/fixtures/uad/initial-inventory/initial-inventory-generation.json" in t01_text
    assert "tests/fixtures/uad/initial-inventory/initial-inventory-generation.json" in spec_text
    assert "tests/integration/compute/initial-inventory-generation/e06_initial_inventory_generation.py" in spec_text
    assert "user_data" in spec_text

    for case_id in EXPECTED_CASE_IDS:
        assert case_id in spec_text, f"{case_id} missing from {SPEC_DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_planned_fixture_case_replay_matches_golden_and_preserves_inputs(
    case: dict[str, Any],
) -> None:
    """Replay every planned fixture case and verify exact golden report, export, and immutability."""
    views_snapshot = copy.deepcopy(case["views"])
    orphans_snapshot = copy.deepcopy(case.get("orphans", []))

    renderer = InventoryRenderer(authorized_tenants=case["authorized_tenants"])
    report = renderer.render(case["generated_at"], case["views"], case.get("orphans", []))

    assert case["views"] == views_snapshot
    assert case.get("orphans", []) == orphans_snapshot
    assert report == case["golden"], json.dumps(report, sort_keys=True)
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["generated_at"] == case["generated_at"]
    assert renderer.export(report) == renderer.export(case["golden"])


def test_replay_summary_retains_case_ids_digest_and_states() -> None:
    """Verify full replay harness summary tracks case IDs, SHA-256 digest, and zero unexpected diffs."""
    summary_rows: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for case in CASES:
        report = _replay_case(case)
        if report != case["golden"]:
            unexpected_outputs.append({"case_id": case["case_id"], "report": report})
        summary_rows.append(
            {
                "case_id": case["case_id"],
                "state": "denied_present" if report["denied"] else "admitted",
                "device_count": len(report["devices"]),
                "orphan_count": len(report["orphans"]),
                "denied_count": len(report["denied"]),
            }
        )

    assert unexpected_outputs == []
    assert [row["case_id"] for row in summary_rows] == list(EXPECTED_CASE_IDS)
    assert summary_rows[0]["device_count"] == 1
    assert summary_rows[2]["orphan_count"] == 2
    assert summary_rows[3]["state"] == "denied_present"
    assert summary_rows[3]["denied_count"] == 1
    assert len(FIXTURE_SHA256) == 64


def test_ig01_dual_source_host_facets_and_provenance() -> None:
    """Verify dual-source host merges facets deterministically and retains both source links verbatim."""
    case = CASES_BY_ID["ig-01-dual-source-host"]
    report = _replay_case(case)

    assert report["orphans"] == []
    assert report["denied"] == []
    assert len(report["devices"]) == 1

    row = report["devices"][0]
    assert row["tenant_id"] == "tenant-a"
    assert row["device_uuid"] == "11111111-0000-4000-8000-000000000001"
    assert row["hostname"] == "synthetic-host-1"
    assert row["facets"]["cpu"] == {"model": "Synthetic CPU", "cores": 8}
    # boinc < foldingathome determines deterministic first value when both report gpu_count.
    assert row["facets"]["gpu"] == {"vendor": "nvidia", "count": 1}
    assert row["facets"]["compute"] == {"capability": 8}
    assert row["facets"]["catalog"] == {"model_id": "synthetic-gpu-9000"}
    assert row["facets"]["benchmark"] is None
    assert row["unavailable_facets"] == ["benchmark"]

    evidence = row["source_evidence"]
    assert [e["source_id"] for e in evidence] == ["boinc", "foldingathome"]
    for src, dst in zip(
        sorted(case["views"][0]["source_links"], key=lambda item: item["source_id"]),
        evidence,
        strict=True,
    ):
        assert dst == src


def test_ig02_single_source_host_marks_absent_optional_facets_explicitly() -> None:
    """Verify single-source view emits null optional facets and lists every missing facet."""
    report = _replay_case(CASES_BY_ID["ig-02-single-source-host"])
    row = report["devices"][0]

    assert row["facets"]["cpu"] == {"model": "Synthetic CPU", "cores": 4}
    for facet_name in ("gpu", "compute", "catalog", "benchmark"):
        assert row["facets"][facet_name] is None
    assert row["unavailable_facets"] == ["benchmark", "catalog", "compute", "gpu"]
    assert len(row["source_evidence"]) == 1


def test_ig03_orphan_observations_listed_separately_never_merged() -> None:
    """Verify unmatched observations become sorted orphan notes while view-bound ones are excluded."""
    report = _replay_case(CASES_BY_ID["ig-03-orphan-observations"])

    assert len(report["devices"]) == 1
    assert report["devices"][0]["hostname"] is None
    assert [note["observation_id"] for note in report["orphans"]] == ["obs-a", "obs-b"]
    assert all(note["reason"] == "no_device_view" for note in report["orphans"])
    assert all(note["observation_id"] != "obs-c" for note in report["orphans"])


def test_ig04_cross_tenant_denial_never_renders_unauthorized_devices() -> None:
    """Verify unauthorized tenant views are denied with cross_tenant_denied and omitted from devices."""
    report = _replay_case(CASES_BY_ID["ig-04-cross-tenant-denial"])

    assert [row["tenant_id"] for row in report["devices"]] == ["tenant-a"]
    assert report["denied"] == [
        {
            "tenant_id": "tenant-b",
            "device_uuid": "44444444-0000-4000-8000-000000000005",
            "reason": "cross_tenant_denied",
        }
    ]


def test_ig05_out_of_order_replay_matches_ig01_byte_for_byte() -> None:
    """Verify reversed source links and field observations yield byte-identical output."""
    renderer = InventoryRenderer(authorized_tenants=["tenant-a"])
    report_01 = _replay_case(CASES_BY_ID["ig-01-dual-source-host"])
    report_05 = _replay_case(CASES_BY_ID["ig-05-out-of-order-replays"])

    assert report_05 == report_01
    assert renderer.export(report_05) == renderer.export(report_01)


def test_edge_multi_tenant_sorting_and_cross_tenant_orphan_isolation() -> None:
    """Verify deterministic sorting across tenants/devices and tenant-scoped orphan matching."""
    view_a1 = copy.deepcopy(CASES_BY_ID["ig-02-single-source-host"]["views"][0])
    view_a2 = copy.deepcopy(CASES_BY_ID["ig-02-single-source-host"]["views"][0])
    view_a2["device_uuid"] = "11111111-0000-4000-8000-000000000099"

    view_b1 = copy.deepcopy(CASES_BY_ID["ig-02-single-source-host"]["views"][0])
    view_b1["tenant_id"] = "tenant-b"
    view_b1["device_uuid"] = "11111111-0000-4000-8000-000000000001"

    view_c_denied = copy.deepcopy(CASES_BY_ID["ig-02-single-source-host"]["views"][0])
    view_c_denied["tenant_id"] = "tenant-c"
    view_c_denied["device_uuid"] = "55555555-0000-4000-8000-000000000005"

    # Cross-tenant orphan sharing tenant-a's UUID under tenant-b/tenant-d must NOT match tenant-a.
    orphans = [
        {
            "observation_id": "obs-z-synthetic",
            "tenant_id": "tenant-d",
            "device_uuid": view_a1["device_uuid"],
        },
        {
            "observation_id": "obs-a-synthetic",
            "tenant_id": "tenant-c",
            "device_uuid": view_c_denied["device_uuid"],
        },
        {
            "observation_id": "obs-m-matched-a",
            "tenant_id": "tenant-a",
            "device_uuid": view_a1["device_uuid"],
        },
    ]

    renderer = InventoryRenderer(authorized_tenants=["tenant-a", "tenant-b"])
    report = renderer.render(
        "2026-02-13T10:00:00Z",
        [view_b1, view_a1, view_c_denied, view_a2],
        orphans,
    )

    assert [(d["tenant_id"], d["device_uuid"]) for d in report["devices"]] == [
        ("tenant-a", "11111111-0000-4000-8000-000000000099"),
        ("tenant-a", "22222222-0000-4000-8000-000000000002"),
        ("tenant-b", "11111111-0000-4000-8000-000000000001"),
    ]
    assert report["denied"] == [
        {
            "tenant_id": "tenant-c",
            "device_uuid": "55555555-0000-4000-8000-000000000005",
            "reason": "cross_tenant_denied",
        }
    ]
    assert [o["observation_id"] for o in report["orphans"]] == [
        "obs-a-synthetic",
        "obs-z-synthetic",
    ]


def test_edge_optional_facet_fields_benchmark_passthrough_and_empty_fields() -> None:
    """Verify cpu_vendor/compute_profile/benchmark passthrough and all-unavailable empty fields."""
    full_view = {
        "tenant_id": "tenant-synthetic-test",
        "device_uuid": "66666666-0000-4000-8000-000000000006",
        "generated_at": "2026-02-13T10:00:00Z",
        "source_links": [
            {
                "source_id": "boinc",
                "source_record_id": "boinc-rec-synthetic-2",
                "adapter_version": "1.0.0",
                "schema_version": "1.0.0",
                "observed_at": "2026-02-13T09:40:00Z",
                "ingested_at": "2026-02-13T09:40:01Z",
            }
        ],
        "fields": {
            "hostname": [
                {"value": "synthetic-host-b", "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"},
                {"value": "synthetic-host-a", "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-1"},
            ],
            "cpu_model": [{"value": "Synthetic CPU", "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
            "cpu_cores": [{"value": 16, "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
            "cpu_vendor": [{"value": "SyntheticVendor", "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
            "gpu_vendor": [{"value": "amd", "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
            "gpu_count": [{"value": 2, "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
            "compute_capability": [{"value": 9, "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
            "compute_profile": [{"value": "synthetic-profile-v1", "source_id": "boinc", "source_record_id": "boinc-rec-synthetic-2"}],
        },
        "catalog": {"model_id": "synthetic-gpu-9000"},
        "benchmark": {"metric_id": "synthetic-fp32", "normalized_value": 100.0},
    }
    renderer = InventoryRenderer(authorized_tenants=["tenant-synthetic-test"])
    full_report = renderer.render("2026-02-13T10:00:00Z", [full_view], [])
    full_row = full_report["devices"][0]

    assert full_row["hostname"] == "synthetic-host-a"
    assert full_row["facets"]["cpu"] == {
        "model": "Synthetic CPU",
        "cores": 16,
        "vendor": "SyntheticVendor",
    }
    assert full_row["facets"]["compute"] == {
        "capability": 9,
        "profile": "synthetic-profile-v1",
    }
    assert full_row["facets"]["benchmark"] == {
        "metric_id": "synthetic-fp32",
        "normalized_value": 100.0,
    }
    assert full_row["unavailable_facets"] == []

    # Empty fields and non-dict catalog/benchmark render all facets as None.
    empty_view = {
        "tenant_id": "tenant-synthetic-test",
        "device_uuid": "77777777-0000-4000-8000-000000000007",
        "generated_at": "2026-02-13T10:00:00Z",
        "source_links": [],
        "fields": {},
        "catalog": "not-a-dict",
        "benchmark": ["not-a-dict"],
    }
    empty_report = renderer.render("2026-02-13T10:00:00Z", [empty_view], None)
    empty_row = empty_report["devices"][0]
    assert empty_row["hostname"] is None
    assert all(empty_row["facets"][name] is None for name in OPTIONAL_FACETS)
    assert empty_row["unavailable_facets"] == sorted(OPTIONAL_FACETS)
    assert render_facet("catalog", {}) is None
    assert render_facet("benchmark", {}) is None
    assert first_value(
        [
            {"value": "second", "source_id": "boinc", "source_record_id": "rec-2"},
            {"value": "first", "source_id": "boinc", "source_record_id": "rec-1"},
        ]
    ) == "first"


def test_edge_empty_authorized_tenants_and_empty_inputs() -> None:
    """Verify empty authorized_tenants denies all views and empty inputs return valid empty report."""
    case = CASES_BY_ID["ig-01-dual-source-host"]
    no_auth_renderer = InventoryRenderer()
    denied_report = no_auth_renderer.render(
        case["generated_at"],
        case["views"],
        [{"observation_id": "obs-orphan-1", "tenant_id": "tenant-a", "device_uuid": "11111111-0000-4000-8000-000000000001"}],
    )
    assert denied_report["devices"] == []
    assert len(denied_report["denied"]) == 1
    assert denied_report["denied"][0]["reason"] == "cross_tenant_denied"
    assert len(denied_report["orphans"]) == 1

    empty_report = InventoryRenderer(["tenant-a"]).render("2026-02-13T10:00:00Z", [], None)
    assert empty_report == {
        "schema_version": SCHEMA_VERSION,
        "generated_at": "2026-02-13T10:00:00Z",
        "devices": [],
        "orphans": [],
        "denied": [],
    }


@pytest.mark.parametrize(
    ("bad_generated_at"),
    ["", None, 123, []],
)
def test_refusal_invalid_report_generated_at(bad_generated_at: Any) -> None:
    """Verify InventoryRenderer fails closed on empty or non-string generated_at."""
    renderer = InventoryRenderer(authorized_tenants=["tenant-a"])
    with pytest.raises(InventoryRenderError, match="generated_at must be a non-empty string"):
        renderer.render(bad_generated_at, [], [])


@pytest.mark.parametrize(
    ("bad_view", "expected_msg"),
    [
        ("not-an-object", "view must be an object"),
        (None, "view must be an object"),
        (["list"], "view must be an object"),
        ({"device_uuid": "u", "generated_at": "t", "source_links": []}, "view tenant_id must be a non-empty string"),
        ({"tenant_id": "", "device_uuid": "u", "generated_at": "t", "source_links": []}, "view tenant_id must be a non-empty string"),
        ({"tenant_id": "t", "device_uuid": "", "generated_at": "t", "source_links": []}, "view device_uuid must be a non-empty string"),
        ({"tenant_id": "t", "device_uuid": 123, "generated_at": "t", "source_links": []}, "view device_uuid must be a non-empty string"),
        ({"tenant_id": "t", "device_uuid": "u", "generated_at": "", "source_links": []}, "view generated_at must be a non-empty string"),
        ({"tenant_id": "t", "device_uuid": "u", "generated_at": None, "source_links": []}, "view generated_at must be a non-empty string"),
        ({"tenant_id": "t", "device_uuid": "u", "generated_at": "t"}, "view source_links must be an array"),
        ({"tenant_id": "t", "device_uuid": "u", "generated_at": "t", "source_links": "bad"}, "view source_links must be an array"),
        ({"tenant_id": "t", "device_uuid": "u", "generated_at": "t", "source_links": {}}, "view source_links must be an array"),
    ],
)
def test_refusal_malformed_views_fail_closed(bad_view: Any, expected_msg: str) -> None:
    """Verify render_row and InventoryRenderer.render reject malformed views with InventoryRenderError."""
    renderer = InventoryRenderer(authorized_tenants=["t"])
    with pytest.raises(InventoryRenderError, match=expected_msg):
        render_row(bad_view)
    with pytest.raises(InventoryRenderError, match=expected_msg):
        renderer.render("2026-02-13T10:00:00Z", [bad_view], [])


@pytest.mark.parametrize("bad_orphan", ["not-an-object", 42, ["list"]])
def test_refusal_malformed_orphans_fail_closed(bad_orphan: Any) -> None:
    """Verify InventoryRenderer.render fails closed on non-object orphan entries."""
    renderer = InventoryRenderer(authorized_tenants=["tenant-a"])
    with pytest.raises(InventoryRenderError, match="orphan entries must be objects"):
        renderer.render("2026-02-13T10:00:00Z", [], [bad_orphan])
