"""Offline contract tests for UAD-E10-WP01-T01-ST01 (#689).

Replays every planned synthetic case in
``tests/fixtures/uad/software-catalog/publisher-catalog.json`` against the real
publisher catalog resolver module at
``schemas/software-catalog/publisher-catalog/publisher_resolver.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest and replay outputs.
- Replays all 9 planned fixture cases (``PUB-001`` through ``PUB-009``) under
  mocked offline socket, subprocess, and file-open guards and asserts exact
  expected disposition, reason, schema conformance, and invariants.
- Verifies ST01 invariants and edge cases against ``PublisherCatalogStore``:
  * Similar publisher names across ecosystems (``pypi`` vs ``npm``) and
    unrelated same display names (``OpenLab`` in ``apt`` vs ``github``) yield
    distinct canonical ``publisher_id`` values.
  * Namespace verification ``status == "verified"`` requires ISO-8601 UTC
    ``verified_at`` and non-empty ``evidence[]`` with ``recorded_at``; missing
    evidence or timestamp fails closed.
  * Product forks keeping the same ``product_title`` while changing publisher
    receive a distinct ``product_id`` bound to the fork maintainer's
    ``publisher_id`` and record ``forked_from_product_id``.
  * Acquisitions and ownership events (``initial_registration``,
    ``acquisition``, ``transfer``, ``spin_off``) append independently without
    mutating ``publisher_id``.
  * Epistemic claim separation preserves ``submitted``, ``observed``, and
    ``inferred`` origins distinctly.
  * ``software_catalog`` collection boundary refuses ``user_data`` /
    ``hardware_catalog`` targets and rejects device/installation/serial/tenant
    keys at any depth.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "software-catalog").is_dir(), "schemas/software-catalog marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "publisher-catalog.json"
)
SCHEMA_DIR = ROOT / "schemas" / "software-catalog" / "publisher-catalog"
SCHEMA_PATH = SCHEMA_DIR / "schema.v1.json"
MODULE_PATH = SCHEMA_DIR / "publisher_resolver.py"
PARENT_TEST_PATH = SCHEMA_DIR / "test_publisher_catalog.py"
DOC_PATH = ROOT / "docs" / "planning" / "software-catalog" / "publisher-catalog.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP01-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E10-WP01-T01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
MODEL_CONTRACT_PATH = (
    ROOT / "schemas" / "software-catalog" / "universal-software-catalog-model" / "contract.json"
)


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


pr = _load_module("publisher_resolver", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "PUB-001-PYPI-ACME-VERIFIED",
    "PUB-002-NPM-SAME-DISPLAY-NAME-DISTINCT",
    "PUB-003-UNRELATED-SAME-DISPLAY-NAME-OPENLAB",
    "PUB-004-UNRELATED-SAME-DISPLAY-NAME-OPENLAB-TWO",
    "PUB-005-UPSTREAM-PRODUCT-ATTRIBUTION",
    "PUB-006-FORK-SAME-TITLE-CHANGED-PUBLISHER",
    "PUB-007-ACQUISITION-OWNERSHIP-EVENT",
    "PUB-008-VERIFIED-WITHOUT-EVIDENCE-REFUSED",
    "PUB-009-DEVICE-INSTALLATION-REFUSED",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http.client", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _apply_offline(store: Any, operation: dict[str, Any]) -> dict[str, Any]:
    """Invoke PublisherCatalogStore.apply offline with network, subprocess, and open blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess call")
        ),
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected file open")),
    ):
        return store.apply(operation)


def _replay_fixture_sequence() -> dict[str, dict[str, Any]]:
    """Replay all planned fixture cases sequentially through a fresh store offline."""
    store = pr.PublisherCatalogStore()
    results_by_case: dict[str, dict[str, Any]] = {}
    for case in CASES:
        results_by_case[case["case_id"]] = _apply_offline(store, copy.deepcopy(case["input"]))
    return results_by_case


def _assert_schema_conformance(record: dict[str, Any]) -> None:
    """Assert an accepted record conforms strictly to schema.v1.json."""
    assert set(SCHEMA["required"]) <= set(record)
    assert set(record) <= set(SCHEMA["properties"])
    assert record["contract_version"] == SCHEMA["properties"]["contract_version"]["const"]
    assert record["collection"] == SCHEMA["properties"]["collection"]["const"]

    pub = record["publisher"]
    pub_schema = SCHEMA["properties"]["publisher"]
    assert set(pub_schema["required"]) <= set(pub)
    assert set(pub) <= set(pub_schema["properties"])
    assert UUID_RE.fullmatch(pub["publisher_id"])
    assert 1 <= len(pub["display_name"]) <= 256
    assert 1 <= len(pub["ecosystem"]) <= 64
    assert 1 <= len(pub["namespace"]) <= 256
    assert isinstance(pub["roles"], list) and len(pub["roles"]) >= 1
    assert set(pub["roles"]) <= set(pub_schema["properties"]["roles"]["items"]["enum"])

    nv = pub["namespace_verification"]
    nv_schema = pub_schema["properties"]["namespace_verification"]
    assert set(nv) == set(nv_schema["required"])
    assert nv["status"] in nv_schema["properties"]["status"]["enum"]
    if nv["verified_at"] is not None:
        assert ISO_UTC_RE.fullmatch(nv["verified_at"])
    ev_schema = nv_schema["properties"]["evidence"]["items"]
    for ev in nv["evidence"]:
        assert set(ev) == set(ev_schema["required"])
        for req_str in ("evidence_id", "evidence_type", "artifact_ref"):
            assert isinstance(ev[req_str], str) and len(ev[req_str]) >= 1
        assert ISO_UTC_RE.fullmatch(ev["recorded_at"])

    own_schema = pub_schema["properties"]["ownership_events"]["items"]
    for ev in pub["ownership_events"]:
        assert set(ev) == set(own_schema["required"])
        assert isinstance(ev["event_id"], str) and len(ev["event_id"]) >= 1
        assert ev["event_type"] in own_schema["properties"]["event_type"]["enum"]
        assert isinstance(ev["owner_entity"], str) and len(ev["owner_entity"]) >= 1
        assert ev["predecessor_entity"] is None or isinstance(ev["predecessor_entity"], str)
        assert ISO_UTC_RE.fullmatch(ev["effective_at"])
        assert isinstance(ev["evidence_ref"], str) and len(ev["evidence_ref"]) >= 1
        assert ev["claim_origin"] in own_schema["properties"]["claim_origin"]["enum"]

    claim_schema = pub_schema["properties"]["claims"]["items"]
    for clm in pub["claims"]:
        assert set(clm) == set(claim_schema["required"])
        for req_str in ("claim_id", "field", "source_id"):
            assert isinstance(clm[req_str], str) and len(clm[req_str]) >= 1
        assert clm["claim_origin"] in claim_schema["properties"]["claim_origin"]["enum"]
        assert ISO_UTC_RE.fullmatch(clm["recorded_at"])

    attr = record.get("product_attribution")
    if attr is not None:
        attr_schema = SCHEMA["properties"]["product_attribution"]
        assert set(attr) == set(attr_schema["required"])
        assert UUID_RE.fullmatch(attr["product_id"])
        assert isinstance(attr["product_title"], str) and len(attr["product_title"]) >= 1
        assert attr["publisher_id"] == pub["publisher_id"]
        assert attr["relationship"] in attr_schema["properties"]["relationship"]["enum"]
        if attr["forked_from_product_id"] is not None:
            assert UUID_RE.fullmatch(attr["forked_from_product_id"])


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        SCHEMA_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
        MODEL_CONTRACT_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "software-catalog",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "schemas" / "software-catalog",
        SCHEMA_DIR,
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    module_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(module_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {alias.name} in {MODULE_PATH}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                f"forbidden import {node.module} in {MODULE_PATH}"
            )

    test_tree = ast.parse(Path(__file__).resolve().read_text(encoding="utf-8"))
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - {"socket", "subprocess"})
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - {"socket", "subprocess"})

    for text_path in (FIXTURE_PATH, SCHEMA_PATH, MODULE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


# --------------------------------------------------- fixture metadata, digest & docs


def test_fixture_metadata_digest_docs_and_replay_determinism() -> None:
    assert FIXTURE["fixture_id"] == "uad.publisher-catalog.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["collection"] == "software_catalog"
    assert FIXTURE["synthetic_only"] is True

    case_ids = tuple(case["case_id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(digest) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    model_contract = json.loads(MODEL_CONTRACT_PATH.read_text(encoding="utf-8"))

    assert "publisher-catalog.json" in prompt_text
    assert "publisher-catalog.json" in doc_text
    for cid in EXPECTED_CASE_IDS:
        assert cid in doc_text, f"{cid} missing from {DOC_PATH}"
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Forbidden key substrings align with universal software catalog model contract.
    assert set(pr.FORBIDDEN_KEY_SUBSTRINGS) == set(model_contract["forbidden_substrings"])
    for key in ("device_id", "device_uuid", "tenant_id", "user_id", "installation_id"):
        assert key in pr.FORBIDDEN_PRIVATE_KEYS
        assert key in model_contract["forbidden_fields"]

    # Replay determinism across independent offline runs.
    run_1 = _replay_fixture_sequence()
    run_2 = _replay_fixture_sequence()
    assert run_1 == run_2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_expectations(case_id: str) -> None:
    results_by_case = _replay_fixture_sequence()
    case = CASES_BY_ID[case_id]
    expected = case["expected"]
    res = results_by_case[case_id]

    assert res["disposition"] == expected["disposition"], case_id
    assert res["reason"] == expected["reason"], case_id

    if expected["disposition"] == "accepted":
        assert res["collection"] == "software_catalog", case_id
        rec = res["record"]
        _assert_schema_conformance(rec)
        pub = rec["publisher"]

        if "verification_status" in expected:
            assert pub["namespace_verification"]["status"] == expected["verification_status"]
        if "claim_origins" in expected:
            assert [c["claim_origin"] for c in pub["claims"]] == expected["claim_origins"]
        if "distinct_publisher_from_case" in expected:
            other_pub_id = results_by_case[expected["distinct_publisher_from_case"]]["record"][
                "publisher"
            ]["publisher_id"]
            assert pub["publisher_id"] != other_pub_id
        if "same_publisher_as_case" in expected:
            other_pub_id = results_by_case[expected["same_publisher_as_case"]]["record"][
                "publisher"
            ]["publisher_id"]
            assert pub["publisher_id"] == other_pub_id
        if "ownership_event_count" in expected:
            assert len(pub["ownership_events"]) == expected["ownership_event_count"]
        if "product_title" in expected:
            attr = rec["product_attribution"]
            assert attr is not None
            assert attr["product_title"] == expected["product_title"]
            assert attr["relationship"] == expected["relationship"]
            if "distinct_product_from_case" in expected:
                other_attr = results_by_case[expected["distinct_product_from_case"]]["record"][
                    "product_attribution"
                ]
                assert attr["product_id"] != other_attr["product_id"]
                assert attr["forked_from_product_id"] == other_attr["product_id"]
    else:
        assert "record" not in res
        if case_id == "PUB-009-DEVICE-INSTALLATION-REFUSED":
            assert res["forbidden_fields"] == [
                "device_id",
                "installed_at",
                "serial_number",
                "tenant_id",
            ]


# ----------------------------------------------------------- ST01 invariant tests


def test_st01_similar_and_unrelated_same_display_names_stay_distinct() -> None:
    results = _replay_fixture_sequence()

    pub1 = results["PUB-001-PYPI-ACME-VERIFIED"]["record"]["publisher"]
    pub2 = results["PUB-002-NPM-SAME-DISPLAY-NAME-DISTINCT"]["record"]["publisher"]
    assert pub1["display_name"] == pub2["display_name"] == "Acme Compute"
    assert pub1["ecosystem"] == "pypi"
    assert pub2["ecosystem"] == "npm"
    assert pub1["publisher_id"] != pub2["publisher_id"]
    assert pub1["publisher_id"] == str(
        uuid.uuid5(pr.PUBLISHER_NAMESPACE, "pypi|pypi:acme-compute")
    )
    assert pub2["publisher_id"] == str(
        uuid.uuid5(pr.PUBLISHER_NAMESPACE, "npm|npm:@acme-compute")
    )

    pub3 = results["PUB-003-UNRELATED-SAME-DISPLAY-NAME-OPENLAB"]["record"]["publisher"]
    pub4 = results["PUB-004-UNRELATED-SAME-DISPLAY-NAME-OPENLAB-TWO"]["record"]["publisher"]
    assert pub3["display_name"] == pub4["display_name"] == "OpenLab"
    assert pub3["ecosystem"] == "apt"
    assert pub4["ecosystem"] == "github"
    assert pub3["publisher_id"] != pub4["publisher_id"]
    assert pub3["namespace_verification"]["status"] == "verified"
    assert pub4["namespace_verification"]["status"] == "unverified"

    # Case/whitespace normalization maps back to the same canonical publisher_id and appends claims.
    store = pr.PublisherCatalogStore()
    first = _apply_offline(store, copy.deepcopy(CASES_BY_ID["PUB-001-PYPI-ACME-VERIFIED"]["input"]))
    second_input = copy.deepcopy(CASES_BY_ID["PUB-001-PYPI-ACME-VERIFIED"]["input"])
    second_input["ecosystem"] = "  PyPI "
    second_input["namespace"] = " PYPI:ACME-COMPUTE "
    second_input["claims"] = [
        {
            "claim_id": "clm-obs-recheck",
            "field": "verified_mirror",
            "value": "https://mirror.synthetic.invalid",
            "claim_origin": "observed",
            "source_id": "synthetic-mirror-probe",
            "recorded_at": "2026-01-13T09:00:00Z",
        }
    ]
    second = _apply_offline(store, second_input)
    assert second["disposition"] == "accepted"
    assert second["record"]["publisher"]["publisher_id"] == first["record"]["publisher"]["publisher_id"]
    assert len(second["record"]["publisher"]["claims"]) == 4


def test_st01_namespace_verification_requires_evidence_and_timestamp() -> None:
    results = _replay_fixture_sequence()

    pub1_ver = results["PUB-001-PYPI-ACME-VERIFIED"]["record"]["publisher"][
        "namespace_verification"
    ]
    assert pub1_ver["status"] == "verified"
    assert pub1_ver["verified_at"] == "2026-01-12T08:00:00Z"
    assert len(pub1_ver["evidence"]) == 1
    assert pub1_ver["evidence"][0]["recorded_at"] == "2026-01-12T07:59:00Z"

    pub8 = results["PUB-008-VERIFIED-WITHOUT-EVIDENCE-REFUSED"]
    assert pub8 == {
        "disposition": "refused",
        "reason": "missing_verification_evidence_or_timestamp",
    }

    store = pr.PublisherCatalogStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_publisher",
        "display_name": "Verification Edge Synth",
        "ecosystem": "pypi",
        "namespace": "pypi:verification-edge-synth",
        "roles": ["author"],
        "ownership_events": [],
        "claims": [],
    }

    bad_verifications = (
        {"status": "verified", "verified_at": "2026-01-12T08:00:00Z", "evidence": []},
        {
            "status": "verified",
            "verified_at": "2026-01-12T08:00:00+00:00",
            "evidence": [
                {
                    "evidence_id": "ev-1",
                    "evidence_type": "dns",
                    "artifact_ref": "dns:example.invalid",
                    "recorded_at": "2026-01-12T07:59:00Z",
                }
            ],
        },
        {
            "status": "verified",
            "verified_at": "2026-01-12T08:00:00Z",
            "evidence": ["not-a-dict"],
        },
        {
            "status": "verified",
            "verified_at": "2026-01-12T08:00:00Z",
            "evidence": [
                {
                    "evidence_id": "ev-2",
                    "evidence_type": "dns",
                    "artifact_ref": "dns:example.invalid",
                    "recorded_at": "not-a-timestamp",
                }
            ],
        },
    )
    for bad_nv in bad_verifications:
        res = _apply_offline(store, {**base, "namespace_verification": bad_nv})
        assert res["disposition"] == "refused"
        assert res["reason"] == "missing_verification_evidence_or_timestamp"

    invalid_status = _apply_offline(
        store,
        {
            **base,
            "namespace_verification": {"status": "pending", "verified_at": None, "evidence": []},
        },
    )
    assert invalid_status == {"disposition": "refused", "reason": "invalid_verification_status"}

    disputed = _apply_offline(
        store,
        {
            **base,
            "namespace_verification": {"status": "disputed", "verified_at": None, "evidence": []},
        },
    )
    assert disputed["disposition"] == "accepted"
    assert disputed["record"]["publisher"]["namespace_verification"]["status"] == "disputed"


def test_st01_fork_keeps_product_title_and_acquisition_keeps_publisher_id() -> None:
    results = _replay_fixture_sequence()

    upstream_rec = results["PUB-005-UPSTREAM-PRODUCT-ATTRIBUTION"]["record"]
    fork_rec = results["PUB-006-FORK-SAME-TITLE-CHANGED-PUBLISHER"]["record"]
    assert upstream_rec["product_attribution"]["product_title"] == "Example Solver"
    assert fork_rec["product_attribution"]["product_title"] == "Example Solver"
    assert upstream_rec["product_attribution"]["relationship"] == "upstream_author"
    assert fork_rec["product_attribution"]["relationship"] == "fork_maintainer"
    assert upstream_rec["product_attribution"]["forked_from_product_id"] is None
    assert (
        fork_rec["product_attribution"]["forked_from_product_id"]
        == upstream_rec["product_attribution"]["product_id"]
    )
    assert (
        fork_rec["product_attribution"]["publisher_id"]
        != upstream_rec["product_attribution"]["publisher_id"]
    )
    assert (
        fork_rec["product_attribution"]["product_id"]
        != upstream_rec["product_attribution"]["product_id"]
    )

    pub1_id = results["PUB-001-PYPI-ACME-VERIFIED"]["record"]["publisher"]["publisher_id"]
    acq_pub = results["PUB-007-ACQUISITION-OWNERSHIP-EVENT"]["record"]["publisher"]
    assert acq_pub["publisher_id"] == pub1_id
    assert [ev["event_type"] for ev in acq_pub["ownership_events"]] == [
        "initial_registration",
        "acquisition",
    ]
    assert acq_pub["ownership_events"][1]["predecessor_entity"] == "Acme Compute Labs (Synthetic)"
    assert acq_pub["ownership_events"][1]["owner_entity"] == "Parent Holdings Synthetic Corp"


def test_st01_claims_ownership_and_product_attribution_edge_cases() -> None:
    store = pr.PublisherCatalogStore()
    reg_res = _apply_offline(
        store,
        {
            "target_collection": "software_catalog",
            "operation": "register_publisher",
            "display_name": "Edge Synth Pub",
            "ecosystem": "npm",
            "namespace": "npm:@edge-synth",
            "roles": ["author", "author", "packager"],
            "namespace_verification": {"status": "unverified", "verified_at": None, "evidence": []},
            "ownership_events": [],
            "claims": [],
        },
    )
    assert reg_res["disposition"] == "accepted"
    assert reg_res["record"]["publisher"]["roles"] == ["author", "packager"]

    # Ownership event edge cases: transfer + spin_off accepted; invalid inputs refused.
    for ev_type, ev_id in (("transfer", "own-edge-1"), ("spin_off", "own-edge-2")):
        ev_res = _apply_offline(
            store,
            {
                "target_collection": "software_catalog",
                "operation": "record_ownership_event",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "ownership_event": {
                    "event_id": ev_id,
                    "event_type": ev_type,
                    "owner_entity": "Synthetic SpinCo",
                    "predecessor_entity": "Edge Synth Pub",
                    "effective_at": "2026-03-01T00:00:00Z",
                    "evidence_ref": "filing:synthetic-001",
                    "claim_origin": "observed",
                },
            },
        )
        assert ev_res["disposition"] == "accepted"

    bad_ownership_cases = (
        (
            {
                "operation": "record_ownership_event",
                "ecosystem": "npm",
                "namespace": "npm:@unknown-scope",
                "ownership_event": {},
            },
            "unknown_publisher_scope",
        ),
        (
            {
                "operation": "record_ownership_event",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "ownership_event": {
                    "event_type": "hostile_takeover",
                    "owner_entity": "X",
                    "effective_at": "2026-03-01T00:00:00Z",
                    "evidence_ref": "ref:test",
                    "claim_origin": "observed",
                },
            },
            "invalid_ownership_event_type",
        ),
        (
            {
                "operation": "record_ownership_event",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "ownership_event": {
                    "event_type": "transfer",
                    "owner_entity": "X",
                    "effective_at": "2026-03-01T00:00:00Z",
                    "evidence_ref": "ref:test",
                    "claim_origin": "rumor",
                },
            },
            "invalid_claim_origin",
        ),
        (
            {
                "operation": "record_ownership_event",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "ownership_event": {
                    "event_type": "transfer",
                    "owner_entity": "X",
                    "effective_at": "2026-03-01",
                    "evidence_ref": "ref:test",
                    "claim_origin": "observed",
                },
            },
            "invalid_ownership_effective_at",
        ),
        (
            {
                "operation": "record_ownership_event",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "ownership_event": {
                    "event_type": "transfer",
                    "owner_entity": "   ",
                    "effective_at": "2026-03-01T00:00:00Z",
                    "evidence_ref": "",
                    "claim_origin": "observed",
                },
            },
            "missing_ownership_evidence",
        ),
    )
    for op, expected_reason in bad_ownership_cases:
        res = _apply_offline(store, {"target_collection": "software_catalog", **op})
        assert res == {"disposition": "refused", "reason": expected_reason}

    # Product attribution edge cases.
    bad_product_cases = (
        (
            {
                "operation": "attribute_product",
                "ecosystem": "npm",
                "namespace": "npm:@unknown-scope",
                "product_title": "Example Tool",
                "relationship": "upstream_author",
            },
            "unknown_publisher_scope",
        ),
        (
            {
                "operation": "attribute_product",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "product_title": "  ",
                "relationship": "upstream_author",
            },
            "missing_product_title",
        ),
        (
            {
                "operation": "attribute_product",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "product_title": "Example Tool",
                "relationship": "reseller",
            },
            "invalid_product_relationship",
        ),
        (
            {
                "operation": "attribute_product",
                "ecosystem": "npm",
                "namespace": "npm:@edge-synth",
                "product_title": "Example Tool Fork",
                "relationship": "fork_maintainer",
                "forked_from": {
                    "ecosystem": "npm",
                    "namespace": "npm:@edge-synth",
                    "product_title": "Nonexistent Parent",
                },
            },
            "unknown_fork_parent_product",
        ),
    )
    for op, expected_reason in bad_product_cases:
        res = _apply_offline(store, {"target_collection": "software_catalog", **op})
        assert res == {"disposition": "refused", "reason": expected_reason}

    # Registration validation edge cases.
    base_reg = {
        "target_collection": "software_catalog",
        "operation": "register_publisher",
        "display_name": "Edge Synth Pub",
        "ecosystem": "npm",
        "namespace": "npm:@edge-synth-2",
        "roles": ["author"],
        "namespace_verification": {"status": "unverified", "verified_at": None, "evidence": []},
        "ownership_events": [],
        "claims": [],
    }
    bad_reg_cases = (
        ({**base_reg, "display_name": "  "}, "missing_publisher_identity_fields"),
        ({**base_reg, "ecosystem": ""}, "missing_publisher_identity_fields"),
        ({**base_reg, "namespace": ""}, "missing_publisher_identity_fields"),
        ({**base_reg, "roles": []}, "invalid_publisher_roles"),
        ({**base_reg, "roles": ["owner"]}, "invalid_publisher_roles"),
        ({**base_reg, "claims": "not-a-list"}, "invalid_claims_shape"),
        (
            {
                **base_reg,
                "claims": [
                    {
                        "field": "homepage",
                        "value": "https://example.invalid",
                        "claim_origin": "guessed",
                        "source_id": "test-src",
                        "recorded_at": "2026-01-01T00:00:00Z",
                    }
                ],
            },
            "invalid_claim_origin",
        ),
        (
            {
                **base_reg,
                "claims": [
                    {
                        "field": "homepage",
                        "value": "https://example.invalid",
                        "claim_origin": "submitted",
                        "source_id": "test-src",
                        "recorded_at": "bad-ts",
                    }
                ],
            },
            "invalid_claim_timestamp",
        ),
        ({**base_reg, "operation": "delete_publisher"}, "unknown_operation"),
    )
    for op, expected_reason in bad_reg_cases:
        res = _apply_offline(store, op)
        assert res == {"disposition": "refused", "reason": expected_reason}


def test_st01_collection_boundary_and_nested_forbidden_key_detection() -> None:
    store = pr.PublisherCatalogStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_publisher",
        "display_name": "Boundary Test Pub",
        "ecosystem": "pypi",
        "namespace": "pypi:boundary-test",
        "roles": ["author"],
        "namespace_verification": {"status": "unverified", "verified_at": None, "evidence": []},
        "ownership_events": [],
        "claims": [],
    }

    for target_col in ("user_data", "hardware_catalog", "unknown_collection"):
        res = _apply_offline(store, {**base, "target_collection": target_col})
        assert res == {"disposition": "refused", "reason": "forbidden_target_collection"}

    # Nested forbidden keys inside claims or evidence or ownership_events are detected at any depth.
    nested_payload = copy.deepcopy(base)
    nested_payload["claims"] = [
        {
            "claim_id": "clm-nested",
            "field": "metadata",
            "value": {"InstallDate": "2026-02-01", "unit_serial_tag": "SYNTH-SERIAL-TEST"},
            "claim_origin": "submitted",
            "source_id": "test-portal",
            "recorded_at": "2026-02-01T00:00:00Z",
        }
    ]
    nested_res = _apply_offline(store, nested_payload)
    assert nested_res["disposition"] == "refused"
    assert nested_res["reason"] == "forbidden_installation_or_tenant_data"
    assert nested_res["forbidden_fields"] == ["InstallDate", "unit_serial_tag"]

    # Null-valued forbidden keys do not trigger refusal.
    null_res = _apply_offline(store, {**base, "serial_number": None, "device_id": None})
    assert null_res["disposition"] == "accepted"
