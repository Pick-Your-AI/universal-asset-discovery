"""Offline tests for the BOINC source attribution contract (#372)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGES_DIR = REPO_ROOT / "packages"
OBS_NORM_DIR = Path(__file__).resolve().parents[1] / "observation-normalization"
for directory in (HERE, str(PACKAGES_DIR), str(OBS_NORM_DIR)):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from boinc_attribution import (  # noqa: E402
    BOINC_PINNED_REVISION,
    SENSITIVE_FIELDS,
    GPU_CAPABILITY_VALIDITY,
    BENCHMARK_VALIDITY,
    _redact_sensitive,
    assert_no_sensitive_fields,
    attribute_boinc,
    merge_attribution,
)
from boinc_normalize import extract_claims  # noqa: E402
from uad_provenance.source_provenance import match_id, sha256  # noqa: E402

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e04" / "attribution.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["pinned_revision"] == BOINC_PINNED_REVISION
    assert fixture["read_method"] == "gui_rpc.get_host_info"
    assert SENSITIVE_FIELDS == set(fixture["sensitive_fields"])
    assert GPU_CAPABILITY_VALIDITY == fixture["gpu_capability_validity"]
    assert BENCHMARK_VALIDITY == fixture["benchmark_validity"]


def test_attribute_gpu_and_benchmark() -> None:
    fixture = _load_fixture()
    case = fixture["cases"][0]
    attribution = attribute_boinc(
        case["host_info"],
        tenant_id=case["context"]["tenant_id"],
        source_id=case["context"]["source_id"],
        source_record_id=case["context"]["source_record_id"],
        read_method=case["context"].get("read_method", "gui_rpc.get_host_info"),
    )

    expected = case["expected"]
    assert attribution["source"] == expected["source"]
    assert attribution["source_version"] == expected["source_revision"]
    assert attribution["read_method"] == expected["read_method"]
    assert attribution["confidence"] == expected["confidence"]
    assert attribution["claims"]["gpu.coprocessors"]["validity"] == expected["gpu_validity"]
    assert attribution["claims"]["benchmarks.fpops"]["validity"] == expected["benchmark_validity"]


def test_lineage_trace_matches_original_digests() -> None:
    fixture = _load_fixture()
    case = fixture["cases"][0]
    ctx = case["context"]

    attribution = attribute_boinc(
        case["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method="gui_rpc.get_host_info",
    )

    raw_digest = sha256(case["host_info"].encode("utf-8"))
    assert attribution["raw_digest"] == raw_digest
    assert attribution["match_id"] == match_id(
        ctx["tenant_id"], ctx["source_id"], ctx["source_record_id"], raw_digest
    )
    assert attribution["lineage"][0] == raw_digest
    assert attribution["evidence_ref"]["digest"] == raw_digest

    projection, _ = _redact_sensitive(extract_claims(case["host_info"]))
    projection_digest = sha256(
        json.dumps(projection, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    assert attribution["projection_digest"] == projection_digest
    assert attribution["lineage"][1] == projection_digest


def test_sensitive_fields_excluded_from_normalized_output() -> None:
    fixture = _load_fixture()
    case = fixture["cases"][0]

    claims = extract_claims(case["host_info"])
    assert_no_sensitive_fields(claims)  # must not raise

    projection, redacted = _redact_sensitive(claims)
    assert redacted == []  # #370 never extracts host_cpid
    dumped = json.dumps(projection)
    assert "host_cpid" not in dumped
    assert "synthetic-cpid-value" not in dumped


def test_redact_sensitive_direct() -> None:
    redacted, paths = _redact_sensitive({"host": {"host_cpid": "leak", "os_name": "Linux"}})
    assert redacted["host"]["host_cpid"] == {"redacted": True}
    assert redacted["host"]["os_name"] == "Linux"
    assert paths == ["host.host_cpid"]


def test_merge_attribution_does_not_overwrite() -> None:
    envelope = {
        "normalized_value": {
            "host": {"os_name": {"value": "Linux", "unit": None, "unverified": True}},
            "attribution": {"existing": "keep-me"},
        }
    }
    attribution = {"source": "boinc", "confidence": "unverified"}
    merged = merge_attribution(envelope, attribution)

    assert merged["normalized_value"]["host"]["os_name"]["value"] == "Linux"
    assert merged["normalized_value"]["attribution"] == {"existing": "keep-me"}


def test_reject_invalid_type() -> None:
    try:
        attribute_boinc(
            12345,
            tenant_id="t",
            source_id="s",
            source_record_id="r",
            read_method="m",
        )
    except ValueError:
        pass
    else:
        raise AssertionError("non-string raw_xml must raise ValueError")
