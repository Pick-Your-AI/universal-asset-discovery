"""Offline computational capability contract for
docs/planning/e01/compute-requirements.md (#186).

Machine-checks the capability vocabulary (positive, negative and unknown
states with evidence reference and metric validity) and exercises the
classifier: stale driver state, CPU flags absent from the source and
unsupported backends are recognized separately; discovery never launches
benchmarks. Standard library only (Python 3.12+); no network, no secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

COMPUTE_DOC = ROOT / "docs" / "planning" / "e01" / "compute-requirements.md"

SUPPORTED_BACKENDS = frozenset({"cuda", "opencl", "metal", "cpu", "rocm"})
FRESHNESS_WINDOW_DAYS = 30
LATEST_DRIVER = {"cuda": "570.0", "metal": "3.2", "opencl": "3.0"}


@dataclass
class CapabilityRow:
    capability: str
    definition: str
    allowed_states: str
    evidence_reference: str
    metric_validity: str


def parse_manifest(document: Path) -> list[CapabilityRow]:
    text = document.read_text(encoding="utf-8")
    match = re.search(r"<!-- compute-manifest\n(.*?)\n-->", text, re.DOTALL)
    assert match is not None, "compute-manifest block missing"
    rows: list[CapabilityRow] = []
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        capability, definition, states, evidence, validity = line.split("|")
        rows.append(CapabilityRow(capability.strip(), definition.strip(), states.strip(),
                                  evidence.strip(), validity.strip()))
    return rows


def load_rows() -> list[CapabilityRow]:
    return parse_manifest(COMPUTE_DOC)


# ---------------------------------------------------------------- classifier

@dataclass
class CapabilityClassifier:
    """Classifies capability observations; never launches anything."""

    def classify(self, observation: dict) -> dict:
        capability = observation.get("capability")
        state = observation.get("state")
        evidence = observation.get("evidence")
        metric = observation.get("metric")
        if capability not in {"isa-support", "os-driver-visibility",
                              "operational-capacity", "active-benchmarking"}:
            return {"disposition": "refused", "reason": "unknown_capability"}
        if not evidence or not metric:
            return {"disposition": "refused", "reason": "invalid_shape"}
        if capability == "active-benchmarking":
            # Discovery never launches benchmarks.
            return {"disposition": "accepted", "reason": "ok", "state": "negative"}
        backend = observation.get("backend")
        if backend is not None and backend not in SUPPORTED_BACKENDS:
            return {"disposition": "accepted", "reason": "ok", "state": "unsupported_backend"}
        if state == "stale_driver_state":
            return {"disposition": "accepted", "reason": "ok", "state": "unknown",
                    "sub_state": "stale_driver_state"}
        if state == "flags_absent_from_source":
            return {"disposition": "accepted", "reason": "ok", "state": "unknown",
                    "sub_state": "flags_absent_from_source"}
        if state not in ("positive", "negative", "unknown"):
            return {"disposition": "refused", "reason": "invalid_state"}
        return {"disposition": "accepted", "reason": "ok", "state": state}


def recognize_driver_state(driver_version: str, backend: str, evidence_age_days: int) -> str:
    latest = LATEST_DRIVER.get(backend)
    if latest is None:
        return "unknown"
    if evidence_age_days > FRESHNESS_WINDOW_DAYS:
        return "stale_driver_state"
    if driver_version < latest:
        return "stale_driver_state"
    return "positive"


# ---------------------------------------------------------------- contract tests

def test_capability_vocabulary() -> None:
    rows = load_rows()
    names = [row.capability for row in rows]
    for expected in ("isa-support", "os-driver-visibility", "operational-capacity", "active-benchmarking"):
        assert expected in names, f"missing capability {expected}"
    for row in rows:
        assert any(state in row.allowed_states for state in ("positive", "negative", "unknown")), row.capability
        assert row.evidence_reference, row.capability
        assert row.metric_validity, row.capability


def test_stale_driver_state_recognized() -> None:
    # Old evidence alone makes the state unknown.
    assert recognize_driver_state("570.0", "cuda", 90) == "stale_driver_state"
    # A behind-the-latest driver is stale even with fresh evidence.
    assert recognize_driver_state("535.0", "cuda", 5) == "stale_driver_state"
    assert recognize_driver_state("570.0", "cuda", 5) == "positive"
    classifier = CapabilityClassifier()
    result = classifier.classify({
        "capability": "os-driver-visibility", "state": "stale_driver_state",
        "evidence": {"ref": "ev-1"}, "metric": {"name": "driver_version", "unit": "version"},
    })
    assert result["state"] == "unknown"
    assert result["sub_state"] == "stale_driver_state"


def test_cpu_flags_absent_from_source() -> None:
    classifier = CapabilityClassifier()
    result = classifier.classify({
        "capability": "isa-support", "state": "flags_absent_from_source",
        "evidence": {"ref": "source-listing-1"}, "metric": {"name": "avx512", "unit": "flag"},
    })
    assert result["state"] == "unknown"
    assert result["sub_state"] == "flags_absent_from_source"


def test_unsupported_backend_recognized_separately() -> None:
    classifier = CapabilityClassifier()
    result = classifier.classify({
        "capability": "operational-capacity", "state": "positive",
        "evidence": {"ref": "ev-2"}, "metric": {"name": "cores", "unit": "count"},
        "backend": "webgpu",
    })
    assert result["state"] == "unsupported_backend"
    supported = classifier.classify({
        "capability": "operational-capacity", "state": "positive",
        "evidence": {"ref": "ev-2"}, "metric": {"name": "cores", "unit": "count"},
        "backend": "cuda",
    })
    assert supported["state"] == "positive"


def test_no_launch_in_discovery() -> None:
    classifier = CapabilityClassifier()
    result = classifier.classify({
        "capability": "active-benchmarking", "state": "positive",
        "evidence": {"ref": "never"}, "metric": {"name": "gflops", "unit": "FLOPS"},
    })
    assert result["state"] == "negative"
    for op in ("launch_benchmark", "run_benchmark", "measure"):
        refused = classifier.classify({"capability": op, "state": "positive",
                                       "evidence": {"ref": "x"}, "metric": {"name": "m", "unit": "u"}})
        assert refused["disposition"] == "refused"
        assert refused["reason"] == "unknown_capability"


def test_evidence_and_metric_validity_required() -> None:
    classifier = CapabilityClassifier()
    missing = classifier.classify({"capability": "isa-support", "state": "positive"})
    assert missing["disposition"] == "refused"
    assert missing["reason"] == "invalid_shape"


def test_no_network_and_no_secrets() -> None:
    doc_text = COMPUTE_DOC.read_text(encoding="utf-8").lower()
    for needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert needle not in doc_text, f"document carries network primitive {needle}"
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "socket" not in stripped and "urllib" not in stripped and "requests" not in stripped, stripped
    for row in load_rows():
        for field_value in (row.capability, row.definition, row.allowed_states,
                            row.evidence_reference, row.metric_validity):
            lowered = field_value.lower()
            for needle in ("password", "secret", "api_key", "token"):
                assert needle not in lowered, f"{row.capability} carries secret-bearing word {needle!r}"
