"""Tests for packages/uad_software_capability_detection/.

Covers UAD-E03-WP06-T01: the passive source adapter fixture for package,
platform and installation occurrences; duplicate entries collapse, side-
by-side versions are reported with public roots, the absent API returns an
empty result, private user paths are never listed, unauthorized sources are
refused, and inaccessible sources/aliases are never confused with removal.
Table-driven over tests/fixtures/planning/e03/software-detection.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from uad_software_capability_detection import (
    Occurrence,
    SoftwareCapabilityDetector,
    SoftwareDetectionError,
    is_private_user_path,
    load_document,
    validate_document,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "software-detection.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _detector(case: dict, *, alias: tuple[str, str] | None = None) -> SoftwareCapabilityDetector:
    detector = SoftwareCapabilityDetector()
    if alias is not None:
        detector.add_alias(*alias)
    for entry in case["occurrences"]:
        detector.ingest(Occurrence(**entry))
    return detector


def test_basic_package_detection() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-01-basic-package")
    detector = _detector(case)
    result = detector.detect("synthetic-viewer", "darwin")
    expected = case["expected"]
    assert result.installed_versions == tuple(expected["installed_versions"])
    assert result.side_by_side == tuple(tuple(pair) for pair in expected["side_by_side"])
    assert result.occurrence_count == expected["occurrence_count"]
    assert result.source_namespaces == tuple(expected["source_namespaces"])


def test_duplicate_entries_collapse_into_one_version() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-02-duplicate-entries")
    detector = _detector(case)
    result = detector.detect("synthetic-viewer", "darwin")
    expected = case["expected"]
    assert result.installed_versions == tuple(expected["installed_versions"])
    assert result.side_by_side == ()
    assert result.occurrence_count == expected["occurrence_count"]


def test_side_by_side_versions_with_public_roots() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-03-side-by-side-versions")
    detector = _detector(case)
    result = detector.detect("synthetic-runtime", "darwin")
    expected = case["expected"]
    assert result.installed_versions == tuple(expected["installed_versions"])
    assert result.side_by_side == tuple(tuple(pair) for pair in expected["side_by_side"])
    assert result.occurrence_count == expected["occurrence_count"]


def test_absent_api_returns_empty_result_not_an_error() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-04-absent-api")
    detector = _detector(case)
    expected = case["expected"]
    result = detector.detect(expected["absent_package"], "darwin")
    assert result.installed_versions == ()
    assert result.side_by_side == ()
    assert result.occurrence_count == expected["occurrence_count"]
    assert result.source_namespaces == ()


def test_private_user_paths_are_redacted_and_never_listed() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-05-private-user-paths-redacted")
    detector = _detector(case)
    result = detector.detect("synthetic-viewer", "darwin")
    expected = case["expected"]
    assert result.installed_versions == tuple(expected["installed_versions"])
    assert result.side_by_side == tuple(tuple(pair) for pair in expected["side_by_side"])
    document = json.dumps(detector.to_document(), sort_keys=True)
    assert "/Users/alice" not in document
    assert is_private_user_path("/Users/alice/Downloads/x") is True
    assert is_private_user_path("/opt/public/x") is False
    assert validate_document(detector.to_document()) == []


def test_unauthorized_source_is_refused() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-06-unauthorized-source")
    with pytest.raises(SoftwareDetectionError, match="unauthorized_source:rogue-scanner"):
        _detector(case)


def test_inaccessible_source_is_not_removal() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-07-inaccessible-source-not-removal")
    detector = _detector(case)
    detector.mark_source_inaccessible("synthetic-package-query")
    result = detector.detect("synthetic-viewer", "darwin")
    expected = case["expected"]
    assert result.installed_versions == tuple(expected["installed_versions"])
    assert result.sources_inaccessible == tuple(expected["sources_inaccessible"])
    assert result.occurrence_count == expected["occurrence_count"]
    assert detector.source_status()["synthetic-package-query"] == "inaccessible"


def test_alias_resolves_without_removal_inference() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-08-alias-resolves-to-canonical")
    detector = _detector(case, alias=("legacy-scanner", "synthetic-app-inventory"))
    result = detector.detect("synthetic-viewer", "darwin")
    expected = case["expected"]
    assert result.source_namespaces == tuple(expected["source_namespaces"])
    assert result.installed_versions == tuple(expected["installed_versions"])


def test_document_round_trip_is_lossless_and_clean() -> None:
    case = next(c for c in CASES if c["case_id"] == "sd-03-side-by-side-versions")
    detector = _detector(case)
    document = detector.to_document()
    assert validate_document(document) == []
    rebuilt = load_document(copy.deepcopy(document))
    assert rebuilt.to_document() == document


def test_malformed_inputs_fail_closed() -> None:
    detector = SoftwareCapabilityDetector()
    with pytest.raises(SoftwareDetectionError, match="package must be"):
        detector.ingest(Occurrence("", "1.0.0", "darwin", "synthetic-package-query", None))
    with pytest.raises(SoftwareDetectionError, match="must be an Occurrence"):
        detector.ingest("not-an-occurrence")
    with pytest.raises(SoftwareDetectionError, match="not an authorized source"):
        detector.add_alias("alias-x", "rogue-scanner")
    with pytest.raises(SoftwareDetectionError, match="document must be an object"):
        load_document("not-a-document")
