"""Offline contract tests for UAD-E03-WP06-T02 (#303) and UAD-E03-WP06-T02-ST01 (#333).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/software-detection.json` against the software
capability detection contract (`packages/uad_software_capability_detection/software_capability_detection.py`
and `docs/planning/e03/software-detection.md`):
- Preserved T01 `cases` (`sd-01-basic-package` through `sd-08-alias-resolves-to-canonical`)
- Duplicate entries collapse into sorted unique `installed_versions` while
  preserving raw `occurrence_count`
- Side-by-side versions and dual public roots report distinct `(version, public_root)` pairs
- Absent API returns an empty `DetectionResult` instead of an error or removal inference
- Private user path prefixes (`/Users/`, `/home/`, `~/`, `/private/`, `C:\\Users\\`,
  `\\Users\\`) redact to `None` on ingest and are rejected by `validate_document`
- Unauthorized sources and aliases targeting unauthorized namespaces fail closed
- Inaccessible sources preserve existing occurrences without implying removal
- Platform isolation, unsupported-platform boundary (`live_pass=False`),
  malformed inputs, and lossless document round-trip

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "software-detection.json"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "software-detection.md"
POINTER_README_PATH = (
    ROOT / "packages" / "agent-runtime" / "software-capability-detection" / "README.md"
)
MODULE_PATH = (
    ROOT / "packages" / "uad_software_capability_detection" / "software_capability_detection.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_software_capability_detection"
    / "tests"
    / "test_software_capability_detection.py"
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)

_REQUIRED_T01_CASE_IDS = (
    "sd-01-basic-package",
    "sd-02-duplicate-entries",
    "sd-03-side-by-side-versions",
    "sd-04-absent-api",
    "sd-05-private-user-paths-redacted",
    "sd-06-unauthorized-source",
    "sd-07-inaccessible-source-not-removal",
    "sd-08-alias-resolves-to-canonical",
)


def _load_detection_module() -> Any:
    """Load the parent T01 module with sys.modules registered pre-exec."""
    mod_name = "e03_wp06_t01_software_capability_detection"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sd = _load_detection_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _core_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["cases"] if c["case_id"] == case_id)


def _acceptance_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["acceptance_cases"] if c["case_id"] == case_id)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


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


def _assert_raises(
    exc_type: type[BaseException], match: str, fn: Any, *args: Any, **kwargs: Any
) -> None:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        assert match in str(exc), f"Expected {match!r} in error {str(exc)!r}"
        return
    raise AssertionError(f"Expected {exc_type.__name__} matching {match!r}, but no exception raised")


def _build_detector_from_occurrences(
    occurrences: list[dict[str, Any]],
    *,
    aliases: dict[str, str] | None = None,
    inaccessible_sources: list[str] | None = None,
) -> Any:
    detector = sd.SoftwareCapabilityDetector()
    for alias, canonical in (aliases or {}).items():
        detector.add_alias(alias, canonical)
    for entry in occurrences:
        detector.ingest(sd.Occurrence(**entry))
    for namespace in inaccessible_sources or []:
        detector.mark_source_inaccessible(namespace)
    return detector


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unexpected_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert POINTER_README_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "packages" / "agent-runtime" / "software-capability-detection",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "software-detection.v1"
    assert fixture["schema_version"] == sd.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E03-WP06-T02"
    assert fixture["issue"] == 303
    assert fixture["parent"] == {"id": "UAD-E03-WP06", "issue": 100}
    assert fixture["subtask"] == {"id": "UAD-E03-WP06-T02-ST01", "issue": 333}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["passive_discovery_only"] is True
    assert pre["compute_participation_requires_separate_opt_in"] is True
    assert tuple(pre["authorized_sources"]) == sd.AUTHORIZED_SOURCES
    assert tuple(pre["private_path_prefixes"]) == sd.PRIVATE_PATH_PREFIXES

    arch = fixture["architectural_constraints"]
    assert arch["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_specific_records_collection"] == "user_data"
    assert arch["preserve_source_payload_lineage"] is True
    assert arch["keep_unverified_fields_explicit"] is True
    assert arch["separate_compute_opt_in_required"] is True

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, f"Forbidden secret pattern found: {pattern}"

    for value in _walk_strings(fixture["acceptance_cases"]):
        assert not sd.is_private_user_path(value) or value.startswith("/Users/alice/")


def test_documentation_covers_core_cases_and_fixture_reference() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    readme_text = POINTER_README_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e03/software-detection.json" in doc_text
    assert "tests/fixtures/planning/e03/software-detection.json" in readme_text
    for case_id in _REQUIRED_T01_CASE_IDS:
        assert case_id in doc_text, f"Missing {case_id} in software-detection.md"


# ------------------------------------------------------------------ preserved T01 cases


def test_preserved_t01_cases_present_and_valid() -> None:
    fixture = _load_fixture()
    case_ids = [c["case_id"] for c in fixture["cases"]]
    assert tuple(case_ids) == _REQUIRED_T01_CASE_IDS

    # sd-01-basic-package
    c1 = _core_case(fixture, "sd-01-basic-package")
    d1 = _build_detector_from_occurrences(c1["occurrences"])
    r1 = d1.detect("synthetic-viewer", "darwin")
    assert r1.installed_versions == tuple(c1["expected"]["installed_versions"])
    assert r1.side_by_side == tuple(tuple(p) for p in c1["expected"]["side_by_side"])
    assert r1.occurrence_count == c1["expected"]["occurrence_count"]
    assert r1.source_namespaces == tuple(c1["expected"]["source_namespaces"])

    # sd-02-duplicate-entries
    c2 = _core_case(fixture, "sd-02-duplicate-entries")
    d2 = _build_detector_from_occurrences(c2["occurrences"])
    r2 = d2.detect("synthetic-viewer", "darwin")
    assert r2.installed_versions == tuple(c2["expected"]["installed_versions"])
    assert r2.side_by_side == ()
    assert r2.occurrence_count == c2["expected"]["occurrence_count"]

    # sd-03-side-by-side-versions
    c3 = _core_case(fixture, "sd-03-side-by-side-versions")
    d3 = _build_detector_from_occurrences(c3["occurrences"])
    r3 = d3.detect("synthetic-runtime", "darwin")
    assert r3.installed_versions == tuple(c3["expected"]["installed_versions"])
    assert r3.side_by_side == tuple(tuple(p) for p in c3["expected"]["side_by_side"])
    assert r3.occurrence_count == c3["expected"]["occurrence_count"]

    # sd-04-absent-api
    c4 = _core_case(fixture, "sd-04-absent-api")
    d4 = _build_detector_from_occurrences(c4["occurrences"])
    r4 = d4.detect(c4["expected"]["absent_package"], "darwin")
    assert r4.installed_versions == ()
    assert r4.side_by_side == ()
    assert r4.occurrence_count == 0

    # sd-05-private-user-paths-redacted
    c5 = _core_case(fixture, "sd-05-private-user-paths-redacted")
    d5 = _build_detector_from_occurrences(c5["occurrences"])
    r5 = d5.detect("synthetic-viewer", "darwin")
    assert r5.installed_versions == tuple(c5["expected"]["installed_versions"])
    assert r5.side_by_side == tuple(tuple(p) for p in c5["expected"]["side_by_side"])
    assert "/Users/alice" not in json.dumps(d5.to_document(), sort_keys=True)

    # sd-06-unauthorized-source
    c6 = _core_case(fixture, "sd-06-unauthorized-source")
    _assert_raises(
        sd.SoftwareDetectionError,
        c6["expected"]["error"],
        _build_detector_from_occurrences,
        c6["occurrences"],
    )

    # sd-07-inaccessible-source-not-removal
    c7 = _core_case(fixture, "sd-07-inaccessible-source-not-removal")
    d7 = _build_detector_from_occurrences(
        c7["occurrences"],
        inaccessible_sources=c7["expected"]["sources_inaccessible"],
    )
    r7 = d7.detect("synthetic-viewer", "darwin")
    assert r7.installed_versions == tuple(c7["expected"]["installed_versions"])
    assert r7.sources_inaccessible == tuple(c7["expected"]["sources_inaccessible"])
    assert r7.occurrence_count == c7["expected"]["occurrence_count"]

    # sd-08-alias-resolves-to-canonical
    c8 = _core_case(fixture, "sd-08-alias-resolves-to-canonical")
    d8 = _build_detector_from_occurrences(
        c8["occurrences"],
        aliases={"legacy-scanner": "synthetic-app-inventory"},
    )
    r8 = d8.detect("synthetic-viewer", "darwin")
    assert r8.source_namespaces == tuple(c8["expected"]["source_namespaces"])
    assert r8.installed_versions == tuple(c8["expected"]["installed_versions"])


# ------------------------------------------------------------------ acceptance cases (#303)


def test_acceptance_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert len(cases) == 9
    required_fields = (
        "case_id",
        "kind",
        "description",
        "preconditions",
        "input",
        "expected",
        "failure_state",
        "observed_outcome",
    )
    for case in cases:
        for field in required_fields:
            assert field in case, f"{case.get('case_id')} missing {field}"
        assert case["kind"] in {"positive", "negative", "boundary"}
        assert case["preconditions"]["offline_replay_only"] is True
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["observed_via"] == "offline_contract_replay"


def test_acceptance_cases_replay_against_contract() -> None:
    fixture = _load_fixture()
    for case in fixture["acceptance_cases"]:
        pre = case["preconditions"]
        inp = case["input"]
        exp = case["expected"]
        obs = case["observed_outcome"]

        if "occurrences_ref" in inp:
            occurrences = _core_case(fixture, inp["occurrences_ref"])["occurrences"]
        else:
            occurrences = inp["occurrences"]

        if case["failure_state"]["rejected"]:
            _assert_raises(
                sd.SoftwareDetectionError,
                exp["error"],
                _build_detector_from_occurrences,
                occurrences,
                aliases=pre["aliases"],
                inaccessible_sources=pre["inaccessible_sources"],
            )
            assert obs["rejected"] is True
            assert obs["error"] == exp["error"]
            continue

        detector = _build_detector_from_occurrences(
            occurrences,
            aliases=pre["aliases"],
            inaccessible_sources=pre["inaccessible_sources"],
        )
        result = detector.detect(inp["query"]["package"], inp["query"]["platform"])

        assert result.installed_versions == tuple(exp["installed_versions"])
        assert list(result.installed_versions) == obs["installed_versions"]

        if "side_by_side" in exp:
            assert result.side_by_side == tuple(tuple(pair) for pair in exp["side_by_side"])
            assert [list(pair) for pair in result.side_by_side] == obs["side_by_side"]
        if "occurrence_count" in exp:
            assert result.occurrence_count == exp["occurrence_count"] == obs["occurrence_count"]
        if "source_namespaces" in exp:
            assert result.source_namespaces == tuple(exp["source_namespaces"])
            assert list(result.source_namespaces) == obs["source_namespaces"]
        if "sources_inaccessible" in exp:
            assert result.sources_inaccessible == tuple(exp["sources_inaccessible"])
            assert list(result.sources_inaccessible) == obs["sources_inaccessible"]
        if "source_status" in exp:
            for ns in exp["sources_inaccessible"]:
                assert detector.source_status()[ns] == exp["source_status"]
        if exp.get("no_private_path_in_document"):
            serialized = json.dumps(detector.to_document(), sort_keys=True)
            assert "/Users/alice" not in serialized
            assert sd.validate_document(detector.to_document()) == []


# ------------------------------------------------------------------ boundary & negative cases (#333)


def test_boundary_private_path_prefixes_and_document_guard() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "E03-WP06-SD-BND-001-PRIVATE-PATH-PREFIXES-AND-DOC-GUARD")
    assert case["observed_outcome"]["live_pass"] is False

    detector = sd.SoftwareCapabilityDetector()
    for idx, private_root in enumerate(case["input"]["private_paths"]):
        assert sd.is_private_user_path(private_root) is True
        stored = detector.ingest(
            sd.Occurrence(
                package="synthetic-private-test",
                version=f"1.0.{idx}",
                platform="darwin",
                source_namespace="synthetic-app-inventory",
                install_root=private_root,
                architecture="amd64",
            )
        )
        assert stored.install_root is case["expected"]["all_private_redacted_to"]

    for idx, public_root in enumerate(case["input"]["public_paths"]):
        assert sd.is_private_user_path(public_root) is False
        stored = detector.ingest(
            sd.Occurrence(
                package="synthetic-public-test",
                version=f"2.0.{idx}",
                platform="darwin",
                source_namespace="synthetic-package-query",
                install_root=public_root,
                architecture="amd64",
            )
        )
        assert stored.install_root == public_root

    doc = detector.to_document()
    assert sd.validate_document(doc) == []
    serialized = json.dumps(doc, sort_keys=True)
    for private_root in case["input"]["private_paths"]:
        assert private_root not in serialized

    tampered = copy.deepcopy(doc)
    tampered["occurrences"][0]["install_root"] = case["input"]["private_paths"][0]
    problems = sd.validate_document(tampered)
    assert any(
        case["failure_state"]["document_validation_error_substring"] in problem
        for problem in problems
    )


def test_boundary_platform_isolation_and_unsupported_platform() -> None:
    fixture = _load_fixture()
    case = _boundary_case(
        fixture, "E03-WP06-SD-BND-002-PLATFORM-ISOLATION-AND-UNSUPPORTED-PLATFORM"
    )
    assert case["preconditions"]["compute_opt_in_granted"] is False
    assert case["expected"]["live_pass"] is False
    assert case["expected"]["compute_participation_allowed"] is False
    assert case["observed_outcome"]["live_pass"] is False

    detector = sd.SoftwareCapabilityDetector()
    detector.ingest(sd.Occurrence(**case["input"]["ingested_occurrence"]))

    unsupported = detector.detect("synthetic-viewer", case["input"]["query_unsupported_platform"])
    assert list(unsupported.installed_versions) == case["expected"]["unsupported_platform_installed_versions"]
    assert unsupported.occurrence_count == case["expected"]["unsupported_platform_occurrence_count"]
    assert unsupported.side_by_side == ()

    other = detector.detect("synthetic-viewer", case["input"]["query_other_platform"])
    assert list(other.installed_versions) == case["expected"]["other_platform_installed_versions"]
    assert other.occurrence_count == 0

    darwin = detector.detect("synthetic-viewer", "darwin")
    assert list(darwin.installed_versions) == case["expected"]["darwin_installed_versions"]
    assert darwin.occurrence_count == 1


def test_boundary_denied_permission_and_unauthorized_alias() -> None:
    fixture = _load_fixture()
    case = _boundary_case(
        fixture, "E03-WP06-SD-BND-003-DENIED-PERMISSION-AND-UNAUTHORIZED-ALIAS"
    )
    assert case["observed_outcome"]["live_pass"] is False

    detector = sd.SoftwareCapabilityDetector()
    _assert_raises(
        sd.SoftwareDetectionError,
        case["expected"]["unauthorized_source_error"],
        detector.ingest,
        sd.Occurrence(
            package="synthetic-viewer",
            version="1.0.0",
            platform="darwin",
            source_namespace=case["input"]["unauthorized_source"],
            install_root="/opt/synthetic",
        ),
    )

    alias_spec = case["input"]["unauthorized_alias"]
    _assert_raises(
        sd.SoftwareDetectionError,
        case["expected"]["unauthorized_alias_error"],
        detector.add_alias,
        alias_spec["alias"],
        alias_spec["canonical"],
    )

    denied_ns = case["input"]["denied_permission_source"]
    detector.ingest(
        sd.Occurrence(
            package="synthetic-viewer",
            version="1.0.0",
            platform="linux",
            source_namespace=denied_ns,
            install_root="/opt/synthetic",
        )
    )
    detector.mark_source_inaccessible(denied_ns)
    assert detector.source_status()[denied_ns] == case["expected"]["denied_source_status"]

    result = detector.detect("synthetic-viewer", "linux")
    assert result.installed_versions == ("1.0.0",)
    assert result.sources_inaccessible == (denied_ns,)


def test_boundary_malformed_inputs_and_document_round_trip() -> None:
    fixture = _load_fixture()
    case = _boundary_case(
        fixture, "E03-WP06-SD-BND-004-MALFORMED-INPUTS-AND-DOCUMENT-FAIL-CLOSED"
    )
    assert case["observed_outcome"]["live_pass"] is False

    detector = sd.SoftwareCapabilityDetector()
    _assert_raises(
        sd.SoftwareDetectionError,
        case["failure_state"]["error"],
        detector.ingest,
        case["input"]["empty_package_occurrence"],
    )
    _assert_raises(
        sd.SoftwareDetectionError,
        "install_root must be a string or null",
        detector.ingest,
        case["input"]["non_string_root_occurrence"],
    )
    _assert_raises(
        sd.SoftwareDetectionError,
        "must be an Occurrence",
        detector.ingest,
        "not-an-occurrence",
    )
    _assert_raises(
        sd.SoftwareDetectionError,
        "alias and canonical must be non-empty",
        detector.add_alias,
        "",
        "synthetic-package-query",
    )

    detector.ingest(
        sd.Occurrence(
            package="synthetic-viewer",
            version="1.0.0",
            platform="darwin",
            source_namespace="synthetic-package-query",
            install_root="/opt/synthetic",
            architecture="arm64",
        )
    )
    doc = detector.to_document()
    assert sd.validate_document(doc) == []
    rebuilt = sd.load_document(copy.deepcopy(doc))
    assert rebuilt.to_document() == doc

    bad_doc = copy.deepcopy(doc)
    bad_doc["schema_version"] = case["input"]["bad_schema_version"]
    _assert_raises(sd.SoftwareDetectionError, "schema_version must be", sd.load_document, bad_doc)
    _assert_raises(sd.SoftwareDetectionError, "document must be an object", sd.load_document, [])
