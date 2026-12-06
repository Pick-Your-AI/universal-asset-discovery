"""Tests for the Fleet/osquery architecture assessment.

Stdlib-only: the module imports no test framework, so it runs under the
repository's required pytest command and can also be imported directly.
Pinned osquery metadata below is transcribed from the 5.14.1 source tree;
each entry cites the spec path and the specs/CMakeLists.txt line that builds
it for that platform.
"""

import copy
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import assessment

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json"
DOC = ROOT / "docs/planning/fleet-osquery/fleet-architecture-assessment.md"

# Verified at osquery 5.14.1: spec file plus specs/CMakeLists.txt platform list.
PINNED_OSQUERY_TABLES = {
    "system_info": {
        "spec_path": "specs/system_info.table",
        "os": {"linux", "macos", "windows"},
        "build": "specs/CMakeLists.txt:64 (platform-independent spec; implementations for darwin, linux, windows)",
    },
    "cpu_info": {
        "spec_path": "specs/cpu_info.table",
        "os": {"linux", "macos", "windows"},
        "build": "specs/CMakeLists.txt:87",
    },
    "pci_devices": {
        "spec_path": "specs/posix/pci_devices.table",
        "os": {"linux", "macos"},
        "build": "specs/CMakeLists.txt:238",
    },
    "deb_packages": {
        "spec_path": "specs/linux/deb_packages.table",
        "os": {"linux"},
        "build": "specs/CMakeLists.txt:333-337 (OSQUERY_BUILD_DPKG)",
    },
    "rpm_packages": {
        "spec_path": "specs/linux/rpm_packages.table",
        "os": {"linux"},
        "build": "specs/CMakeLists.txt:185",
    },
    "apps": {
        "spec_path": "specs/darwin/apps.table",
        "os": {"macos"},
        "build": "specs/CMakeLists.txt:94",
    },
    "programs": {
        "spec_path": "specs/windows/programs.table",
        "os": {"windows"},
        "build": "specs/CMakeLists.txt:290",
    },
}


def _document():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _loaded():
    return assessment.load_assessment(FIXTURE)


def _expect_error(document):
    try:
        assessment.validate_document(document)
    except assessment.AssessmentError as exc:
        return str(exc)
    raise AssertionError("expected AssessmentError")


def _markdown_block(text, name):
    pattern = re.compile(
        rf"<!-- BEGIN {name} -->\n(.*?)\n<!-- END {name} -->", re.DOTALL
    )
    match = pattern.search(text)
    assert match is not None, f"missing {name} block in {DOC}"
    return match.group(1)


def _json_block(text, name):
    block = _markdown_block(text, name)
    match = re.fullmatch(r"```json\n(.*?)\n```", block, re.DOTALL)
    assert match is not None, f"{name} block is not a json fence"
    return json.loads(match.group(1))


def test_fixture_validates_and_pins_versions():
    loaded = _loaded()
    assert loaded.schema_version == assessment.SCHEMA_VERSION
    assert loaded.pins == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    for row in loaded.rows:
        assert row.pinned_version == loaded.pins[row.source]


def test_rows_cover_both_sources():
    loaded = _loaded()
    summary = assessment.summarize(loaded)
    assert set(summary["by_source"]) == {"fleet", "osquery"}
    assert summary["rows"] == len(loaded.rows)
    assert sum(summary["by_source"].values()) == len(loaded.rows)
    assert sum(summary["by_support_status"].values()) == len(loaded.rows)
    assert sum(summary["by_disposition"].values()) == len(loaded.rows)
    assert summary["inventory_fields"] == len(loaded.inventory_fields)
    assert sum(summary["by_catalog_target"].values()) == len(loaded.inventory_fields)
    json.dumps(summary)


def test_osquery_rows_match_pinned_table_metadata():
    loaded = _loaded()
    for table, expected in PINNED_OSQUERY_TABLES.items():
        rows = [
            row
            for row in loaded.rows
            if row.operation == table
            and row.support_status in {"supported", "supported-with-gates"}
        ]
        assert len(rows) == 1, f"{table}: expected exactly one supported row"
        row = rows[0]
        assert row.spec_path == expected["spec_path"], table
        assert set(row.os) == expected["os"], table
    assert not any(
        "freebsd" in row.os and row.support_status != "not-yet-verified"
        for row in loaded.rows
    )


def test_unpinned_osquery_platform_stays_unknown():
    loaded = _loaded()
    freebsd = [row for row in loaded.rows if "freebsd" in row.os]
    assert len(freebsd) == 1
    assert freebsd[0].support_status == "not-yet-verified"
    assert freebsd[0].disposition == "not-yet-verified"


def test_fleet_rows_respect_the_observer_boundary():
    loaded = _loaded()
    for row in loaded.rows:
        if row.source != "fleet":
            continue
        method, path = row.operation.split(" ", 1)
        if row.support_status == "prohibited":
            assert method != "GET", row.id
            assert not assessment.observer_request_allowed(method, path), row.id
        else:
            assert method == "GET", row.id
            assert assessment.observer_request_allowed(method, path), row.id


def test_write_endpoints_are_prohibited():
    loaded = _loaded()
    required = {"fleet-scripts-run", "fleet-queries-run", "fleet-host-lock"}
    prohibited = {row.id for row in loaded.rows if row.support_status == "prohibited"}
    assert required <= prohibited
    for row in loaded.rows:
        if row.id in required:
            assert row.disposition == "prohibited_write"
            assert row.permission == "none"


def test_observer_request_guard():
    allowed = [
        ("GET", "/api/v1/fleet/hosts"),
        ("get", "/api/v1/fleet/hosts?page=0&per_page=100"),
        ("GET", "/api/v1/fleet/hosts?query=http://example"),
        ("GET", "/api/v1/fleet/software/versions"),
    ]
    denied = [
        ("POST", "/api/v1/fleet/hosts"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("GET", "/api/v1/osquery/log"),
        ("GET", "https://fleet.example.com/api/v1/fleet/hosts"),
        ("GET", "/api/v1/fleet/../admin"),
        ("GET", "/api/v1/fleet/hosts\nX-Injected: 1"),
    ]
    for method, path in allowed:
        assert assessment.observer_request_allowed(method, path), (method, path)
    for method, path in denied:
        assert not assessment.observer_request_allowed(method, path), (method, path)
    try:
        assessment.assert_observer_request("POST", "/api/v1/fleet/scripts/run")
    except assessment.ObserverBoundaryError:
        pass
    else:
        raise AssertionError("expected ObserverBoundaryError")
    assert issubclass(assessment.ObserverBoundaryError, assessment.AssessmentError)


def test_error_dispositions_match_classifier():
    loaded = _loaded()
    by_status = {
        entry.http_status: entry.disposition for entry in loaded.error_dispositions
    }
    assert {401, 402, 403, 404, 429} <= set(by_status)
    for status, disposition in by_status.items():
        assert assessment.classify_http_status(status) == disposition, status
    assert assessment.classify_http_status(200) == "accepted"
    assert assessment.classify_http_status(500) == "retryable_upstream_error"
    assert assessment.classify_http_status(418) == "rejected_unexpected_status"
    for invalid in (99, 600, True, "200", None):
        try:
            assessment.classify_http_status(invalid)
        except assessment.AssessmentError:
            pass
        else:
            raise AssertionError(f"expected AssessmentError for {invalid!r}")


def test_inventory_fields_are_source_bound():
    loaded = _loaded()
    assert loaded.inventory_fields
    ids = [field.id for field in loaded.inventory_fields]
    assert len(set(ids)) == len(ids)
    surfaces = {row.source for row in loaded.rows}
    tables = {row.operation for row in loaded.rows if row.spec_path}
    for field in loaded.inventory_fields:
        assert field.sources, field.id
        pairs = [(source.surface, source.field) for source in field.sources]
        assert len(set(pairs)) == len(pairs), field.id
        for source in field.sources:
            assert source.surface in surfaces, field.id
            if source.surface == "osquery":
                assert source.field.split(".", 1)[0] in tables, field.id


def test_restricted_fields_stay_out_of_catalogs():
    loaded = _loaded()
    restricted = [
        field for field in loaded.inventory_fields if field.status == "restricted"
    ]
    assert restricted
    serial = next(field for field in restricted if field.id == "hardware-serial")
    assert serial.catalog_target is None
    for field in restricted:
        assert field.catalog_target is None


def test_teams_edition_split():
    loaded = _loaded()
    teams = [row for row in loaded.rows if row.operation == "GET /api/v1/fleet/teams"]
    assert {row.edition for row in teams} == {("free",), ("premium",)}
    free = next(row for row in teams if row.edition == ("free",))
    premium = next(row for row in teams if row.edition == ("premium",))
    assert free.support_status == "unsupported"
    assert free.disposition == "rejected_edition_gated"
    assert premium.disposition == "accepted"
    assert "edition:premium" in premium.gates


def test_assessment_document_matches_fixture():
    loaded = _loaded()
    text = DOC.read_text(encoding="utf-8")
    assert _markdown_block(
        text, "GENERATED ASSESSMENT TABLE"
    ) == assessment.render_table(loaded)
    assert _markdown_block(
        text, "GENERATED INVENTORY TABLE"
    ) == assessment.render_inventory_table(loaded)
    assert _json_block(text, "SUMMARY") == assessment.summarize(loaded)
    example = _json_block(text, "EXAMPLE ROW")
    expected = next(
        row for row in _document()["capability_rows"] if row["id"] == "fleet-host-mdm"
    )
    assert example == expected


def test_validation_fails_closed():
    base = _document()
    assert _expect_error({**base, "pins": {"fleet": "v4", "osquery": "5.14.1"}})

    duplicate = copy.deepcopy(base)
    duplicate["capability_rows"][1]["id"] = duplicate["capability_rows"][0]["id"]
    assert _expect_error(duplicate)

    unknown_field = copy.deepcopy(base)
    unknown_field["capability_rows"][0]["extra"] = True
    assert _expect_error(unknown_field)

    write_with_observer = copy.deepcopy(base)
    write_with_observer["capability_rows"][0]["operation"] = "POST /api/v1/fleet/hosts"
    assert _expect_error(write_with_observer)

    no_evidence = copy.deepcopy(base)
    no_evidence["capability_rows"][0]["evidence"] = []
    assert _expect_error(no_evidence)

    unverified_accepted = copy.deepcopy(base)
    freebsd = next(
        row for row in unverified_accepted["capability_rows"] if "freebsd" in row["os"]
    )
    freebsd["disposition"] = "accepted"
    assert _expect_error(unverified_accepted)

    wrong_pin = copy.deepcopy(base)
    wrong_pin["capability_rows"][0]["pinned_version"] = "fleet-v4.61.0"
    assert _expect_error(wrong_pin)

    any_plus_one = copy.deepcopy(base)
    any_plus_one["capability_rows"][0]["os"] = ["any", "linux"]
    assert _expect_error(any_plus_one)

    mismatched_error = copy.deepcopy(base)
    mismatched_error["error_dispositions"][0]["disposition"] = "accepted"
    assert _expect_error(mismatched_error)

    restricted_catalog = copy.deepcopy(base)
    serial = next(
        field
        for field in restricted_catalog["inventory_fields"]
        if field["id"] == "hardware-serial"
    )
    serial["catalog_target"] = "hardware_catalog"
    assert _expect_error(restricted_catalog)

    unassessed_table = copy.deepcopy(base)
    unassessed_table["inventory_fields"][0]["sources"].append(
        {"surface": "osquery", "field": "os_version.name", "permission": "unprivileged"}
    )
    assert _expect_error(unassessed_table)

    duplicate_source = copy.deepcopy(base)
    first = duplicate_source["inventory_fields"][0]["sources"][0]
    duplicate_source["inventory_fields"][0]["sources"].append(dict(first))
    assert _expect_error(duplicate_source)

    admin_source = copy.deepcopy(base)
    admin_source["inventory_fields"][0]["sources"][0]["permission"] = "admin"
    assert _expect_error(admin_source)


def test_validation_rejects_wrong_types():
    base = _document()
    mutations = (
        lambda doc: doc["capability_rows"][0].__setitem__("permission", ["observer"]),
        lambda doc: doc["capability_rows"][0].__setitem__("support_status", {"x": 1}),
        lambda doc: doc["capability_rows"][0].__setitem__("gates", ""),
        lambda doc: doc["capability_rows"][0]["evidence"][0].__setitem__("kind", 5),
        lambda doc: doc["inventory_fields"][0].__setitem__("status", ["documented"]),
        lambda doc: doc["inventory_fields"][0].__setitem__("catalog_target", ["x"]),
    )
    for mutate in mutations:
        mutated = copy.deepcopy(base)
        mutate(mutated)
        assert _expect_error(mutated)


def test_load_rejects_malformed_json():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "broken.json"
        path.write_text("not json", encoding="utf-8")
        try:
            assessment.load_assessment(path)
        except assessment.AssessmentError:
            pass
        else:
            raise AssertionError("expected AssessmentError for malformed JSON")
        try:
            assessment.load_assessment(Path(directory) / "missing.json")
        except assessment.AssessmentError:
            pass
        else:
            raise AssertionError("expected AssessmentError for a missing file")
