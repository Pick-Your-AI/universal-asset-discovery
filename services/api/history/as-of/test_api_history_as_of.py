"""Tests for the E13-15 as-of and observed-window history contract (#974). Synthetic data only.

Covers the testing requirement "Same observation time ingested late, timezone boundary
and UTC range test" and the acceptance criterion: late ingestion does not change the
historical reconstructed truth without showing the evidence timestamp. Every case in
history-as-of-fixtures.json has an explicit expected result and is run here.
No __init__.py in services/api/history/: the module is loaded under a unique name.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "history_as_of.py"


def load_module(source=None, name="history_as_of_974"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE)
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


ha = load_module()
ROOT = ha.ROOT
FIXTURE = ha.load_fixture(HERE / "history-as-of-fixtures.json")
CASES = {c["name"]: c for c in FIXTURE["cases"]}
from services.api.architecture.contracts import boundaries, request_context  # noqa: E402


def run(case, module=ha, fixture=FIXTURE):
    req = case["request"]
    context = request_context.RequestContext(request_id=f"req-{case['name']}"[:120],
                                             plane=request_context.Plane.PRIVATE_USER_DEVICE, tenant_id=req["tenant_id"])
    reader = module.reader_from_fixture(fixture)
    common = dict(context=context, principal_kind=boundaries.PrincipalKind(req["principal_kind"]), scopes=set(req["scopes"]),
                  principal_tenant_id=req["principal_tenant_id"], device_id=req["device_id"])
    if req["op"] == "as_of":
        return reader.as_of(**common, valid_at=req["valid_at"], known_at=req.get("known_at"))
    return reader.observed_window(**common, start=req["start"], end=req["end"], known_at=req.get("known_at"))


def outcome(response):
    doc = response.document
    if response.http_status != 200:
        out = {"status": response.http_status, "code": doc["code"]}
        if doc.get("details", {}).get("reason"):
            out["reason"] = doc["details"]["reason"]
        return out
    if "attributes" in doc:
        attributes = {}
        for entry in doc["attributes"]:
            current = entry["current"] or {"history_id": None, "late": None}
            got = {"history_id": current["history_id"], "late": current["late"],
                   "changed_since_valid_at": entry["changed_since_valid_at"],
                   "same_instant_disagreement": [e["history_id"] for e in entry["same_instant_disagreement"]]}
            if entry["changed_since_valid_at"]:
                got["known_at_valid_at"] = entry["known_at_valid_at"] and entry["known_at_valid_at"]["history_id"]
                got["changed_by"] = [e["history_id"] for e in entry["changed_by"]]
            attributes[entry["attribute"]] = got
        return {"status": 200, "valid_at": doc["valid_at"], "known_at": doc["known_at"], "attributes": attributes,
                "later_evidence": [e["history_id"] for e in doc["later_evidence"]],
                "unknown_observed_time": doc["unknown_observed_time"]}
    return {"status": 200, "window": [doc["window"]["start"], doc["window"]["end"]], "known_at": doc["known_at"],
            "items": [[i["history_id"], i["late_for_window"], i["is_current"]] for i in doc["items"]]}


# --- fixture rules (ST01) ------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    assert len(CASES) == len(FIXTURE["cases"])
    for case in FIXTURE["cases"]:
        assert case["expected"]["status"] in (200, 400, 403, 404), case["name"]
    for prefix in ("same-observation-time", "timezone-", "window-utc-range", "window-timezone"):
        assert any(name.startswith(prefix) for name in CASES), prefix


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_case(case):
    assert outcome(run(case)) == case["expected"]


# --- acceptance: late ingestion never changes history silently ------------------------------------
def test_default_reconstruction_is_unchanged_by_any_later_ingestion():
    """Drop every row ingested after valid_at: the default answer must not move."""
    case = CASES["asof-default-known-at-is-valid-at"]
    valid = ha.parse_instant(case["request"]["valid_at"], "valid_at")
    early_only = copy.deepcopy(FIXTURE)
    early_only["history"] = [r for r in early_only["history"] if ha.parse_instant(r["ingested_at"], "x") <= valid]
    full, early = run(case).document, run(case, fixture=early_only).document
    assert full["attributes"] == early["attributes"]
    assert full["later_evidence"] and not early["later_evidence"]       # the full answer shows what came later


def test_every_value_shows_its_evidence_timestamps():
    for case in FIXTURE["cases"]:
        response = run(case)
        if response.http_status != 200:
            continue
        doc = response.document
        values = ([e["current"] for e in doc.get("attributes", []) if e["current"]]
                  + [e["known_at_valid_at"] for e in doc.get("attributes", []) if e.get("known_at_valid_at")]
                  + [x for e in doc.get("attributes", []) for x in e.get("changed_by", []) + e["same_instant_disagreement"]]
                  + doc.get("later_evidence", []) + doc.get("items", []))
        for value in values:
            assert value["observed_at"].endswith("Z") and value["ingested_at"].endswith("Z"), case["name"]


def test_a_changed_answer_always_carries_the_earlier_answer():
    for case in FIXTURE["cases"]:
        response = run(case)
        for entry in response.document.get("attributes", []) if response.http_status == 200 else []:
            if entry["changed_since_valid_at"]:
                valid_at = response.document["valid_at"]
                assert "known_at_valid_at" in entry and entry["changed_by"], case["name"]
                assert all(e["ingested_at"] > valid_at for e in entry["changed_by"]), case["name"]


def test_reads_never_modify_the_history_rows():
    before = json.dumps(FIXTURE["history"], sort_keys=True)
    for case in FIXTURE["cases"]:
        run(case)
    assert json.dumps(FIXTURE["history"], sort_keys=True) == before
    with pytest.raises(Exception):                          # rows are frozen records
        ha.reader_from_fixture(FIXTURE).records[0].value = "changed"


# --- time semantics -----------------------------------------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    ("2026-03-02T01:00:00+01:00", "2026-03-02T00:00:00Z"),
    ("2026-03-01T14:00:00-10:00", "2026-03-02T00:00:00Z"),
    ("2026-03-02T00:00:00.5Z", "2026-03-02T00:00:00.500000Z"),
])
def test_offsets_normalize_to_utc(text, expected):
    assert ha.utc(ha.parse_instant(text, "t")) == expected


@pytest.mark.parametrize("text", ["2026-03-02T00:00:00", "2026-03-02", "2026-03-02T00:00:00 Europe/Oslo", "1772409600",
                                  "2026-03-02t00:00:00z", "0001-01-01T00:00:00Z"])
def test_ambiguous_or_out_of_range_instants_are_refused(text):
    with pytest.raises(ha.TimeRejected):
        ha.parse_instant(text, "t")


def test_unknown_observed_time_is_never_placed_in_history():
    response = run(CASES["asof-known-now-shows-late-evidence-and-change"])
    assert all((e["current"] or {}).get("history_id") != "h5" for e in response.document["attributes"])
    assert response.document["unknown_observed_time"] == 1


# --- negative controls ---------------------------------------------------------------------------------
MUTATIONS = [
    ('        valid, known = times["valid_at"], times.get("known_at", times["valid_at"])\n',
     '        valid, known = times["valid_at"], times.get("known_at", self.clock())\n', "asof-default-known-at-is-valid-at"),
    ('        if record.ingested_at > known_at:\n            continue\n', '', "same-observation-time-before-late-ingestion"),
    ('    if not isinstance(value, str) or not _INSTANT.fullmatch(value):\n', '    if not isinstance(value, str):\n',
     "naive-timestamp-refused"),
    ('                           and lo <= r.observed_at < hi), key=Record.order_key)\n',
     '                           and lo <= r.observed_at <= hi), key=Record.order_key)\n',
     "window-start-inclusive-end-exclusive"),
    ('            if parsed[name] > now:\n', '            if False:\n', "valid-at-in-future-refused"),
    ('        if self.devices.get(device_id) != context.tenant_id:      # foreign and unknown look the same\n',
     '        if device_id not in self.devices:\n', "tenant-b-asks-tenant-a-device"),
    ('        if key not in latest or record.revision > latest[key].revision:\n', '        if key not in latest:\n',
     "correction-shown-with-evidence-when-known-now"),
    ('        later = [r.evidence(valid) for r in bearing(rows, valid, known)]\n', '        later = []\n',
     "asof-default-known-at-is-valid-at"),
    ('                        or (r.source_id, r.source_record_id, r.attribute) in known_keys)), key=Record.order_key)\n',
     '                        )), key=Record.order_key)\n', "late-correction-moving-observed-time-is-shown"),
    ('        selected = sorted((r for r in rows if r.ingested_at <= known and r.observed_at is not None\n',
     '        selected = sorted((r for r in latest.values() if r.ingested_at <= known and r.observed_at is not None\n',
     "window-utc-range"),
    ('    except ValueError:\n        raise TimeRejected(f"{name}_invalid") from None', '    except KeyError:\n        raise TimeRejected(f"{name}_invalid") from None',
     "impossible-date-refused"),
]


@pytest.mark.parametrize("old, new, case_name", MUTATIONS, ids=[f"{i}-{m[2]}" for i, m in enumerate(MUTATIONS)])
def test_negative_control(old, new, case_name):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name=f"history_as_of_974_mutant_{MUTATIONS.index((old, new, case_name))}")
    try:
        got = outcome(run(CASES[case_name], module=mutant))
    except (ValueError, OverflowError) as error:   # an unguarded parse error escapes the API
        got = {"crash": type(error).__name__}
    assert got != CASES[case_name]["expected"]


# --- contract and layout -------------------------------------------------------------------------------
def test_contract_names_every_case_and_the_path_mapping():
    contract = (ROOT / "docs/architecture/contracts/e13-15-history-as-of.md").read_text()
    assert "`tests/fixtures/uad/e13/history/as-of/`" in contract and "`tests/contracts/uad/e13/history/as-of/`" in contract
    for name in CASES:
        assert f"`{name}`" in contract, name


def test_no_init_files_and_unique_basenames():
    assert not list((ROOT / "services/api/history").rglob("__init__.py"))
    for filename in ("history_as_of.py", "test_api_history_as_of.py", "history-as-of-fixtures.json", "e13-15-history-as-of.md"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)
