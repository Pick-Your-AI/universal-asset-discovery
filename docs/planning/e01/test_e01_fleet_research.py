"""Offline read-contract verification for docs/planning/e01/fleet-research.md (#215).

Replays synthetic Fleet REST responses (tests/fixtures/planning/e01/fleet-research.json)
through a minimal stdlib model of the approved inventory read contract: token preflight and
team scope from GET /me, deployment from GET /version, page-based pagination with its
termination rules, status dispositions (401, 402, 403, 429, 5xx) and the minimal host
projection. Cross-checks the approved operations against the merged Fleet architecture
assessment. Standard library only (Python 3.12+); no network, no secrets, no enrollment.
"""

from __future__ import annotations

import copy
import json
import math
import socket
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e01 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

DOC = ROOT / "docs" / "planning" / "e01" / "fleet-research.md"
FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "planning" / "e01" / "fleet-research.json").read_text(encoding="utf-8"))
ASSESSMENT = json.loads((ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-architecture-assessment.json").read_text(encoding="utf-8"))
POLICY = FIXTURE["policy"]

# Approved inventory reads: operation -> (list key in the response body, uses GET /hosts/count as total).
APPROVED_READS = {
    "GET /api/v1/fleet/hosts": ("hosts", True),
    "GET /api/v1/fleet/software/versions": ("software", False),
    "GET /api/v1/fleet/teams": ("teams", False),
}
PREFLIGHT_READS = ("GET /api/v1/fleet/me", "GET /api/v1/fleet/version")
MAX_PAGES_WITHOUT_COUNT = 1000
HOST_PROJECTION = ("host_uuid", "platform", "platform_like", "os_version", "osquery_version", "build", "code_name",
                   "status", "seen_time", "detail_updated_at", "team_id", "team_name")
HOST_SOURCE_FIELD = {"host_uuid": "uuid"}


# ------------------------------------------------------------------ fake transport

class FakeTransport:
    """Serves fixture responses in order; records every request. Never opens a socket."""

    def __init__(self, responses: dict):
        self.queues = {key: list(items) for key, items in responses.items()}
        self.requests: list[str] = []

    def get(self, key: str) -> dict:
        self.requests.append(key)
        queue = self.queues.get(key)
        if not queue:
            return {"status": 599, "body": {"message": f"fixture has no response for {key}"}}
        return queue.pop(0)


def request_key(path: str, query: dict | None = None) -> str:
    if not query:
        return f"GET {path}"
    return f"GET {path}?" + "&".join(f"{k}={query[k]}" for k in sorted(query))


# ------------------------------------------------------------------ the contract model

def call(transport: FakeTransport, key: str) -> tuple[str, dict | None, str | None, list[int]]:
    """One logical request with retries. Returns (disposition, body, reason, waits)."""
    waits: list[int] = []
    upstream_retries = 0
    while True:
        response = transport.get(key)
        status = response["status"]
        if status == 200:
            return "accepted", response.get("body") or {}, None, waits
        if status == 401:
            return "rejected_auth", None, None, waits
        if status == 402:
            return "rejected_edition_gated", None, None, waits
        if status == 403:
            return "rejected_permission", None, None, waits
        if status == 429:
            raw = (response.get("headers") or {}).get("retry-after", "")
            if not raw.isdigit():
                return "accepted_partial", None, "retry_after_invalid", waits
            seconds = int(raw)
            if seconds > POLICY["retry_after_cap_seconds"]:
                return "accepted_partial", None, "retry_after_over_cap", waits
            if len(waits) >= POLICY["max_retries"]:
                return "accepted_partial", None, "rate_limited", waits
            waits.append(seconds)  # the runtime adds jitter on top; the stated value is what is recorded
            continue
        if 500 <= status <= 504:
            if upstream_retries >= len(POLICY["server_error_backoff_seconds"]):
                return "accepted_partial", None, "upstream_error", waits
            waits.append(POLICY["server_error_backoff_seconds"][upstream_retries])
            upstream_retries += 1
            continue
        return "rejected_unexpected_status", None, f"http_{status}", waits


def project_host(raw: dict) -> dict:
    item = {"source_record_id": str(raw["id"])}
    status = {}
    for field in HOST_PROJECTION:
        source = HOST_SOURCE_FIELD.get(field, field)
        if source not in raw:
            item[field], status[field] = None, "omitted"
        elif raw[source] is None:
            item[field], status[field] = None, "null"
        elif raw[source] == "":
            item[field], status[field] = "", "empty"
        else:
            item[field], status[field] = raw[source], "present"
    item["field_status"] = status
    return item


def project(list_key: str, raw: dict) -> dict:
    if list_key == "hosts":
        return project_host(raw)
    keep = ("name", "version", "source") if list_key == "software" else ("name",)
    return {"source_record_id": str(raw["id"]), **{k: raw.get(k) for k in keep}}


def page_finished(body: dict, rows: list, per_page: int) -> bool:
    """meta.has_next_results when the response has it; otherwise a short or empty page ends the read
    (GET /hosts has no meta at the pin)."""
    meta = body.get("meta")
    if isinstance(meta, dict) and "has_next_results" in meta:
        return meta["has_next_results"] is False
    return len(rows) < per_page


def read(transport: FakeTransport, spec: dict, scope: dict) -> dict:
    op, team_id = spec["op"], spec.get("team_id")
    result = {"op": op, "team_id": team_id, "outcome": None, "reason": None, "pages": 0, "waits": [], "duplicates": [], "items": []}
    if op not in APPROVED_READS:
        return dict(result, outcome="rejected_not_approved")
    if team_id is not None and not scope["global"] and team_id not in scope["team_ids"]:
        return dict(result, outcome="outside_token_scope")  # Fleet would answer 200 with an empty list
    list_key, counted = APPROVED_READS[op]
    path = op.split(" ", 1)[1]
    per_page = spec.get("per_page", POLICY["per_page_default"])
    filters = {"team_id": team_id} if team_id is not None else {}
    max_pages = MAX_PAGES_WITHOUT_COUNT
    if counted:
        disposition, body, reason, waits = call(transport, request_key(path + "/count", filters))
        result["waits"] += waits
        if disposition != "accepted":
            return dict(result, outcome=disposition, reason=reason)
        max_pages = math.ceil(body["count"] / per_page) + 1
    seen: set[str] = set()
    page = 0
    while True:
        if page >= max_pages:
            return dict(result, outcome="accepted_partial", reason="max_pages")
        query = {"order_direction": "asc", "order_key": "id", "page": page, "per_page": per_page, **filters}
        disposition, body, reason, waits = call(transport, request_key(path, query))
        result["waits"] += waits
        if disposition != "accepted":
            return dict(result, outcome=disposition, reason=reason)
        rows = body.get(list_key) or []
        result["pages"] += 1
        for row in rows:
            record_id = str(row["id"])
            if record_id in seen:
                result["duplicates"].append(record_id)
                continue
            seen.add(record_id)
            result["items"].append(project(list_key, row))
        if page_finished(body, rows, per_page):
            return dict(result, outcome="accepted" if result["items"] else "accepted_empty")
        page += 1


def run_scenario(scenario: dict) -> tuple[dict, FakeTransport]:
    transport = FakeTransport(copy.deepcopy(scenario["responses"]))
    out = {"preflight": None, "token_roles": [], "token_scope": None, "deployment": None, "results": []}
    disposition, body, _, _ = call(transport, PREFLIGHT_READS[0])
    if disposition != "accepted":
        out["preflight"] = disposition
        return out, transport
    user = body["user"]
    roles = ([f"global:{user['global_role']}"] if user.get("global_role") else []) + \
            [f"team:{t['id']}:{t['role']}" for t in user.get("teams", [])]
    out["token_roles"] = roles
    if not roles or any(r.rsplit(":", 1)[-1] not in POLICY["read_only_roles"] for r in roles):
        out["preflight"] = "token_role_not_read_only"
        return out, transport
    out["token_scope"] = {"global": bool(user.get("global_role")), "team_ids": sorted(t["id"] for t in user.get("teams", []))}
    disposition, body, _, _ = call(transport, PREFLIGHT_READS[1])
    if disposition == "accepted":
        out["deployment"] = {k: body.get(k) for k in ("version", "revision", "build_date")}
        out["deployment"]["fleet_version"] = out["deployment"].pop("version")
    out["preflight"] = "approved"
    out["results"] = [read(transport, spec, out["token_scope"]) for spec in scenario["reads"]]
    return out, transport


# ------------------------------------------------------------------ comparison helpers

def mismatches(scenario: dict) -> list[str]:
    out, transport = run_scenario(scenario)
    expected, bad = scenario["expected"], []
    for key in ("preflight", "token_roles", "token_scope", "deployment"):
        if key in expected and out[key] != expected[key]:
            bad.append(f"{key}: {out[key]!r}")
    if "results" in expected:
        if len(out["results"]) != len(expected["results"]):
            bad.append(f"{len(out['results'])} results")
        for got, want in zip(out["results"], expected["results"]):
            for key, value in want.items():
                actual = [i["source_record_id"] for i in got["items"]] if key == "item_ids" else got.get(key)
                if actual != value:
                    bad.append(f"{got['op']} {key}: {actual!r}")
    if "requests_made" in expected and transport.requests != expected["requests_made"]:
        bad.append(f"requests {transport.requests}")
    for key in expected.get("unrequested", []):
        if key in transport.requests:
            bad.append(f"requested {key}")
    text = json.dumps(out)
    bad += [f"sentinel {s} in output" for s in FIXTURE["sentinels"] if s in text]
    return bad


SCENARIOS = {s["name"]: s for s in FIXTURE["scenarios"]}


# ------------------------------------------------------------------ tests

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network use in an offline contract test")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario(name: str) -> None:
    assert mismatches(SCENARIOS[name]) == []


def test_every_scenario_names_its_disposition() -> None:
    for scenario in FIXTURE["scenarios"]:
        assert scenario["description"] and scenario["disposition"], scenario["name"]


def test_fixture_covers_the_required_cases() -> None:
    names = set(SCENARIOS)
    assert {"global_observer_pages_and_omitted_fields", "restricted_team_token", "rate_limited_then_ok",
            "rate_limited_exhausted_and_over_cap", "exact_multiple_ends_on_empty_page", "software_versions_meta_cursor"} <= names


def test_sentinels_are_seeded_in_the_responses() -> None:
    raw = json.dumps([s["responses"] for s in FIXTURE["scenarios"]])
    assert all(sentinel in raw for sentinel in FIXTURE["sentinels"])


def test_approved_reads_are_accepted_rows_of_the_assessment_at_the_same_pin() -> None:
    assert ASSESSMENT["pins"]["fleet"] == FIXTURE["pins"]["fleet_tag"]
    accepted = {r["operation"] for r in ASSESSMENT["capability_rows"] if r["source"] == "fleet" and r["disposition"] == "accepted"}
    assert set(APPROVED_READS) <= accepted
    prohibited = {r["operation"].replace("{id}", ":id") for r in ASSESSMENT["capability_rows"] if r["disposition"] == "prohibited_write"}
    refused = {spec["op"] for spec in SCENARIOS["not_approved_operations_refused"]["reads"]}
    assert prohibited <= refused


def test_status_dispositions_match_the_assessment() -> None:
    names = {e["http_status"]: e["disposition"] for e in ASSESSMENT["error_dispositions"]}
    transport = FakeTransport({f"GET /s{code}": [{"status": code, "body": {}}] for code in (401, 402, 403)})
    for code in (401, 402, 403):
        assert call(transport, f"GET /s{code}")[0] == names[code]


def test_document_states_pins_sources_and_rules() -> None:
    text = DOC.read_text(encoding="utf-8")
    for needle in ("fleet-v4.62.0", "0105dc68e6d702a911db54f99206d0dfff8f0d3f",
                   "a4d541338c4223fff987b96379a87c1e69f6690edf0ad9bdf29236d2fa732d53",
                   "whereFilterHostsByTeams", "retry-after", "has_next_results", "outside_token_scope",
                   "tests/fixtures/planning/e01/fleet-research.json", "test_e01_fleet_research.py"):
        assert needle in text, needle
    for op in list(APPROVED_READS) + list(PREFLIGHT_READS):
        assert f"`{op}`" in text, op
    for code in ("401", "402", "403", "429"):
        assert f"| {code} " in text, code


class TestNegativeControls:
    """Weakened readers must fail the fixture."""

    def fails(self) -> bool:
        return any(mismatches(s) for s in FIXTURE["scenarios"])

    def test_requesting_teams_outside_the_token_scope_is_caught(self, monkeypatch) -> None:
        original = read

        def unscoped(transport, spec, scope):
            return original(transport, spec, {"global": True, "team_ids": []})
        monkeypatch.setitem(globals(), "read", unscoped)
        assert self.fails()

    def test_not_retrying_429_is_caught(self, monkeypatch) -> None:
        monkeypatch.setitem(POLICY, "max_retries", 0)
        assert self.fails()

    def test_uncapped_retry_after_is_caught(self, monkeypatch) -> None:
        monkeypatch.setitem(POLICY, "retry_after_cap_seconds", 10**9)
        assert self.fails()

    def test_stopping_after_the_first_page_is_caught(self, monkeypatch) -> None:
        monkeypatch.setitem(globals(), "page_finished", lambda body, rows, per_page: True)
        assert self.fails()

    def test_ignoring_has_next_results_is_caught(self, monkeypatch) -> None:
        monkeypatch.setitem(globals(), "page_finished", lambda body, rows, per_page: len(rows) < per_page)
        assert mismatches(SCENARIOS["software_versions_meta_cursor"])

    def test_copying_unprojected_host_fields_is_caught(self, monkeypatch) -> None:
        monkeypatch.setitem(globals(), "HOST_PROJECTION", HOST_PROJECTION + ("hostname", "hardware_serial"))
        assert self.fails()
