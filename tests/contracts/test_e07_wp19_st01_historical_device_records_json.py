"""Offline contract tests for UAD-E07-WP19-T01-ST01 (#556).

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/historical-device-records.json`` against the
bitemporal device history module
(``schemas/user-data/historical-device-records/historical_device_records.py``)
and validates every positive, negative/refusal, and boundary invariant:

- All 3 documented ST01 cases (``rename-suspend-replace-and-late-observation``,
  ``deleted-principal-hidden-in-past-and-present``, and
  ``guards-against-revival``) pass with exact expected outputs, decisions,
  masked timelines, and refusals.
- Bitemporal ``as_of(device, valid_at, known_at)`` determinism: late-arriving
  observations and late renames never alter answers for earlier ``known_at``
  timestamps.
- Registration lifecycle transitions (``registered``, ``suspended``,
  ``reactivated``, ``revoked``, ``retired``, ``replaced``) record actor and
  reason decisions; ``revoked``, ``retired``, and ``replaced`` are terminal in
  valid time while still allowing late events effective before termination.
- Revoked ``grant_id`` associations are never revived by duplicate grants, and
  unknown ``grant_id`` revocations are refused.
- Observations outside registered intervals (before registration, while
  suspended, or at/after revocation or replacement) are retained and counted in
  ``outside_registration`` without appearing in ``observations``.
- Verified deletion tombstones (``principal_deleted``) mask the deleted
  principal as ``<deleted principal>`` in every past and present view and
  exclude that principal's observations while leaving other principals intact.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "historical-device-records.json"
MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "historical-device-records" / "historical_device_records.py"
)
PARENT_TEST_PATH = (
    ROOT / "schemas" / "user-data" / "historical-device-records" / "test_historical_device_records.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "historical-device-records.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP19-T01-ST01.md"

EXPECTED_CASE_NAMES = (
    "rename-suspend-replace-and-late-observation",
    "deleted-principal-hidden-in-past-and-present",
    "guards-against-revival",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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


_HDR_MOD = _load_module("uad_e07_wp19_t01_historical_device_records", MODULE_PATH)

DeviceHistory = _HDR_MOD.DeviceHistory
TimelineError = _HDR_MOD.TimelineError
DELETED_LABEL: str = _HDR_MOD.DELETED_LABEL
REGISTRATION_KINDS: tuple[str, ...] = _HDR_MOD.REGISTRATION_KINDS
TERMINAL: tuple[str, ...] = _HDR_MOD.TERMINAL
run_case = _HDR_MOD.run_case
run_fixture = _HDR_MOD.run_fixture

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

TENANT_ID = FIXTURE_DATA["tenant_id"]
DEVICE_1, DEVICE_2 = FIXTURE_DATA["devices"]
ACTOR_SYNTHETIC = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
PRINCIPAL_1 = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
PRINCIPAL_2 = "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52"
SOURCE_ID = "b418a908-a91a-4e19-aea9-6313375a8a53"


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _make_synthetic_observation(
    *,
    observation_id: str,
    device_uuid: str = DEVICE_1,
    observed_at: str = "2026-07-02T00:00:00Z",
    subject: str = "cpu.logical_processors",
    normalized_value: Any = 8,
    kind: str = "observation",
    supersedes: str | None = None,
) -> dict[str, Any]:
    obs: dict[str, Any] = {
        "observation_id": observation_id,
        "tenant_id": TENANT_ID,
        "device_uuid": device_uuid,
        "subject": subject,
        "source_id": SOURCE_ID,
        "source_record_id": f"src-synthetic-{observation_id}",
        "observed_at": observed_at,
        "time_source": "device",
        "collector_version": "fixture-synthetic-1",
        "schema_version": "2.0.0",
        "raw_value": {"logical_cpus": normalized_value},
        "normalized_value": normalized_value,
        "kind": kind,
    }
    if supersedes is not None:
        obs["supersedes"] = supersedes
    return obs


def _replay_non_error_events(case_name: str, *, exclude_ids: set[str] | None = None) -> Any:
    history = DeviceHistory(TENANT_ID, [DEVICE_1, DEVICE_2])
    skip = exclude_ids or set()
    for step in CASES_BY_NAME[case_name]["steps"]:
        if step["op"] == "record" and not step.get("expect_error"):
            event = step["event"]
            if event["event_id"] not in skip:
                assert history.record(copy.deepcopy(event)) == "recorded"
    return history


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["contract"] == "uad.historical-device-records"
    assert FIXTURE_DATA["contract_version"] == "1.0.0"
    assert FIXTURE_DATA["synthetic"] is True
    assert "synthetic" in FIXTURE_DATA["note"].lower()

    assert set(FIXTURE_DATA["input_contract"].keys()) == {"record", "as_of", "timeline"}
    assert set(FIXTURE_DATA["output_shape"].keys()) == {"as_of", "timeline", "record"}

    assert UUID_RE.fullmatch(TENANT_ID)
    assert len(FIXTURE_DATA["devices"]) == 2
    for device_id in FIXTURE_DATA["devices"]:
        assert UUID_RE.fullmatch(device_id)

    probe_times = FIXTURE_DATA["probe_times"]
    assert len(probe_times) == 26
    assert probe_times == sorted(probe_times)
    assert len(set(probe_times)) == len(probe_times)
    assert probe_times[0] == "2026-07-01T00:00:00Z"
    assert probe_times[-1] == "2026-07-13T12:00:00Z"

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and case["steps"]
        for step in case["steps"]:
            assert step["op"] in {"record", "as_of", "timeline"}
            if step["op"] == "record":
                assert ("expect" in step) ^ bool(step.get("expect_error"))

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "historical-device-records.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "historical-device-records.json" in doc_text
    for name in EXPECTED_CASE_NAMES:
        assert name in doc_text, f"{name} missing from {DOC_PATH}"
    assert PARENT_TEST_PATH.is_file()


def test_offline_stdlib_only_and_no_secret_patterns() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))
    for path in (FIXTURE_PATH, DOC_PATH, PROMPT_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_passes(case: dict[str, Any]) -> None:
    failures = run_case(copy.deepcopy(case), copy.deepcopy(FIXTURE_DATA))
    assert failures == [], f"case {case['name']} failed: {failures}"


def test_full_fixture_replay_determinism_and_sha256_digest() -> None:
    first = run_fixture(FIXTURE_PATH)
    second = run_fixture(FIXTURE_PATH)
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()

    assert first == [] and second == []
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)


def test_step_by_step_replay_for_all_fixture_cases() -> None:
    for case in CASES:
        history = DeviceHistory(TENANT_ID, FIXTURE_DATA["devices"])
        for step in case["steps"]:
            op = step["op"]
            if op == "record":
                if step.get("expect_error"):
                    with pytest.raises(TimelineError):
                        history.record(copy.deepcopy(step["event"]))
                else:
                    assert history.record(copy.deepcopy(step["event"])) == step["expect"]
            elif op == "as_of":
                state = history.as_of(step["device"], step["valid_at"], step["known_at"])
                if "decision_kinds" in step["expect"]:
                    state["decision_kinds"] = [d["kind"] for d in state["decisions"]]
                assert {k: state[k] for k in step["expect"]} == step["expect"]
            elif op == "timeline":
                tl = history.timeline(step["device"], step["known_at"])
                rendered = [[e["kind"], e.get("account_id")] for e in tl] if step.get("compact") else tl
                assert rendered == step["expect"]


def test_bitemporal_past_present_views_and_late_observation_determinism() -> None:
    before = _replay_non_error_events(
        "rename-suspend-replace-and-late-observation", exclude_ids={"e14"}
    )
    after = _replay_non_error_events("rename-suspend-replace-and-late-observation")

    late_recorded_at = "2026-07-09T01:00:00Z"
    for device in FIXTURE_DATA["devices"]:
        for known in FIXTURE_DATA["probe_times"]:
            if known < late_recorded_at:
                assert before.timeline(device, known) == after.timeline(device, known)
                for valid in FIXTURE_DATA["probe_times"]:
                    assert before.as_of(device, valid, known) == after.as_of(device, valid, known)

    # Late observation e14 (effective day 3, recorded day 9) only changes day-3 view from day 9 on
    day3_before_known = after.as_of(DEVICE_1, "2026-07-03T12:00:00Z", "2026-07-06T00:00:00Z")
    day3_after_known = after.as_of(DEVICE_1, "2026-07-03T12:00:00Z", "2026-07-10T00:00:00Z")
    assert day3_before_known["observations"] == {"cpu.logical_processors": 4}
    assert day3_after_known["observations"] == {"cpu.logical_processors": 16}

    # Decisions carry exact event/kind/actor/reason and replacement links both devices
    dv1_final = after.as_of(DEVICE_1, "2026-07-08T00:00:00Z", "2026-07-10T00:00:00Z")
    assert dv1_final["status"] == "retired"
    assert dv1_final["replaced_by"] == DEVICE_2
    assert dv1_final["replaces"] is None
    assert dv1_final["decisions"] == [
        {"event": "e01", "kind": "registered", "actor": ACTOR_SYNTHETIC, "reason": "synthetic registered"},
        {"event": "e08", "kind": "suspended", "actor": ACTOR_SYNTHETIC, "reason": "synthetic suspended"},
        {"event": "e09", "kind": "reactivated", "actor": ACTOR_SYNTHETIC, "reason": "synthetic reactivated"},
        {"event": "e11", "kind": "replaced", "actor": ACTOR_SYNTHETIC, "reason": "synthetic replaced"},
    ]

    dv2_before = after.as_of(DEVICE_2, "2026-07-06T00:00:00Z", "2026-07-10T00:00:00Z")
    assert dv2_before["status"] == "unregistered"
    assert dv2_before["replaces"] is None
    assert dv2_before["associations"] == []

    dv2_after = after.as_of(DEVICE_2, "2026-07-08T00:00:00Z", "2026-07-10T00:00:00Z")
    assert dv2_after["status"] == "registered"
    assert dv2_after["replaces"] == DEVICE_1
    assert dv2_after["replaced_by"] is None
    assert dv2_after["observations"] == {"cpu.logical_processors": 32}
    assert dv2_after["decisions"] == [
        {"event": "e11", "kind": "replaced", "actor": ACTOR_SYNTHETIC, "reason": "synthetic replaced"}
    ]


def test_deleted_principal_tombstone_hidden_in_every_past_and_present_view() -> None:
    history = _replay_non_error_events("deleted-principal-hidden-in-past-and-present")
    forbidden = (PRINCIPAL_2, "o-p2")

    for device in FIXTURE_DATA["devices"]:
        for known in (*FIXTURE_DATA["probe_times"], "2099-01-01T00:00:00Z"):
            tl_text = json.dumps(history.timeline(device, known))
            for token in forbidden:
                assert token not in tl_text
            for valid in FIXTURE_DATA["probe_times"]:
                view = history.as_of(device, valid, known)
                view_text = json.dumps(view)
                for token in forbidden:
                    assert token not in view_text

    # Day 2 view masks P2 as <deleted principal> and retains P1's observation (8)
    day2 = history.as_of(DEVICE_1, "2026-07-02T03:00:00Z", "2026-07-02T03:00:00Z")
    assert day2["associations"] == [
        [DELETED_LABEL, "shared_user"],
        [PRINCIPAL_1, "primary_user"],
    ]
    assert day2["observations"] == {"cpu.logical_processors": 8}

    # Day 3 view from day 11 shows P1's late observation (16) while keeping P2 hidden
    day3 = history.as_of(DEVICE_1, "2026-07-03T12:00:00Z", "2026-07-11T00:00:00Z")
    assert day3["observations"] == {"cpu.logical_processors": 16}

    # Non-compact timeline masks P2's grant entry and leaves P1's grant entry intact
    full_tl = history.timeline(DEVICE_1, "2026-07-11T00:00:00Z")
    grant_entries = {e["event_id"]: e["account_id"] for e in full_tl if e["kind"] == "association_granted"}
    assert grant_entries == {"e03": PRINCIPAL_1, "e04": DELETED_LABEL}


def test_guards_against_revival_and_outside_registration_accounting() -> None:
    history = DeviceHistory(TENANT_ID, FIXTURE_DATA["devices"])
    case = CASES_BY_NAME["guards-against-revival"]
    for step in case["steps"]:
        if step["op"] == "record":
            event = copy.deepcopy(step["event"])
            if step.get("expect_error"):
                with pytest.raises(TimelineError):
                    history.record(event)
            else:
                assert history.record(event) == "recorded"

    # Late rename effective day 6 is visible only when known_at >= day 12
    assert history.as_of(DEVICE_1, "2026-07-06T12:00:00Z", "2026-07-11T00:00:00Z")["label"] == "lab-pc-renamed"
    day6_known_13 = history.as_of(DEVICE_1, "2026-07-06T12:00:00Z", "2026-07-13T00:00:00Z")
    assert day6_known_13["label"] == "lab-pc-late-name"
    assert day6_known_13["status"] == "registered"

    # Observation after replacement is retained in outside_registration, never in observations
    day9 = history.as_of(DEVICE_1, "2026-07-09T12:00:00Z", "2026-07-13T00:00:00Z")
    assert day9["status"] == "retired"
    assert day9["outside_registration"] == 1
    assert day9["observations"] == {"cpu.logical_processors": 16}


@pytest.mark.parametrize("terminal_kind", ["revoked", "retired"])
def test_registration_revocation_and_retirement_are_terminal_with_late_past_writes(
    terminal_kind: str,
) -> None:
    assert set(TERMINAL) == {"revoked", "retired", "replaced"}
    assert set(REGISTRATION_KINDS) == {
        "registered", "suspended", "reactivated", "revoked", "retired", "replaced"
    }

    history = DeviceHistory(TENANT_ID, [DEVICE_1])
    assert history.record(
        {
            "event_id": "reg-1",
            "kind": "registered",
            "device_uuid": DEVICE_1,
            "effective_at": "2026-07-01T00:00:00Z",
            "recorded_at": "2026-07-01T00:00:00Z",
            "actor": ACTOR_SYNTHETIC,
            "reason": "synthetic registration",
        }
    ) == "recorded"
    assert history.record(
        {
            "event_id": "term-1",
            "kind": terminal_kind,
            "device_uuid": DEVICE_1,
            "effective_at": "2026-07-05T00:00:00Z",
            "recorded_at": "2026-07-05T00:00:00Z",
            "actor": ACTOR_SYNTHETIC,
            "reason": f"synthetic {terminal_kind}",
        }
    ) == "recorded"

    # Events effective after revocation/retirement are refused
    for idx, kind in enumerate(("reactivated", "suspended", "retired", "revoked", "replaced")):
        ev: dict[str, Any] = {
            "event_id": f"post-term-{idx}",
            "kind": kind,
            "device_uuid": DEVICE_1,
            "effective_at": "2026-07-06T00:00:00Z",
            "recorded_at": "2026-07-07T00:00:00Z",
            "actor": ACTOR_SYNTHETIC,
            "reason": "synthetic post-terminal attempt",
        }
        if kind == "replaced":
            ev["new_device"] = DEVICE_2
        with pytest.raises(TimelineError, match="cannot change afterwards"):
            history.record(ev)

    # Late observation effective BEFORE termination is accepted and counted inside registration
    assert history.record(
        {
            "event_id": "obs-before-term",
            "kind": "observation",
            "device_uuid": DEVICE_1,
            "principal_id": PRINCIPAL_1,
            "effective_at": "2026-07-02T00:00:00Z",
            "recorded_at": "2026-07-08T00:00:00Z",
            "observation": _make_synthetic_observation(
                observation_id="obs-before-term", observed_at="2026-07-02T00:00:00Z", normalized_value=12
            ),
        }
    ) == "recorded"

    # Observation at exact termination instant falls outside [start, end)
    assert history.record(
        {
            "event_id": "obs-at-term",
            "kind": "observation",
            "device_uuid": DEVICE_1,
            "principal_id": PRINCIPAL_1,
            "effective_at": "2026-07-05T00:00:00Z",
            "recorded_at": "2026-07-09T00:00:00Z",
            "observation": _make_synthetic_observation(
                observation_id="obs-at-term", observed_at="2026-07-05T00:00:00Z", normalized_value=24
            ),
        }
    ) == "recorded"

    view = history.as_of(DEVICE_1, "2026-07-06T00:00:00Z", "2026-07-10T00:00:00Z")
    assert view["status"] == terminal_kind
    assert view["observations"] == {"cpu.logical_processors": 12}
    assert view["outside_registration"] == 1
    assert [d["kind"] for d in view["decisions"]] == ["registered", terminal_kind]


def test_refusal_invariants_intervals_corrections_and_deleted_outside_obs() -> None:
    history = DeviceHistory(TENANT_ID, [DEVICE_1])
    assert history.record(
        {
            "event_id": "ev-reg",
            "kind": "registered",
            "device_uuid": DEVICE_1,
            "effective_at": "2026-07-02T00:00:00Z",
            "recorded_at": "2026-07-02T00:00:00Z",
            "actor": ACTOR_SYNTHETIC,
            "reason": "synthetic registered",
        }
    ) == "recorded"

    # Backwards recorded_at refused
    with pytest.raises(TimelineError, match="recorded_at must not go backwards"):
        history.record(
            {
                "event_id": "ev-backwards",
                "kind": "renamed",
                "device_uuid": DEVICE_1,
                "label": "synthetic-backwards",
                "effective_at": "2026-07-02T00:00:00Z",
                "recorded_at": "2026-07-01T23:59:59Z",
            }
        )

    # Duplicate event_id refused
    with pytest.raises(TimelineError, match="event_id already recorded"):
        history.record(
            {
                "event_id": "ev-reg",
                "kind": "renamed",
                "device_uuid": DEVICE_1,
                "label": "synthetic-dup",
                "effective_at": "2026-07-02T00:00:00Z",
                "recorded_at": "2026-07-02T01:00:00Z",
            }
        )

    # Unknown event kind refused
    with pytest.raises(TimelineError, match="unknown event kind"):
        history.record(
            {
                "event_id": "ev-unknown-kind",
                "kind": "synthetic_unknown_kind",
                "device_uuid": DEVICE_1,
                "effective_at": "2026-07-02T00:00:00Z",
                "recorded_at": "2026-07-02T01:00:00Z",
            }
        )

    # Missing actor or reason refused
    for bad_fields in ({"actor": "", "reason": "ok"}, {"actor": ACTOR_SYNTHETIC, "reason": ""}):
        with pytest.raises(TimelineError, match="actor and reason"):
            history.record(
                {
                    "event_id": f"ev-bad-{bad_fields['actor']}-{bad_fields['reason']}",
                    "kind": "suspended",
                    "device_uuid": DEVICE_1,
                    "effective_at": "2026-07-03T00:00:00Z",
                    "recorded_at": "2026-07-03T00:00:00Z",
                    **bad_fields,
                }
            )

    # Unknown grant revocation refused
    with pytest.raises(TimelineError, match="unknown grant"):
        history.record(
            {
                "event_id": "ev-revoke-missing",
                "kind": "association_revoked",
                "grant_id": "grant-synthetic-missing",
                "device_uuid": DEVICE_1,
                "effective_at": "2026-07-03T00:00:00Z",
                "recorded_at": "2026-07-03T00:00:00Z",
            }
        )

    # Quarantined observation (unknown device) refused
    with pytest.raises(TimelineError, match="observation quarantined"):
        history.record(
            {
                "event_id": "ev-obs-unknown-dev",
                "kind": "observation",
                "device_uuid": "11111111-2222-4333-8444-555555555555",
                "principal_id": PRINCIPAL_1,
                "effective_at": "2026-07-03T00:00:00Z",
                "recorded_at": "2026-07-03T00:00:00Z",
                "observation": _make_synthetic_observation(
                    observation_id="obs-unknown-dev",
                    device_uuid="11111111-2222-4333-8444-555555555555",
                    observed_at="2026-07-03T00:00:00Z",
                ),
            }
        )

    # Observation before registration counts as outside_registration unless its principal is deleted
    assert history.record(
        {
            "event_id": "ev-obs-p2-pre",
            "kind": "observation",
            "device_uuid": DEVICE_1,
            "principal_id": PRINCIPAL_2,
            "effective_at": "2026-07-01T12:00:00Z",
            "recorded_at": "2026-07-03T00:00:00Z",
            "observation": _make_synthetic_observation(
                observation_id="obs-p2-pre", observed_at="2026-07-01T12:00:00Z", normalized_value=2
            ),
        }
    ) == "recorded"
    assert history.as_of(DEVICE_1, "2026-07-03T00:00:00Z", "2026-07-03T00:00:00Z")["outside_registration"] == 1

    # Observation at exact registration start + #514 correction superseding it
    assert history.record(
        {
            "event_id": "ev-obs-p1-start",
            "kind": "observation",
            "device_uuid": DEVICE_1,
            "principal_id": PRINCIPAL_1,
            "effective_at": "2026-07-02T00:00:00Z",
            "recorded_at": "2026-07-04T00:00:00Z",
            "observation": _make_synthetic_observation(
                observation_id="obs-p1-start", observed_at="2026-07-02T00:00:00Z", normalized_value=8
            ),
        }
    ) == "recorded"
    assert history.record(
        {
            "event_id": "ev-obs-p1-corr",
            "kind": "observation",
            "device_uuid": DEVICE_1,
            "principal_id": PRINCIPAL_1,
            "effective_at": "2026-07-02T00:00:00Z",
            "recorded_at": "2026-07-05T00:00:00Z",
            "observation": _make_synthetic_observation(
                observation_id="obs-p1-corr",
                observed_at="2026-07-02T00:00:00Z",
                normalized_value=16,
                kind="correction",
                supersedes="obs-p1-start",
            ),
        }
    ) == "recorded"

    # Deleting P2 removes P2's pre-registration observation from outside_registration too
    assert history.record(
        {
            "event_id": "ev-del-p2",
            "kind": "principal_deleted",
            "principal_id": PRINCIPAL_2,
            "deletion_request_id": "del-synthetic-edge-1",
            "effective_at": "2026-07-06T00:00:00Z",
            "recorded_at": "2026-07-06T00:00:00Z",
        }
    ) == "recorded"
    final_view = history.as_of(DEVICE_1, "2026-07-06T00:00:00Z", "2026-07-06T00:00:00Z")
    assert final_view["observations"] == {"cpu.logical_processors": 16}
    assert final_view["outside_registration"] == 0


def test_negative_controls_fail_when_invariants_are_weakened(monkeypatch: pytest.MonkeyPatch) -> None:
    original_record = DeviceHistory.record

    def lax_record(self: Any, event: dict[str, Any]) -> str:
        if event["kind"] == "association_granted":
            self.events.append(dict(event))
            return "recorded"
        return original_record(self, event)

    with monkeypatch.context() as mp:
        mp.setattr(DeviceHistory, "record", lax_record)
        assert run_case(copy.deepcopy(CASES_BY_NAME["guards-against-revival"]), copy.deepcopy(FIXTURE_DATA))

    with monkeypatch.context() as mp:
        mp.setattr(DeviceHistory, "_deleted", lambda self: set())
        failures = run_case(
            copy.deepcopy(CASES_BY_NAME["deleted-principal-hidden-in-past-and-present"]),
            copy.deepcopy(FIXTURE_DATA),
        )
        assert any("still shown" in msg for msg in failures)

    original_as_of = DeviceHistory.as_of
    with monkeypatch.context() as mp:
        mp.setattr(
            DeviceHistory,
            "as_of",
            lambda self, device, valid_at, known_at: original_as_of(
                self, device, valid_at, "2099-01-01T00:00:00Z"
            ),
        )
        assert run_case(
            copy.deepcopy(CASES_BY_NAME["rename-suspend-replace-and-late-observation"]),
            copy.deepcopy(FIXTURE_DATA),
        )
