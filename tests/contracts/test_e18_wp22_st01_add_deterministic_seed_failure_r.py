"""Offline ST01 contract tests for deterministic seed and failure receipt (UAD-E18-WP22-T01-ST01, #1429).

Exercises the parent T01 defect-linked inventory verifier
(`tests/contracts/e18_wp22_preserve_defect_linked_inventory.py`) against the
ST01 synthetic fixture and fail-closed negative controls at
`tests/fixtures/quality/e18-wp22-st01/add_deterministic_seed_failure_r.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical
    tick counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Fixed integer PRNG seeds (`220142901`, `220142999`) and canonical sorted
    JSON + SHA-256 determinism across two isolated reruns without hosted state.
  - Failure receipt records integer seed, exact pinned source revision digests,
    and failing assertion while scrubbing sensitive keys, inline tokens, and
    home paths so zero secrets appear in receipts.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any outbound network, exec, or sleep call.
  - Fail-closed negative controls: rejects missing/non-int seed, missing pinned
    contract revision, live execution grades, missing tracked links, fixture
    secret leaks, strict replay mismatches, persisted receipt tampering, and
    hygiene boundary mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp22_preserve_defect_linked_inventory.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "observations" / "e18-wp22-defect-linked-inventory.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp22-st01"
    / "add_deterministic_seed_failure_r.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP22-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp22_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE: dict[str, Any] = json.loads(
    PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
)
ST01_FIXTURE: dict[str, Any] = json.loads(
    ST01_FIXTURE_PATH.read_text(encoding="utf-8")
)
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
PRNG_SEED: int = int(ST01_FIXTURE["prng_seed"])
ALT_PRNG_SEED: int = int(ST01_FIXTURE["alternate_prng_seed"])


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _make_frozen_tick_clock(
    frozen_utc: str = FROZEN_CLOCK_UTC,
    *,
    start_tick: int = 0,
    tick_step: int = 1,
) -> tuple[Callable[[], tuple[str, int]], list[int]]:
    """Return an injected frozen UTC + monotonic logical tick counter clock."""
    parsed = datetime.fromisoformat(frozen_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
    iso_frozen = parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    ticks: list[int] = []
    current_tick = start_tick

    def _tick() -> tuple[str, int]:
        nonlocal current_tick
        ticks.append(current_tick)
        tick_val = current_tick
        current_tick += tick_step
        return iso_frozen, tick_val

    return _tick, ticks


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only, PII-free, passive-only, and approval boundaries."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("contains_live_user_or_device_data") is not False:
        errors.append("contains_live_user_or_device_data_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    return errors


def _verify_persisted_receipt(receipt: Mapping[str, Any]) -> None:
    """Fail closed if a persisted failure receipt fails integrity or hygiene checks."""
    if receipt.get("hosted_state_required") is not False:
        raise V.DefectRegressionError(
            "hosted_state_not_allowed",
            "Failure receipt must set hosted_state_required=False",
        )
    if receipt.get("synthetic_only") is not True:
        raise V.DefectRegressionError(
            "non_synthetic_receipt",
            "Failure receipt must set synthetic_only=True",
        )
    seed_val = receipt.get("seed")
    if isinstance(seed_val, bool) or not isinstance(seed_val, int):
        raise V.DefectRegressionError(
            "missing_deterministic_seed",
            "Failure receipt must record an integer seed",
        )
    if not receipt.get("failing_assertion"):
        raise V.DefectRegressionError(
            "missing_failing_assertion",
            "Failure receipt must record failing_assertion",
        )
    rev = receipt.get("source_revision")
    if not isinstance(rev, dict) or not rev.get("pinned_contract_digests"):
        raise V.DefectRegressionError(
            "missing_source_revision",
            "Failure receipt must record pinned source_revision digests",
        )
    recorded_digest = receipt.get("receipt_digest")
    if not recorded_digest:
        raise V.DefectRegressionError(
            "missing_receipt_digest",
            "Failure receipt is missing receipt_digest",
        )
    body = {k: val for k, val in receipt.items() if k != "receipt_digest"}
    expected_digest = V.sha256(V.canonical(body))
    if recorded_digest != expected_digest:
        raise V.DefectRegressionError(
            "receipt_digest_mismatch",
            f"Expected {expected_digest}, got {recorded_digest}",
        )
    leaks = V.find_sensitive_leaks(dict(receipt))
    if leaks:
        raise V.DefectRegressionError(
            "receipt_sensitive_leak",
            f"Sensitive leaks found in receipt: {leaks}",
        )


def _assemble_fragment(spec: Mapping[str, str]) -> str:
    """Assemble synthetic pattern or path string from fixture fragment fields."""
    if "root" in spec:
        return f"{spec['root']}{spec['user']}{spec['tail']}"
    return f"{spec['prefix']}{spec['separator']}{spec['suffix']}"


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str) -> Callable[..., Any]:
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _trap("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, and repository boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP22-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP22-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP22"
    assert ST01_FIXTURE["issue"] == 1429
    assert ST01_FIXTURE["parent_issue"] == 1408
    assert ST01_FIXTURE["epic_issue"] == 1386
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["contains_live_user_or_device_data"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(PRNG_SEED, int) and not isinstance(PRNG_SEED, bool)
    assert isinstance(ALT_PRNG_SEED, int) and not isinstance(ALT_PRNG_SEED, bool)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert _verify_st01_hygiene(ST01_FIXTURE) == []
    assert V.find_sensitive_leaks(ST01_FIXTURE) == []

    for rel_path in ST01_FIXTURE["pinned_contract_paths"]:
        assert (ROOT / rel_path).is_file(), f"Missing pinned contract: {rel_path}"

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_mocked_spies_fail_closed_on_forbidden_calls(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    with pytest.raises(AssertionError, match="socket.create_connection"):
        socket.create_connection(("192.0.2.10", 443), timeout=1)
    with socket.socket() as sock:
        with pytest.raises(AssertionError, match="socket.socket.connect"):
            sock.connect(("192.0.2.10", 443))
    with pytest.raises(AssertionError, match="urllib.request.urlopen"):
        urllib.request.urlopen("https://example.invalid/replay")
    with pytest.raises(AssertionError, match="subprocess.run"):
        subprocess.run(["echo", "synthetic"], check=False)
    with pytest.raises(AssertionError, match="os.system"):
        os.system("true")
    with pytest.raises(AssertionError, match="time.sleep"):
        time.sleep(0.01)

    assert _spy_forbid_network_exec_and_sleep == [
        "socket.create_connection",
        "socket.socket.connect",
        "urllib.request.urlopen",
        "subprocess.run",
        "os.system",
        "time.sleep",
    ]


# ---------------------------------------------------------------------------
# 2. Positive controls: isolated reruns, seeded convergence, failure receipts
# ---------------------------------------------------------------------------


def test_st01_two_isolated_reruns_reproduce_identical_outputs_without_hosted_state(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    ctrl = next(
        c
        for c in ST01_FIXTURE["positive_controls"]
        if c["control_id"] == "POS-ST01-01-ISOLATED-RERUNS"
    )
    tick_clock_a, ticks_a = _make_frozen_tick_clock(
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )
    tick_clock_b, ticks_b = _make_frozen_tick_clock(
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )

    verifier_a = V.DefectLinkedInventoryVerifier(
        fixture=copy.deepcopy(PARENT_FIXTURE),
        execution_grade=ctrl["grade_run_a"],
    )
    verifier_b = V.DefectLinkedInventoryVerifier(
        fixture=copy.deepcopy(PARENT_FIXTURE),
        execution_grade=ctrl["grade_run_b"],
    )

    ts_start_a, tick_start_a = tick_clock_a()
    run_a = verifier_a.replay_all()
    ts_end_a, tick_end_a = tick_clock_a()

    ts_start_b, tick_start_b = tick_clock_b()
    run_b = verifier_b.replay_all()
    ts_end_b, tick_end_b = tick_clock_b()

    assert (ts_start_a, ts_end_a) == (FROZEN_CLOCK_UTC, FROZEN_CLOCK_UTC)
    assert (ts_start_b, ts_end_b) == (FROZEN_CLOCK_UTC, FROZEN_CLOCK_UTC)
    assert (tick_start_a, tick_end_a) == (0, 1)
    assert (tick_start_b, tick_end_b) == (0, 1)
    assert ticks_a == [0, 1]
    assert ticks_b == [0, 1]

    assert run_a["valid"] is True and run_b["valid"] is True
    assert run_a["regressions_verified"] == ctrl["expected_regressions_verified"]
    assert run_b["regressions_verified"] == ctrl["expected_regressions_verified"]
    assert run_a["unsupported_inputs_recorded"] == ctrl["expected_unsupported_recorded"]
    assert run_a["categories"] == ctrl["expected_categories"]
    assert run_a["summary_digest"] == run_b["summary_digest"]
    assert run_a["failure_receipts"] == [] and run_b["failure_receipts"] == []

    tuples_a = [(o.regression_id, o.seed, o.output_digest, o.details) for o in run_a["outcomes"]]
    tuples_b = [(o.regression_id, o.seed, o.output_digest, o.details) for o in run_b["outcomes"]]
    assert _canonical_json(tuples_a) == _canonical_json(tuples_b)
    assert _sha256_digest(tuples_a) == _sha256_digest(tuples_b)

    rev_a = verifier_a.source_revision_manifest()
    rev_b = verifier_b.source_revision_manifest()
    assert _canonical_json(rev_a) == _canonical_json(rev_b)
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_seeded_replay_order_converges_across_fixed_prng_seeds(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    ctrl = next(
        c
        for c in ST01_FIXTURE["positive_controls"]
        if c["control_id"] == "POS-ST01-02-SEEDED-REPLAY-CONVERGENCE"
    )
    dst_reg = next(
        r
        for r in PARENT_FIXTURE["regressions"]
        if r["regression_id"] == ctrl["target_regression_id"]
    )
    golden = dst_reg["fixed_input"]["golden_replay"]
    items = golden["items"]
    spec_raw = golden["spec"]
    pinned_input_digest = V.replay_history.input_digest(items)

    spec = V.replay_history.ReplaySpec(
        tenant_id=spec_raw["tenant_id"],
        window_start=spec_raw["window_start"],
        window_end=spec_raw["window_end"],
        input_digest=pinned_input_digest,
        normalizer_version=spec_raw["normalizer_version"],
        schema_versions=tuple(spec_raw["schema_versions"]),
        projection_version=spec_raw["projection_version"],
        batch_size=spec_raw["batch_size"],
        approvals=tuple(spec_raw["approvals"]),
    )

    ordered_by_seed: list[list[dict[str, Any]]] = []
    digests_by_seed: list[str] = []
    for seed in ctrl["seeds"]:
        rng = random.Random(int(seed))
        permuted = copy.deepcopy(items)
        rng.shuffle(permuted)
        ordered = V.deterministic_replay_order(int(seed), permuted)
        _, rows = V.replay_history.plan(spec, ordered)
        ordered_by_seed.append(ordered)
        digests_by_seed.append(V.replay_history.output_digest(rows))

    assert _canonical_json(ordered_by_seed[0]) == _canonical_json(ordered_by_seed[1])
    assert digests_by_seed[0] == digests_by_seed[1]
    assert digests_by_seed[0] == dst_reg["expected_output"]["replay_output_digest"]
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_failure_receipt_records_seed_revision_assertion_and_replays_identically(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    ctrl = next(
        c
        for c in ST01_FIXTURE["positive_controls"]
        if c["control_id"] == "POS-ST01-03-FAILURE-RECEIPT-DETERMINISM"
    )
    tick_clock, ticks = _make_frozen_tick_clock()

    for scenario in ctrl["scenarios"]:
        mutated = copy.deepcopy(PARENT_FIXTURE)
        target = next(
            r for r in mutated["regressions"] if r["regression_id"] == scenario["regression_id"]
        )
        target["expected_output"][scenario["expected_field"]] = scenario["mutated_expected_value"]

        verifier_one = V.DefectLinkedInventoryVerifier(
            fixture=mutated,
            execution_grade="offline-synthetic",
        )
        verifier_two = V.DefectLinkedInventoryVerifier(
            fixture=copy.deepcopy(mutated),
            execution_grade="approved-isolated-runner",
        )

        recorded_at, tick_idx = tick_clock()
        assert recorded_at == FROZEN_CLOCK_UTC
        run_one = verifier_one.replay_all(fail_on_regression_mismatch=False)
        run_two = verifier_two.replay_all(fail_on_regression_mismatch=False)

        assert run_one["valid"] is False and run_two["valid"] is False
        assert len(run_one["failure_receipts"]) == 1
        assert len(run_two["failure_receipts"]) == 1

        receipt_one = run_one["failure_receipts"][0]
        receipt_two = run_two["failure_receipts"][0]
        assert _canonical_json(receipt_one) == _canonical_json(receipt_two)
        assert receipt_one["receipt_digest"] == receipt_two["receipt_digest"]
        assert receipt_one["regression_id"] == scenario["regression_id"]
        assert receipt_one["seed"] == target["seed"]
        assert receipt_one["hosted_state_required"] is False
        assert receipt_one["synthetic_only"] is True
        assert receipt_one["failing_assertion"].startswith("expected ")
        assert receipt_one["source_revision"] == verifier_one.source_revision_manifest()
        assert receipt_one["source_revision"]["pinned_contract_digests"]
        _verify_persisted_receipt(receipt_one)

        # Persist and reload failure receipt to prove offline replay without hosted state.
        persisted_path = tmp_path / f"{scenario['scenario_id']}_{tick_idx}.json"
        persisted_path.write_text(
            json.dumps(receipt_one, sort_keys=True, indent=2),
            encoding="utf-8",
        )
        reloaded = json.loads(persisted_path.read_text(encoding="utf-8"))
        _verify_persisted_receipt(reloaded)
        assert _canonical_json(reloaded) == _canonical_json(receipt_one)

        # Changing seed alters the receipt digest so seeded reruns are distinguishable.
        alt_receipt = V.build_failure_receipt(
            regression_id=receipt_one["regression_id"],
            seed=ALT_PRNG_SEED,
            source_revision=receipt_one["source_revision"],
            failing_assertion=receipt_one["failing_assertion"],
            evidence=receipt_one["evidence"],
        )
        assert alt_receipt["seed"] == ALT_PRNG_SEED
        assert alt_receipt["receipt_digest"] != receipt_one["receipt_digest"]

    assert ticks == [0, 1, 2]
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_failure_receipt_scrubs_all_secrets_tokens_and_home_paths(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    ctrl = next(
        c
        for c in ST01_FIXTURE["positive_controls"]
        if c["control_id"] == "POS-ST01-04-RECEIPT-SECRET-SCRUBBING"
    )
    verifier = V.DefectLinkedInventoryVerifier(fixture=copy.deepcopy(PARENT_FIXTURE))
    source_revision = verifier.source_revision_manifest()

    sensitive_dict: dict[str, Any] = {}
    for key_name in ctrl["sensitive_key_names"]:
        sensitive_dict[key_name] = f"synthetic-placeholder-{key_name}-value"

    inline_tokens = [_assemble_fragment(spec) for spec in ctrl["inline_pattern_specs"]]
    home_paths = [_assemble_fragment(spec) for spec in ctrl["home_path_specs"]]

    evidence = {
        **sensitive_dict,
        "inline_tokens": inline_tokens,
        "diagnostic_note": f"prefix {inline_tokens[0]} suffix",
        "nested": {
            "paths": home_paths,
            "inner_token": inline_tokens[2],
            "seed": PRNG_SEED,
        },
        "safe_context": "synthetic-replay-context-only",
    }

    receipt = V.build_failure_receipt(
        regression_id="REG-E18-WP22-ID-001",
        seed=PRNG_SEED,
        source_revision=source_revision,
        failing_assertion="dedup_total_keys mismatch: expected 999 != actual 2",
        evidence=evidence,
    )
    _verify_persisted_receipt(receipt)

    rendered = _canonical_json(receipt)
    for key_name in ctrl["sensitive_key_names"]:
        assert receipt["evidence"][key_name] == "[REDACTED]"
        assert f"synthetic-placeholder-{key_name}-value" not in rendered
    for token_val in inline_tokens:
        assert token_val not in rendered
    for raw_path in home_paths:
        assert raw_path not in rendered
    assert receipt["evidence"]["safe_context"] == "synthetic-replay-context-only"
    assert receipt["seed"] == PRNG_SEED
    assert receipt["source_revision"] == source_revision
    assert V.find_sensitive_leaks(receipt) == []

    # Key insertion order in evidence does not change canonical receipt_digest.
    reversed_evidence = dict(reversed(list(evidence.items())))
    receipt_rev = V.build_failure_receipt(
        regression_id="REG-E18-WP22-ID-001",
        seed=PRNG_SEED,
        source_revision=source_revision,
        failing_assertion="dedup_total_keys mismatch: expected 999 != actual 2",
        evidence=reversed_evidence,
    )
    assert receipt_rev["receipt_digest"] == receipt["receipt_digest"]
    assert _canonical_json(receipt_rev) == rendered
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_three_collection_boundary_enforced_for_receipt_context(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    ctrl = next(
        c
        for c in ST01_FIXTURE["positive_controls"]
        if c["control_id"] == "POS-ST01-05-THREE-COLLECTION-BOUNDARY"
    )
    V.validate_collection_boundary("user_data", ctrl["unit_record"])
    for collection in ("hardware_catalog", "software_catalog"):
        for forbidden_key in ctrl["forbidden_catalog_keys"]:
            with pytest.raises(V.DefectRegressionError) as exc_info:
                V.validate_collection_boundary(
                    collection,
                    {"catalog_id": "cat-synthetic-wp22-st01", forbidden_key: "synthetic-val"},
                )
            assert exc_info.value.code == "catalog_unit_identifier_prohibited"
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: fail closed on missing seeds, revisions, leaks, tampers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    mutation = control["mutation"]
    expected_code = control["expected_error_code"]
    mutated = copy.deepcopy(PARENT_FIXTURE)

    if mutation == "clear_regression_seed":
        mutated["regressions"][0].pop("seed", None)
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.validate_fixture_metadata()
    elif mutation == "string_regression_seed":
        mutated["regressions"][0]["seed"] = "220140801"
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.validate_fixture_metadata()
    elif mutation == "missing_pinned_contract_path":
        mutated["pinned_contract_paths"].append("docs/architecture/nonexistent-st01.md")
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.source_revision_manifest()
    elif mutation == "grade_live_production":
        with pytest.raises(V.DefectRegressionError) as exc_info:
            V.DefectLinkedInventoryVerifier(
                fixture=mutated,
                execution_grade="live-production",
            )
    elif mutation == "grade_live_device":
        with pytest.raises(V.DefectRegressionError) as exc_info:
            V.DefectLinkedInventoryVerifier(
                fixture=mutated,
                execution_grade="live-device",
            )
    elif mutation == "clear_tracked_issue":
        mutated["regressions"][0]["tracked_issue"] = ""
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.validate_fixture_metadata()
    elif mutation == "clear_tracked_decision":
        mutated["regressions"][0]["tracked_decision"] = ""
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.validate_fixture_metadata()
    elif mutation == "inject_sensitive_key_in_fixture":
        mutated["regressions"][0]["fixed_input"]["api_key"] = "synthetic-unredacted-leak-value"
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.validate_fixture_metadata()
    elif mutation == "mutate_expected_output_strict":
        mutated["regressions"][0]["expected_output"]["dedup_total_keys"] = 999
        verifier = V.DefectLinkedInventoryVerifier(fixture=mutated)
        with pytest.raises(V.DefectRegressionError) as exc_info:
            verifier.replay_all(fail_on_regression_mismatch=True)
    else:
        raise AssertionError(f"Unknown negative control mutation: {mutation}")

    assert exc_info.value.code == expected_code
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["receipt_tamper_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["receipt_tamper_controls"]],
)
def test_st01_persisted_receipt_tamper_fails_closed(
    control: Mapping[str, Any],
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    verifier = V.DefectLinkedInventoryVerifier(fixture=copy.deepcopy(PARENT_FIXTURE))
    receipt = V.build_failure_receipt(
        regression_id="REG-E18-WP22-ID-001",
        seed=PRNG_SEED,
        source_revision=verifier.source_revision_manifest(),
        failing_assertion="dedup_total_keys mismatch: expected 999 != actual 2",
        evidence={"category": "identity", "dedup_total_keys": 2},
    )
    tampered = copy.deepcopy(receipt)
    mutation = control["mutation"]

    if mutation == "tamper_seed":
        tampered["seed"] = ALT_PRNG_SEED
    elif mutation == "tamper_failing_assertion":
        tampered["failing_assertion"] = "tampered assertion text"
    elif mutation == "tamper_source_revision":
        tampered["source_revision"]["pinned_contract_digests"]["docs/adrs/0001-separate-collections.md"] = "sha256:tampered"
    elif mutation == "set_hosted_state_required_true":
        tampered["hosted_state_required"] = True
    elif mutation == "set_synthetic_only_false":
        tampered["synthetic_only"] = False
    elif mutation == "drop_receipt_digest":
        tampered.pop("receipt_digest", None)
    else:
        raise AssertionError(f"Unknown tamper mutation: {mutation}")

    tampered_path = tmp_path / f"{control['control_id']}.json"
    tampered_path.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8")
    loaded = json.loads(tampered_path.read_text(encoding="utf-8"))

    with pytest.raises(V.DefectRegressionError) as exc_info:
        _verify_persisted_receipt(loaded)
    assert exc_info.value.code == control["expected_error_code"]
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "mutation",
    ST01_FIXTURE["hygiene_boundary_mutations"],
    ids=[m["field"] for m in ST01_FIXTURE["hygiene_boundary_mutations"]],
)
def test_st01_hygiene_boundary_mutations_fail_closed(
    mutation: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    mutated = copy.deepcopy(ST01_FIXTURE)
    mutated[mutation["field"]] = mutation["value"]
    errors = _verify_st01_hygiene(mutated)
    assert mutation["expected_error"] in errors
    assert _spy_forbid_network_exec_and_sleep == []
