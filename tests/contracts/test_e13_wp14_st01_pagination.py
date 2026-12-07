"""Offline contract tests for UAD-E13-WP14-T01-ST01 (#999).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/query/pagination/`` against the parent T01 module
(``services/api/query/pagination/query_pagination.py``) and the E13 cursor
contract (``services/api/architecture/contracts/pagination.py``).
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import random
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import api_errors, pagination  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "query" / "pagination"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
QUERY_PAGINATION_PATH = (
    ROOT / "services" / "api" / "query" / "pagination" / "query_pagination.py"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-14-query-pagination.md"
)

PRIMARY_SECRET = b"synthetic-query-pagination-test-key-32b"
WRONG_SECRET = b"wrong-synthetic-query-pagination-key-32"
SECRET_MAP = {
    "primary_synthetic_test_key": PRIMARY_SECRET,
    "wrong_synthetic_test_key": WRONG_SECRET,
}


def _load_query_pagination():
    """Load flat query_pagination.py via spec_from_file_location with sys.modules registered first."""
    name = "query_pagination"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, QUERY_PAGINATION_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


qp = _load_query_pagination()

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
NOW: int = CASES_DATA["now"]


def _dataset(name: str) -> list[dict[str, Any]]:
    return [copy.deepcopy(row) for row in CASES_DATA["datasets"][name]]


def _tenant(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _sign_raw_token(payload: dict[str, Any], secret: bytes) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    enc_raw = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    enc_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{enc_raw}.{enc_sig}"


def _issue_sample_cursor(
    *,
    tenant_name: str = "tenant_alpha",
    dataset_name: str = "concurrent_base",
    sort_field: str = "observed_at",
    filters: dict[str, Any] | None = None,
    limit: int = 2,
    now: int = NOW,
) -> tuple[str, list[dict[str, Any]], str, dict[str, Any]]:
    rows = _dataset(dataset_name)
    tenant_id = _tenant(tenant_name)
    effective_filters = (
        copy.deepcopy(filters) if filters is not None else {"category": "hardware"}
    )
    page1 = qp.paginate(
        rows,
        tenant_id=tenant_id,
        sort_field=sort_field,
        filters=effective_filters,
        limit=limit,
        now=now,
        secret=PRIMARY_SECRET,
    )
    assert page1["next_cursor"] is not None
    return page1["next_cursor"], rows, tenant_id, effective_filters


def _walk_all_pages(
    rows: list[dict[str, Any]],
    *,
    tenant_id: str,
    sort_field: str,
    filters: dict[str, Any],
    limit: int,
    now: int = NOW,
) -> list[list[str]]:
    pages: list[list[str]] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    while True:
        page = qp.paginate(
            rows,
            tenant_id=tenant_id,
            sort_field=sort_field,
            filters=filters,
            cursor=cursor,
            limit=limit,
            now=now,
            secret=PRIMARY_SECRET,
        )
        pages.append([item["id"] for item in page["items"]])
        cursor = page["next_cursor"]
        if cursor is None:
            break
        assert cursor not in seen_cursors
        seen_cursors.add(cursor)
    return pages


# --- 1. Fixture layout, synthetic markers, and contract alignment ------------


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert QUERY_PAGINATION_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for doc in (CASES_DATA, CONTROLS_DATA):
        assert doc["issue"] == 999
        assert doc["work_item"] == "UAD-E13-WP14-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E13-WP14-T01"
        assert doc["contract_version"] == qp.CONTRACT_VERSION
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert "synthetic" in doc["description"].lower()

    bounds = CASES_DATA["bounds"]
    assert bounds["max_page_limit"] == qp.MAX_PAGE_LIMIT
    assert bounds["default_ttl_seconds"] == pagination.DEFAULT_CURSOR_TTL_SECONDS
    assert bounds["max_clock_skew_seconds"] == pagination.MAX_CLOCK_SKEW_SECONDS
    assert bounds["cursor_version"] == pagination.CURSOR_VERSION

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_categories = {
        "concurrent_append",
        "duplicate_sort_key",
        "invalid_cursor",
        "tenant_switch",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert required_categories <= {ctrl["category"] for ctrl in CONTROLS}


# --- 2. Parametrized fixture cases -------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_pagination_fixture_cases(case: dict[str, Any]) -> None:
    op = case["op"]
    expected = case.get("expected", {})

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if op == "single_page":
            result = qp.paginate(
                _dataset(case["dataset"]),
                tenant_id=_tenant(case["tenant"]),
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["limit"],
                now=NOW,
                secret=PRIMARY_SECRET,
            )
            assert [r["id"] for r in result["items"]] == expected["item_ids"]
            assert (result["next_cursor"] is not None) is expected["has_next_cursor"]

        elif op == "full_walk":
            pages = _walk_all_pages(
                _dataset(case["dataset"]),
                tenant_id=_tenant(case["tenant"]),
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["limit"],
            )
            assert pages == expected["pages"]
            flattened = [item_id for page_ids in pages for item_id in page_ids]
            assert flattened == expected["total_unique_ids"]
            assert len(flattened) == len(set(flattened))

        elif op == "canonical_filter_walk":
            rows = _dataset(case["dataset"])
            tenant_id = _tenant(case["tenant"])
            page1 = qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field=case["sort_field"],
                filters=case["page1_filters"],
                limit=case["limit"],
                now=NOW,
                secret=PRIMARY_SECRET,
            )
            assert [r["id"] for r in page1["items"]] == expected["page1_ids"]
            assert page1["next_cursor"] is not None

            page2 = qp.paginate(
                rows,
                tenant_id=tenant_id,
                sort_field=case["sort_field"],
                filters=case["page2_filters"],
                cursor=page1["next_cursor"],
                limit=case["limit"],
                now=NOW,
                secret=PRIMARY_SECRET,
            )
            assert [r["id"] for r in page2["items"]] == expected["page2_ids"]
            assert (page2["next_cursor"] is not None) is expected[
                "page2_has_next_cursor"
            ]

        elif op == "concurrent_mutations":
            rows = _dataset(case["dataset"])
            tenant_id = _tenant(case["tenant"])
            cursor: str | None = None
            seen_ids: list[str] = []
            for step in case["steps"]:
                rows.extend(copy.deepcopy(step["append_before_fetch"]))
                page = qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field=case["sort_field"],
                    filters=case["filters"],
                    cursor=cursor,
                    limit=case["limit"],
                    now=NOW,
                    secret=PRIMARY_SECRET,
                )
                ids = [r["id"] for r in page["items"]]
                assert ids == step["expected_ids"]
                assert (page["next_cursor"] is not None) is step["expected_has_next"]
                seen_ids.extend(ids)
                cursor = page["next_cursor"]
            assert len(seen_ids) == len(set(seen_ids))

        elif op == "empty_and_exact_limit":
            tenant_id = _tenant(case["tenant"])
            empty_res = qp.paginate(
                [],
                tenant_id=tenant_id,
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["exact_limit"],
                now=NOW,
                secret=PRIMARY_SECRET,
            )
            assert empty_res["items"] == expected["empty_items"]
            assert (empty_res["next_cursor"] is not None) is expected[
                "empty_has_next_cursor"
            ]

            exact_res = qp.paginate(
                _dataset(case["dataset"]),
                tenant_id=tenant_id,
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["exact_limit"],
                now=NOW,
                secret=PRIMARY_SECRET,
            )
            assert [r["id"] for r in exact_res["items"]] == expected["exact_ids"]
            assert (exact_res["next_cursor"] is not None) is expected[
                "exact_has_next_cursor"
            ]

        elif op == "cursor_time_boundaries":
            cursor, rows, tenant_id, filters = _issue_sample_cursor(
                tenant_name=case["tenant"],
                dataset_name=case["dataset"],
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["limit"],
                now=NOW,
            )
            for offset_key in ("ttl_offset_seconds", "skew_offset_seconds"):
                page2 = qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field=case["sort_field"],
                    filters=filters,
                    cursor=cursor,
                    limit=case["limit"],
                    now=NOW + case[offset_key],
                    secret=PRIMARY_SECRET,
                )
                assert [r["id"] for r in page2["items"]] == expected["page2_ids"]

        elif op == "tenant_isolation_walk":
            pages_a = _walk_all_pages(
                _dataset(case["dataset_a"]),
                tenant_id=_tenant(case["tenant_a"]),
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["limit"],
            )
            pages_b = _walk_all_pages(
                _dataset(case["dataset_b"]),
                tenant_id=_tenant(case["tenant_b"]),
                sort_field=case["sort_field"],
                filters=case["filters"],
                limit=case["limit"],
            )
            ids_a = [i for p in pages_a for i in p]
            ids_b = [i for p in pages_b for i in p]
            assert ids_a == expected["tenant_a_ids"]
            assert ids_b == expected["tenant_b_ids"]
            assert set(ids_a).isdisjoint(set(ids_b))

        else:
            raise AssertionError(f"Unsupported fixture op: {op}")


# --- 3. Parametrized negative controls ---------------------------------------


def _assert_rejected(fn, expected: dict[str, Any], label: str) -> None:
    exc_name = expected["exception"]
    if exc_name == "ContractValidationError":
        with pytest.raises(api_errors.ContractValidationError) as exc_info:
            fn()
        assert exc_info.value.code == expected["error_code"], label
    elif exc_name == "ValueError":
        with pytest.raises(ValueError):
            fn()
    else:
        raise AssertionError(f"Unsupported exception name: {exc_name}")


@pytest.mark.parametrize("ctrl", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_pagination_negative_controls(ctrl: dict[str, Any]) -> None:
    op = ctrl["operation"]
    expected = ctrl["expected"]
    cid = ctrl["control_id"]

    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no live network allowed")
    ):
        if op == "literal_cursors":
            rows = _dataset("concurrent_base")
            tenant_id = _tenant("tenant_alpha")
            for token in ctrl["tokens"]:
                _assert_rejected(
                    lambda tok=token: qp.paginate(
                        rows,
                        tenant_id=tenant_id,
                        sort_field="observed_at",
                        filters={"category": "hardware"},
                        cursor=tok,
                        now=NOW,
                        secret=PRIMARY_SECRET,
                    ),
                    expected,
                    f"{cid}:{token!r}",
                )

        elif op == "tamper_signature":
            cursor, rows, tenant_id, filters = _issue_sample_cursor()
            payload_part, sig_part = cursor.split(".")
            flipped = "A" if sig_part[0] != "A" else "B"
            tampered = f"{payload_part}.{flipped}{sig_part[1:]}"
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters=filters,
                    cursor=tampered,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                cid,
            )

        elif op == "tamper_payload":
            cursor, rows, tenant_id, filters = _issue_sample_cursor()
            payload_b64, sig_b64 = cursor.split(".")
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            decoded = json.loads(
                base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
            )
            decoded["last_key"] = json.dumps([100, "row-synthetic-01"])
            tampered_raw = json.dumps(
                decoded, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
            tampered_b64 = (
                base64.urlsafe_b64encode(tampered_raw).rstrip(b"=").decode("ascii")
            )
            tampered_token = f"{tampered_b64}.{sig_b64}"
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters=filters,
                    cursor=tampered_token,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                cid,
            )

        elif op == "wrong_secret":
            cursor, rows, tenant_id, filters = _issue_sample_cursor()
            wrong_secret = SECRET_MAP[ctrl["secret_label"]]
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters=filters,
                    cursor=cursor,
                    now=NOW,
                    secret=wrong_secret,
                ),
                expected,
                cid,
            )

        elif op == "time_offset":
            cursor, rows, tenant_id, filters = _issue_sample_cursor()
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters=filters,
                    cursor=cursor,
                    now=NOW + ctrl["now_offset_seconds"],
                    secret=PRIMARY_SECRET,
                ),
                expected,
                cid,
            )

        elif op == "sign_raw_payload":
            rows = _dataset("concurrent_base")
            tenant_id = _tenant("tenant_alpha")
            raw_token = _sign_raw_token(ctrl["raw_payload"], PRIMARY_SECRET)
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field="observed_at",
                    filters={"category": "hardware"},
                    cursor=raw_token,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                cid,
            )

        elif op == "sort_field_switch":
            cursor, rows, tenant_id, filters = _issue_sample_cursor(
                sort_field=ctrl["issue_sort_field"]
            )
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=tenant_id,
                    sort_field=ctrl["replay_sort_field"],
                    filters=filters,
                    cursor=cursor,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                cid,
            )

        elif op == "filter_switch":
            cursor, rows, tenant_id, _ = _issue_sample_cursor(
                filters=ctrl["issue_filters"]
            )
            for idx, replay_filters in enumerate(ctrl["replay_filters_variants"]):
                _assert_rejected(
                    lambda rf=replay_filters: qp.paginate(
                        rows,
                        tenant_id=tenant_id,
                        sort_field="observed_at",
                        filters=rf,
                        cursor=cursor,
                        now=NOW,
                        secret=PRIMARY_SECRET,
                    ),
                    expected,
                    f"{cid}:variant-{idx}",
                )

        elif op == "tenant_switch":
            cursor, rows, _, filters = _issue_sample_cursor(
                tenant_name=ctrl["issue_tenant"]
            )
            replay_tenant_id = _tenant(ctrl["replay_tenant"])
            # Replay against matching rows to prove rejection happens before row slicing.
            _assert_rejected(
                lambda: qp.paginate(
                    rows,
                    tenant_id=replay_tenant_id,
                    sort_field="observed_at",
                    filters=filters,
                    cursor=cursor,
                    now=NOW,
                    secret=PRIMARY_SECRET,
                ),
                expected,
                cid,
            )

        elif op == "shared_vs_tenant_cursor_mismatch":
            tenant_id = ctrl["tenant_id"]
            resource = ctrl["resource"]
            shared_token = pagination.encode_cursor(
                pagination.CursorPosition(
                    resource=resource,
                    tenant_id=None,
                    last_key=json.dumps([200, "row-synthetic-02"]),
                    direction="next",
                    issued_at=NOW,
                ),
                PRIMARY_SECRET,
            )
            tenant_token = pagination.encode_cursor(
                pagination.CursorPosition(
                    resource=resource,
                    tenant_id=tenant_id,
                    last_key=json.dumps([200, "row-synthetic-02"]),
                    direction="next",
                    issued_at=NOW,
                ),
                PRIMARY_SECRET,
            )
            _assert_rejected(
                lambda: pagination.decode_cursor(
                    shared_token,
                    PRIMARY_SECRET,
                    resource=resource,
                    tenant_id=tenant_id,
                    now=NOW,
                ),
                expected,
                f"{cid}:shared-to-tenant",
            )
            _assert_rejected(
                lambda: pagination.decode_cursor(
                    tenant_token,
                    PRIMARY_SECRET,
                    resource=resource,
                    tenant_id=None,
                    now=NOW,
                ),
                expected,
                f"{cid}:tenant-to-shared",
            )

        elif op == "invalid_limits":
            rows = _dataset("concurrent_base")
            tenant_id = _tenant("tenant_alpha")
            for bad_limit in ctrl["limits"]:
                _assert_rejected(
                    lambda lim=bad_limit: qp.paginate(
                        rows,
                        tenant_id=tenant_id,
                        sort_field="observed_at",
                        filters={"category": "hardware"},
                        limit=lim,
                        now=NOW,
                        secret=PRIMARY_SECRET,
                    ),
                    expected,
                    f"{cid}:limit={bad_limit}",
                )

        else:
            raise AssertionError(f"Unsupported control operation: {op}")


# --- 4. Direct permutation & cursor-opacity invariants -----------------------


def test_input_permutation_invariance_with_duplicate_sort_keys() -> None:
    base_rows = _dataset("tie_break_devices")
    tenant_id = _tenant("tenant_alpha")
    expected_pages = _walk_all_pages(
        base_rows,
        tenant_id=tenant_id,
        sort_field="observed_at",
        filters={"category": "hardware"},
        limit=2,
    )
    rng = random.Random(999)
    for _ in range(5):
        shuffled = copy.deepcopy(base_rows)
        rng.shuffle(shuffled)
        assert (
            _walk_all_pages(
                shuffled,
                tenant_id=tenant_id,
                sort_field="observed_at",
                filters={"category": "hardware"},
                limit=2,
            )
            == expected_pages
        )


def test_emitted_cursor_is_opaque_and_carries_keyset_position() -> None:
    cursor, _, tenant_id, filters = _issue_sample_cursor()
    assert cursor.count(".") == 1
    assert "row-synthetic-02" not in cursor
    assert tenant_id not in cursor
    pos = pagination.decode_cursor(
        cursor,
        PRIMARY_SECRET,
        resource=qp._canonical("observed_at", filters),
        tenant_id=tenant_id,
        now=NOW,
    )
    assert pos.direction == "next"
    assert pos.tenant_id == tenant_id
    assert json.loads(pos.last_key) == [200, "row-synthetic-02"]
