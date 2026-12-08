"""Pure-stdlib live E2E smoke test for the Alpha Live-Lab Compose stack.

Hits live loopback services:
- ``http://127.0.0.1:18090`` (``oidc-stub``)
- ``http://127.0.0.1:18082`` (``ingest-gateway``)
- ``http://127.0.0.1:18080`` (``api``)
- ``http://127.0.0.1:18081`` (``dashboard``)

Verifies health/readiness probes, OIDC token minting, synthetic observation
ingestion, ``ingest-worker`` projection into PostgreSQL 16, tenant-scoped API
reads, shared catalog reads, Dashboard BFF SSR rendering, and ``NC-01..NC-08``.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
import sys
import time
from typing import Any
import urllib.error
import urllib.request
import uuid

OIDC_URL = os.environ.get("UAD_OIDC_URL", "http://127.0.0.1:18090").rstrip("/")
INGEST_URL = os.environ.get("UAD_INGEST_URL", "http://127.0.0.1:18082").rstrip("/")
API_URL = os.environ.get("UAD_API_URL", "http://127.0.0.1:18080").rstrip("/")
DASHBOARD_URL = os.environ.get("UAD_DASHBOARD_URL", "http://127.0.0.1:18081").rstrip("/")

TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_A = "11111111-1111-4111-8111-111111111111"
SOURCE_A = "33333333-3333-4333-8333-333333333333"
CONSENT_EVENT_A = "44444444-4444-4444-8444-444444444444"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _http(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read()
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), hdrs, exc.read()


def _req_id(tag: str) -> str:
    return f"req-smoke-{tag}-{uuid.uuid4().hex[:8]}"


def _mint_token(client_id: str) -> str:
    status, _, raw = _http(
        "POST",
        f"{OIDC_URL}/oauth/token",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"grant_type": "client_credentials", "client_id": client_id}).encode("utf-8"),
    )
    assert status == 200, f"token mint failed for {client_id}: {status} {raw!r}"
    return json.loads(raw.decode("utf-8"))["access_token"]


def _make_envelope(
    *,
    source_record_id: str,
    tenant_id: str = TENANT_A,
    device_id: str = DEVICE_A,
    raw_value: dict[str, Any] | None = None,
    normalized_value: dict[str, Any] | None = None,
    catalog_id: str | None = None,
    match_confidence: float | None = None,
    quality: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = hashlib.sha256(f"{SOURCE_A}\x1f{source_record_id}".encode("utf-8")).hexdigest()
    env: dict[str, Any] = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "observation_id": str(uuid.uuid4()),
        "idempotency_key": f"uad-idem-v1/{tenant_id}/{digest}",
        "source_id": SOURCE_A,
        "source_record_id": source_record_id,
        "observed_at": now_iso,
        "ingested_at": now_iso,
        "clock": {"origin": "collector", "quality": "synchronized", "skew_ms": 0},
        "collector_version": "1.0.0",
        "schema_version": "2.0.0",
        "consent": {"purpose": "passive_discovery", "consent_event_id": CONSENT_EVENT_A},
        "payload_schema": {"id": "uad.payload.boinc.host", "version": "1.0.0"},
        "raw_value": (
            raw_value
            if raw_value is not None
            else {"field_name": "cpu_model", "label": "AlphaSynthCPU 1000", "ncpus": 8}
        ),
        "normalized_value": (
            normalized_value
            if normalized_value is not None
            else {"field_name": "cpu_model", "value": "AlphaSynthCPU 1000"}
        ),
        "catalog_id": catalog_id,
        "match_confidence": match_confidence,
    }
    if quality is not None:
        env["quality"] = quality
    return env


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def main() -> int:
    # 1. Probes across all HTTP services
    for name, base in (
        ("oidc-stub", OIDC_URL),
        ("ingest-gateway", INGEST_URL),
        ("api", API_URL),
        ("dashboard", DASHBOARD_URL),
    ):
        for probe in ("/healthz", "/readyz"):
            status, _, raw = _http("GET", f"{base}{probe}")
            assert status == 200, f"{name} {probe} returned {status}: {raw!r}"
    st_disc, _, _ = _http("GET", f"{OIDC_URL}/.well-known/openid-configuration")
    st_jwks, _, raw_jwks = _http("GET", f"{OIDC_URL}/.well-known/jwks.json")
    assert st_disc == 200 and st_jwks == 200
    assert len(json.loads(raw_jwks.decode("utf-8"))["keys"]) >= 2

    # 2. Mint OIDC tokens
    user_token = _mint_token("user-a")
    col_token = _mint_token("collector-a")
    revoked_token = _mint_token("collector-revoked")

    # 3. Ingest synthetic passive observation -> wait for ingest-worker projection -> query API
    smoke_rec_id = f"smoke-live-{uuid.uuid4().hex[:12]}"
    valid_obs = _make_envelope(source_record_id=smoke_rec_id)
    ing_status, _, ing_raw = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("ingest"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [valid_obs],
            }
        ).encode("utf-8"),
    )
    assert ing_status == 202, f"ingest failed: {ing_status} {ing_raw!r}"
    ing_doc = json.loads(ing_raw.decode("utf-8"))
    assert ing_doc["receipt"]["counts"]["accepted"] == 1, ing_doc

    projected_items: list[dict[str, Any]] = []
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        obs_status, _, obs_raw = _http(
            "GET",
            f"{API_URL}/api/v1/tenants/{TENANT_A}/observations?limit=200",
            headers={
                "Authorization": f"Bearer {user_token}",
                "X-Request-Id": _req_id("poll"),
                "X-Tenant-Id": TENANT_A,
            },
        )
        assert obs_status == 200, f"observations query failed: {obs_status} {obs_raw!r}"
        items = json.loads(obs_raw.decode("utf-8"))["items"]
        if any(it.get("source_record_id") == smoke_rec_id for it in items):
            projected_items = items
            break
        time.sleep(0.5)
    assert projected_items, f"observation {smoke_rec_id} was not projected within 30s"

    # 3b. Verify collector-agent end-to-end delivery from source-emulators -> ingest -> worker -> PG -> API
    agent_projected: list[dict[str, Any]] = []
    agent_deadline = time.monotonic() + 30.0
    while time.monotonic() < agent_deadline:
        ag_status, _, ag_raw = _http(
            "GET",
            f"{API_URL}/api/v1/tenants/{TENANT_A}/observations?limit=200",
            headers={
                "Authorization": f"Bearer {user_token}",
                "X-Request-Id": _req_id("agent-poll"),
                "X-Tenant-Id": TENANT_A,
            },
        )
        assert ag_status == 200, f"agent observations query failed: {ag_status} {ag_raw!r}"
        ag_items = json.loads(ag_raw.decode("utf-8"))["items"]
        if any(it.get("source_record_id") == "collector-agent-boinc-heartbeat" for it in ag_items):
            agent_projected = ag_items
            break
        time.sleep(0.5)
    assert agent_projected, "collector-agent observation collector-agent-boinc-heartbeat was not projected within 30s"

    # 4. Shared catalog API reads (seeded by 5A seeder)
    cat_idx_st, _, _ = _http(
        "GET",
        f"{API_URL}/api/v1/hardware/catalog",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": _req_id("hwidx")},
    )
    assert cat_idx_st == 200
    cat_prod_st, _, cat_prod_raw = _http(
        "GET",
        f"{API_URL}/api/v1/hardware/catalog/products",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": _req_id("hwprod")},
    )
    assert cat_prod_st == 200
    hw_items = json.loads(cat_prod_raw.decode("utf-8"))["items"]
    assert any(it.get("title") == "AlphaSynthCPU 1000" for it in hw_items), hw_items

    # 5. Dashboard BFF SSR checks
    bff_st, bff_hdrs, bff_raw = _http("GET", f"{DASHBOARD_URL}/inventory")
    assert bff_st == 200
    bff_html = bff_raw.decode("utf-8")
    assert "Private Tenant Inventory" in bff_html
    assert "Inventory overview" in bff_html
    assert "status-region" in bff_html
    assert "alert-region" in bff_html
    assert TENANT_A not in bff_html
    cookie_header = bff_hdrs.get("set-cookie", "").split(";", 1)[0]
    assert cookie_header.startswith("uad_session="), bff_hdrs

    cat_ssr_st, _, cat_ssr_raw = _http(
        "GET",
        f"{DASHBOARD_URL}/catalog/hardware",
        headers={"Cookie": cookie_header},
    )
    assert cat_ssr_st == 200
    assert "Shared Public Catalog" in cat_ssr_raw.decode("utf-8")

    # 6. NC-01: Passive boundary & mutating writes rejected
    bad_obs = _make_envelope(
        source_record_id=f"smoke-nc01-{uuid.uuid4().hex[:8]}",
        raw_value={"workload_started": True, "project_attach": "https://example.invalid"},
    )
    nc01_ing_st, _, nc01_ing_raw = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc01-ing"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [bad_obs],
            }
        ).encode("utf-8"),
    )
    assert nc01_ing_st == 202
    assert json.loads(nc01_ing_raw.decode("utf-8"))["receipt"]["counts"]["rejected"] == 1

    nc01_cat_st, _, _ = _http(
        "POST",
        f"{API_URL}/api/v1/hardware/catalog",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": _req_id("nc01-cat")},
        body=b"{}",
    )
    assert nc01_cat_st == 403

    nc01_con_st, _, _ = _http(
        "POST",
        f"{API_URL}/api/v1/tenants/{TENANT_A}/consents",
        headers={
            "Authorization": f"Bearer {user_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc01-con"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps({"purpose": "passive_discovery", "bundled": True}).encode("utf-8"),
    )
    assert nc01_con_st in {400, 422}

    # 7. NC-02: Tenant isolation across API, Ingest, and Dashboard BFF
    nc02_api_st, nc02_api_hdrs, _ = _http(
        "GET",
        f"{API_URL}/api/v1/tenants/{TENANT_B}/devices",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": _req_id("nc02-api"),
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert nc02_api_st == 403
    assert nc02_api_hdrs.get("content-type") == "application/problem+json"

    nc02_ing_st, _, _ = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc02-ing"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [_make_envelope(source_record_id="cross-tenant", tenant_id=TENANT_B)],
            }
        ).encode("utf-8"),
    )
    assert nc02_ing_st == 403

    nc02_bff_url_st, _, _ = _http("GET", f"{DASHBOARD_URL}/inventory?tenant_id={TENANT_A}")
    assert nc02_bff_url_st == 400
    nc02_bff_swap_st, _, _ = _http(
        "POST",
        f"{DASHBOARD_URL}/bff/tenant",
        headers={"Cookie": cookie_header, "Content-Type": "application/json"},
        body=json.dumps({"tenant_id": TENANT_B}).encode("utf-8"),
    )
    assert nc02_bff_swap_st == 403

    # 8. NC-03: Three-collection boundary (shared catalog rejects tenant context)
    nc03_hdr_st, _, _ = _http(
        "GET",
        f"{API_URL}/api/v1/hardware/catalog",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": _req_id("nc03-hdr"),
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert nc03_hdr_st == 403
    nc03_qry_st, _, _ = _http(
        "GET",
        f"{API_URL}/api/v1/software/catalog?tenant_id={TENANT_A}",
        headers={"Authorization": f"Bearer {user_token}", "X-Request-Id": _req_id("nc03-qry")},
    )
    assert nc03_qry_st == 403

    # 9. NC-04: Deduplication idempotency & conflict detection
    dup_st, _, dup_raw = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc04-dup"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [valid_obs],
            }
        ).encode("utf-8"),
    )
    assert dup_st == 202
    assert json.loads(dup_raw.decode("utf-8"))["receipt"]["counts"]["duplicate"] == 1

    conflict_obs = dict(valid_obs)
    conflict_obs["raw_value"] = {"field_name": "cpu_model", "label": "MutatedCPU", "ncpus": 16}
    conf_st, _, conf_raw = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc04-conf"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [conflict_obs],
            }
        ).encode("utf-8"),
    )
    assert conf_st == 202
    assert json.loads(conf_raw.decode("utf-8"))["receipt"]["counts"]["conflict"] == 1

    # 10. NC-05: Explicit unknown / null preserved through PG 16 projection
    unk_rec_id = f"smoke-unk-{uuid.uuid4().hex[:12]}"
    unk_obs = _make_envelope(
        source_record_id=unk_rec_id,
        raw_value={"field_name": "cpu_clock_mhz", "label": "UnverifiedProbe"},
        normalized_value={
            "field_name": "cpu_clock_mhz",
            "value": None,
            "value_state": "unknown",
            "permission_state": "denied",
        },
        catalog_id=None,
        match_confidence=None,
        quality={"state": "unknown", "reasons": ["permission_denied"]},
    )
    unk_st, _, unk_raw = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {col_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc05"),
            "X-Tenant-Id": TENANT_A,
        },
        body=json.dumps(
            {
                "batch_version": "1.0.0",
                "batch_id": str(uuid.uuid4()),
                "observations": [unk_obs],
            }
        ).encode("utf-8"),
    )
    assert unk_st == 202 and json.loads(unk_raw.decode("utf-8"))["receipt"]["counts"]["accepted"] == 1
    unk_item: dict[str, Any] | None = None
    unk_deadline = time.monotonic() + 30.0
    while time.monotonic() < unk_deadline:
        _, _, list_raw = _http(
            "GET",
            f"{API_URL}/api/v1/tenants/{TENANT_A}/observations?limit=200",
            headers={
                "Authorization": f"Bearer {user_token}",
                "X-Request-Id": _req_id("nc05-poll"),
                "X-Tenant-Id": TENANT_A,
            },
        )
        for it in json.loads(list_raw.decode("utf-8"))["items"]:
            if it.get("source_record_id") == unk_rec_id:
                unk_item = it
                break
        if unk_item is not None:
            break
        time.sleep(0.5)
    assert unk_item is not None
    assert unk_item["catalog_id"] is None and unk_item["match_confidence"] is None

    # 11. NC-06: Missing auth, alg=none, revoked credential, tampered BFF cookie -> 401
    nc06_missing_st, _, _ = _http(
        "GET",
        f"{API_URL}/api/v1/tenants/{TENANT_A}/devices",
        headers={"X-Request-Id": _req_id("nc06-miss")},
    )
    assert nc06_missing_st == 401

    hdr_none = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    pl_none = _b64url(json.dumps({"sub": "user-a", "tenant_id": TENANT_A}).encode("utf-8"))
    nc06_none_st, _, _ = _http(
        "GET",
        f"{API_URL}/api/v1/tenants/{TENANT_A}/devices",
        headers={
            "Authorization": f"Bearer {hdr_none}.{pl_none}.sig",
            "X-Request-Id": _req_id("nc06-none"),
        },
    )
    assert nc06_none_st == 401

    nc06_rev_st, _, nc06_rev_raw = _http(
        "POST",
        f"{INGEST_URL}/v1/observations:batch",
        headers={
            "Authorization": f"Bearer {revoked_token}",
            "Content-Type": "application/json",
            "X-Request-Id": _req_id("nc06-rev"),
            "X-Tenant-Id": TENANT_A,
        },
        body=b"{}",
    )
    assert nc06_rev_st == 401
    assert "credential_revoked" not in nc06_rev_raw.decode("utf-8")

    nc06_bff_st, _, _ = _http(
        "GET",
        f"{DASHBOARD_URL}/inventory",
        headers={"Cookie": "uad_session=forged-session.deadbeef"},
    )
    assert nc06_bff_st == 401

    # 12. NC-07: Policy boundary (collector cannot read interactive observations or write consents)
    nc07_st, _, _ = _http(
        "GET",
        f"{API_URL}/api/v1/tenants/{TENANT_A}/observations",
        headers={
            "Authorization": f"Bearer {col_token}",
            "X-Request-Id": _req_id("nc07"),
            "X-Tenant-Id": TENANT_A,
        },
    )
    assert nc07_st == 403

    # 13. NC-08: Oracle-free 404
    nc08_a_st, _, nc08_a_raw = _http(
        "GET",
        f"{API_URL}/api/v1/tenants/{TENANT_A}/nonexistent",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": _req_id("nc08-a"),
            "X-Tenant-Id": TENANT_A,
        },
    )
    nc08_b_st, _, nc08_b_raw = _http(
        "GET",
        f"{API_URL}/api/v1/unknown/path",
        headers={
            "Authorization": f"Bearer {user_token}",
            "X-Request-Id": _req_id("nc08-b"),
        },
    )
    assert nc08_a_st == 404 and nc08_b_st == 404
    doc_a = json.loads(nc08_a_raw.decode("utf-8"))
    doc_b = json.loads(nc08_b_raw.decode("utf-8"))
    assert doc_a["code"] == "UAD_RESOURCE_NOT_FOUND" and doc_a["details"] == {}
    assert doc_b["code"] == "UAD_RESOURCE_NOT_FOUND" and doc_b["details"] == {}

    print(
        f"PASS: Alpha Live-Lab Compose smoke verified "
        f"(projected={smoke_rec_id}, hw_catalog_items={len(hw_items)}, NC-01..NC-08 passed)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
