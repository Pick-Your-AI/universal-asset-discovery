"""PostgreSQL-backed runtime wiring and runnable service entrypoints for Universal Asset Discovery.

Bridges ``ApiRuntimeApp``, ``ObservationsEndpoint``, ``OidcJwtVerifier``,
``AuthorizationPolicyEngine``, ``IngestWorkerLoop``, and ``DashboardBffApp``
to ``services/pg/*`` (``PgObservationSink``, ``PgTenantReadRepo``,
``PgCatalogReadRepo``, ``PgCollectorCredentialStore``, ``PgDurableQueue``,
``PgProjectionWriter``).

Provides runnable CLI service entrypoints for ``deploy/compose/alpha-live-lab``:
- ``serve-oidc``
- ``serve-ingest-gateway``
- ``serve-ingest-worker``
- ``serve-api``
- ``serve-dashboard``
- ``serve-emulators``
- ``run-collector-agent``
- ``serve-obs-guard``

Pure Python 3.12+ stdlib with lazy ``psycopg`` imports so offline contract tests
and mocked-connection suites never require a live PostgreSQL driver or server.
Zero hardcoded secrets or local machine paths.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
for _candidate in (str(ROOT), str(ROOT / "packages")):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from services.api.architecture.contracts import (  # noqa: E402
    ContractValidationError,
    CursorPosition,
    Page,
    decode_cursor,
    encode_cursor,
)
from services.api.auth.identity.models import (  # noqa: E402
    ApiPrincipal,
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    PrincipalType,
)
from services.api.auth.identity.resolver import IdentityLookupError, IdentityStore  # noqa: E402
from services.api.auth.policy import (  # noqa: E402
    AuthorizationPolicyEngine,
    EnrollmentRecord,
    MembershipRecord,
    PolicyStoreError,
    StubObjectStore,
)
from services.api.catalog.hardware import hardware_catalog_api as hw_catalog  # noqa: E402
from services.api.catalog.software import software_catalog_api as sw_catalog  # noqa: E402
from services.api.limits.budgets.limits_budgets import BudgetLimiter  # noqa: E402
from services.ingest.http.observations import observations_endpoint as obs_http  # noqa: E402
from services.pg.api_repos import PgCatalogReadRepo, PgTenantReadRepo  # noqa: E402
from services.pg.connection import (  # noqa: E402
    PgRole,
    PgTxManager,
    ensure_utc_datetime,
    rows_as_dicts,
    validate_tenant_id,
    validate_uuid,
)
from services.pg.ingest_repos import (  # noqa: E402
    PgCollectorCredentialStore,
    PgDurableQueue,
    PgObservationSink,
    PgProjectionWriter,
)
from services.runtime.http_server import ApiRuntimeApp, serve_api  # noqa: E402
from services.runtime.live_lab import (  # noqa: E402
    IngestWorkerLoop,
    seed_5a_synthetic_catalog,
)
from services.runtime.oidc_jwks import (  # noqa: E402
    JwkKeyring,
    JwkRecord,
    OidcJwtVerifier,
    OidcStubProvider,
    generate_es256_keypair,
    generate_rs256_keypair,
    public_key_from_jwk,
)

DEFAULT_TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
DEFAULT_TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEFAULT_DEVICE_A = "11111111-1111-4111-8111-111111111111"
DEFAULT_DEVICE_B = "22222222-2222-4222-8222-222222222222"
DEFAULT_SOURCE_A = "33333333-3333-4333-8333-333333333333"
DEFAULT_ENROLLMENT_A = "44444444-4444-4444-8444-444444444444"
DEFAULT_ENROLLMENT_REVOKED = "44444444-4444-4444-8444-444444444445"
DEFAULT_USER_A_UUID = "55555555-5555-4555-8555-555555555501"
DEFAULT_USER_B_UUID = "55555555-5555-4555-8555-555555555502"
DEFAULT_AUDIENCE = "uad-api"

DEFAULT_SUBJECT_UUID_MAP: dict[str, str] = {
    "user-a": DEFAULT_USER_A_UUID,
    "user-b": DEFAULT_USER_B_UUID,
}

DEFAULT_5A_HW_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "manufacturer": "AlphaSynthSilicon",
        "model_name": "AlphaSynthCPU 1000",
        "category": "cpu",
        "rights_basis": "synthetic",
        "specs": {"cores": 8, "threads": 16},
    },
    {
        "manufacturer": "ClearedCompute",
        "model_name": "ClearedGPU X1",
        "category": "gpu",
        "rights_basis": "cleared",
        "terms": "CC0-1.0",
        "specs": {"compute_units": 16},
    },
)

DEFAULT_5A_SW_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "publisher": "AlphaSynthSoft",
        "product_name": "AlphaSynthAgent",
        "version": "1.0.0",
        "rights_basis": "synthetic",
    },
)

_TENANT_RESOURCES = frozenset(
    {"devices", "observations", "installations", "consents", "exports", "deletions"}
)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", value.strip().lower()).strip("-")
    return cleaned or "synthetic"


def _json_safe(value: Any) -> Any:
    """Recursively normalize DB-API values (datetime, Decimal, UUID) for JSON encoding."""
    if isinstance(value, datetime):
        return ensure_utc_datetime(value).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _default_synthetic_identities() -> dict[str, IdentityRecord]:
    return {
        "sess-user-a": IdentityRecord(
            credential_id="sess-user-a",
            principal_type=PrincipalType.INTERACTIVE_USER,
            tenant_id=DEFAULT_TENANT_A,
            subject_id="user-a",
        ),
        "sess-user-b": IdentityRecord(
            credential_id="sess-user-b",
            principal_type=PrincipalType.INTERACTIVE_USER,
            tenant_id=DEFAULT_TENANT_B,
            subject_id="user-b",
        ),
    }


def _default_oidc_clients() -> dict[str, dict[str, Any]]:
    return {
        "user-a": {
            "alg": "ES256",
            "claims": {
                "principal_type": "interactive_user",
                "sub": "user-a",
                "session_id": "sess-user-a",
                "auth_method": "oidc_pkce",
                "tenant_id": DEFAULT_TENANT_A,
                "scopes": [
                    "tenant:read",
                    "tenant:write",
                    "tenant:admin",
                    "catalog:read",
                    "consent:read",
                    "consent:write",
                    "privacy:export",
                    "privacy:delete",
                ],
            },
        },
        "user-b": {
            "alg": "ES256",
            "claims": {
                "principal_type": "interactive_user",
                "sub": "user-b",
                "session_id": "sess-user-b",
                "auth_method": "oidc_pkce",
                "tenant_id": DEFAULT_TENANT_B,
                "scopes": [
                    "tenant:read",
                    "tenant:write",
                    "tenant:admin",
                    "catalog:read",
                    "consent:read",
                    "consent:write",
                    "privacy:export",
                    "privacy:delete",
                ],
            },
        },
        "collector-a": {
            "alg": "RS256",
            "claims": {
                "principal_type": "collector_service",
                "collector_id": "col-boinc-a",
                "device_id": DEFAULT_DEVICE_A,
                "credential_id": "cred-col-a",
                "collector_type": "boinc",
                "tenant_id": DEFAULT_TENANT_A,
                "scopes": ["tenant:read", "ingest:write", "catalog:read"],
            },
        },
        "collector-revoked": {
            "alg": "RS256",
            "claims": {
                "principal_type": "collector_service",
                "collector_id": "col-boinc-revoked",
                "device_id": DEFAULT_DEVICE_A,
                "credential_id": "cred-col-revoked",
                "collector_type": "boinc",
                "tenant_id": DEFAULT_TENANT_A,
                "scopes": ["ingest:write"],
            },
        },
    }


# ---------------------------------------------------------------------------
# PostgreSQL-backed Identity, Membership, Enrollment, and Catalog Stores
# ---------------------------------------------------------------------------


class PgCompositeIdentityStore:
    """``IdentityStore`` backed by ``PgCollectorCredentialStore`` + interactive session map."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        tenant_ids: Sequence[str] = (DEFAULT_TENANT_A, DEFAULT_TENANT_B),
        static_identities: Mapping[str, IdentityRecord] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.tx_manager = tx_manager
        self.tenant_ids = tuple(validate_tenant_id(t) for t in dict.fromkeys(tenant_ids))
        self.clock = clock
        self._static: dict[str, IdentityRecord] = (
            dict(static_identities)
            if static_identities is not None
            else _default_synthetic_identities()
        )
        self._collector_stores = [
            PgCollectorCredentialStore(tx_manager, tenant_id=tid, clock=clock)
            for tid in self.tenant_ids
        ]

    def register(self, record: IdentityRecord) -> None:
        self._static[record.credential_id] = record

    def lookup(self, credential_id: str) -> IdentityRecord | None:
        if not isinstance(credential_id, str) or not credential_id:
            return None
        if credential_id in self._static:
            return self._static[credential_id]
        for store in self._collector_stores:
            found = store.lookup(credential_id)
            if found is not None:
                return found
        return None


_IDENTITY_STORE_PROTO: type[IdentityStore] = PgCompositeIdentityStore


class PgMembershipStore:
    """``MembershipStore`` querying ``user_data.tenant_members`` via ``PgTenantReadRepo``."""

    def __init__(
        self,
        tenant_repo: PgTenantReadRepo,
        *,
        tenant_ids: Sequence[str] = (DEFAULT_TENANT_A, DEFAULT_TENANT_B),
        subject_uuid_map: Mapping[str, str] | None = None,
        static_memberships: Mapping[str, MembershipRecord] | None = None,
    ) -> None:
        self.tenant_repo = tenant_repo
        self.tenant_ids = tuple(validate_tenant_id(t) for t in dict.fromkeys(tenant_ids))
        self.subject_uuid_map = (
            dict(subject_uuid_map)
            if subject_uuid_map is not None
            else dict(DEFAULT_SUBJECT_UUID_MAP)
        )
        self._static = dict(static_memberships or {})

    def lookup(self, subject_id: str) -> MembershipRecord | None:
        if not isinstance(subject_id, str) or not subject_id:
            return None
        if subject_id in self._static:
            return self._static[subject_id]
        member_uuid = self.subject_uuid_map.get(subject_id, subject_id)
        if not _UUID_RE.fullmatch(member_uuid):
            return None
        try:
            for tid in self.tenant_ids:
                rows = self.tenant_repo.list_memberships(tid, member_id=member_uuid, limit=1)
                if rows:
                    row = rows[0]
                    raw_role = str(row.get("role") or "member")
                    role = "admin" if raw_role in {"owner", "admin"} else "member"
                    eff_to = row.get("effective_to")
                    expires_at = ensure_utc_datetime(eff_to) if eff_to is not None else None
                    return MembershipRecord(
                        subject_id=subject_id,
                        tenant_id=str(row["tenant_id"]),
                        role=role,
                        revoked=False,
                        expires_at=expires_at,
                    )
        except Exception as exc:
            raise PolicyStoreError("membership lookup failed") from exc
        return None


class PgEnrollmentStore:
    """``EnrollmentStore`` querying ``user_data.collector_credentials`` + ``user_data.enrollments``."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        tenant_ids: Sequence[str] = (DEFAULT_TENANT_A, DEFAULT_TENANT_B),
        static_enrollments: Mapping[str, EnrollmentRecord] | None = None,
    ) -> None:
        self.tx_manager = tx_manager
        self.tenant_ids = tuple(validate_tenant_id(t) for t in dict.fromkeys(tenant_ids))
        self._static = dict(static_enrollments or {})

    def lookup(self, credential_id: str) -> EnrollmentRecord | None:
        if not isinstance(credential_id, str) or not credential_id:
            return None
        if credential_id in self._static:
            return self._static[credential_id]
        try:
            for tid in self.tenant_ids:
                with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            SELECT c.credential_id,
                                   c.tenant_id::text AS tenant_id,
                                   COALESCE(e.redeemed_device_id, e.device_id)::text AS device_id,
                                   e.collector_type,
                                   e.status AS enrollment_status,
                                   e.expires_at,
                                   c.revoked_at
                              FROM user_data.collector_credentials AS c
                              JOIN user_data.enrollments AS e
                                ON e.tenant_id = c.tenant_id
                               AND e.enrollment_id = c.enrollment_id
                             WHERE c.tenant_id = %s::uuid
                               AND c.credential_id = %s
                            """,
                            (tid, credential_id),
                        )
                        rows = rows_as_dicts(cur)
                if rows:
                    row = rows[0]
                    enrolled = (
                        row.get("enrollment_status") == "redeemed"
                        and row.get("revoked_at") is None
                    )
                    exp = row.get("expires_at")
                    expires_at = ensure_utc_datetime(exp) if exp is not None else None
                    return EnrollmentRecord(
                        credential_id=str(row["credential_id"]),
                        collector_id=f"col-{row['collector_type']}-{row['credential_id']}",
                        tenant_id=str(row["tenant_id"]),
                        device_id=str(row["device_id"]),
                        enrolled=enrolled,
                        expires_at=expires_at,
                    )
        except Exception as exc:
            raise PolicyStoreError("enrollment lookup failed") from exc
        return None


class PgHardwareCatalogStore:
    """Read-only hardware catalog store adapter backed by ``PgCatalogReadRepo``."""

    def __init__(self, catalog_repo: PgCatalogReadRepo) -> None:
        self.catalog_repo = catalog_repo
        self.contract = hw_catalog.CONTRACT

    @staticmethod
    def _norm_evidence(raw: Any) -> list[dict[str, Any]]:
        if isinstance(raw, list) and raw:
            return _json_safe(raw)
        return [
            {
                "kind": "publisher_document",
                "source": "5a-synthetic-catalog-seeder",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-01-01T00:00:00Z",
            }
        ]

    def _map_product(self, row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["product_id"]),
            "vendor_id": str(row["vendor_id"]),
            "vendor_name": str(row.get("vendor_name") or ""),
            "category": str(row["category"]),
            "title": str(row["title"]),
            "evidence": self._norm_evidence(row.get("evidence")),
        }

    def _map_revision(self, row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["revision_id"]),
            "product_id": str(row["product_id"]),
            "revision_label": row.get("revision_label"),
            "revision_status": str(row["revision_status"]),
            "evidence": self._norm_evidence(row.get("evidence")),
        }

    def products(self) -> list[dict[str, Any]]:
        rows = self.catalog_repo.list_hardware_products(limit=500)
        return [self._map_product(r) for r in rows]

    def product(self, product_id: str) -> dict[str, Any] | None:
        row = self.catalog_repo.get_hardware_product(product_id)
        return self._map_product(row) if row is not None else None

    def revisions(self) -> list[dict[str, Any]]:
        all_revs: list[dict[str, Any]] = []
        for prod in self.products():
            all_revs.extend(self.revisions_for(prod["id"]))
        all_revs.sort(key=lambda r: r["id"])
        return all_revs

    def revision(self, revision_id: str) -> dict[str, Any] | None:
        for rev in self.revisions():
            if rev["id"] == revision_id:
                return rev
        return None

    def revisions_for(self, product_id: str) -> list[dict[str, Any]]:
        rows = self.catalog_repo.list_hardware_revisions(product_id)
        return [self._map_revision(r) for r in rows]

    def vendor(self, vendor_id: str) -> dict[str, Any] | None:
        for row in self.catalog_repo.list_hardware_products(vendor_id=vendor_id, limit=1):
            return {
                "id": str(row["vendor_id"]),
                "name": str(row.get("vendor_name") or ""),
                "evidence": self._norm_evidence(row.get("evidence")),
            }
        return None

    def aliases_for(self, product_id: str) -> list[dict[str, Any]]:
        del product_id
        return []

    def identifiers_for(self, subject_id: str) -> list[dict[str, Any]]:
        del subject_id
        return []

    def specifications_for(self, subject_id: str) -> list[dict[str, Any]]:
        del subject_id
        return []

    def identifier(self, namespace: str, value: str) -> dict[str, Any] | None:
        del namespace, value
        return None


class PgSoftwareCatalogStore:
    """Read-only software catalog store adapter backed by ``PgCatalogReadRepo``."""

    def __init__(self, catalog_repo: PgCatalogReadRepo) -> None:
        self.catalog_repo = catalog_repo
        self.contract = sw_catalog.CONTRACT

    @staticmethod
    def _default_evidence(source_id: Any, created_at: Any) -> list[dict[str, Any]]:
        return [
            {
                "kind": "publisher_document",
                "source": str(source_id or "synthetic-5a"),
                "locator": "catalog",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": _json_safe(created_at) if created_at else "2026-01-01T00:00:00Z",
            }
        ]

    def _map_product(self, row: Mapping[str, Any]) -> dict[str, Any]:
        pub_name = str(row["publisher"])
        return {
            "id": str(row["product_id"]),
            "publisher_id": f"uad-sw-pub:{_slug(pub_name)}",
            "publisher_name": pub_name,
            "name": str(row["product_name"]),
            "evidence": self._default_evidence(row.get("source_id"), row.get("created_at")),
        }

    def _map_release(self, row: Mapping[str, Any]) -> dict[str, Any]:
        scheme = str(row.get("version_scheme") or "opaque")
        state = "comparable" if scheme in {"semver", "calver"} else "opaque"
        rel_date = row.get("release_date")
        return {
            "id": str(row["release_id"]),
            "product_id": str(row["product_id"]),
            "edition_id": str(row["edition_id"]) if row.get("edition_id") else None,
            "edition_name": row.get("edition_name"),
            "version_raw": str(row["version"]),
            "version_scheme": scheme if scheme in {"semver", "pep440", "deb", "rpm", "opaque"} else "opaque",
            "version_state": state,
            "effective_from": _json_safe(rel_date) if rel_date else None,
            "evidence": self._default_evidence(row.get("source_id"), row.get("created_at")),
        }

    def products(self) -> list[dict[str, Any]]:
        rows = self.catalog_repo.list_software_products(limit=500)
        return [self._map_product(r) for r in rows]

    def product(self, product_id: str) -> dict[str, Any] | None:
        if not _UUID_RE.fullmatch(product_id):
            return None
        row = self.catalog_repo.get_software_product(product_id)
        return self._map_product(row) if row is not None else None

    def publisher(self, publisher_id: str) -> dict[str, Any] | None:
        for prod in self.products():
            if prod["publisher_id"] == publisher_id:
                return {
                    "id": publisher_id,
                    "name": prod["publisher_name"],
                    "evidence": prod["evidence"],
                }
        return None

    def editions_for(self, product_id: str) -> list[dict[str, Any]]:
        if not _UUID_RE.fullmatch(product_id):
            return []
        seen: dict[str, dict[str, Any]] = {}
        for rel in self.releases_for(product_id):
            ed_id = rel.get("edition_id")
            if ed_id and ed_id not in seen:
                seen[ed_id] = {
                    "id": ed_id,
                    "product_id": product_id,
                    "name": str(rel.get("edition_name") or "Standard"),
                    "evidence": rel["evidence"],
                }
        return [seen[k] for k in sorted(seen)]

    def edition(self, edition_id: str) -> dict[str, Any] | None:
        for prod in self.products():
            for ed in self.editions_for(prod["id"]):
                if ed["id"] == edition_id:
                    return ed
        return None

    def releases(self) -> list[dict[str, Any]]:
        all_rels: list[dict[str, Any]] = []
        for prod in self.products():
            all_rels.extend(self.releases_for(prod["id"]))
        all_rels.sort(key=lambda r: r["id"])
        return all_rels

    def release(self, release_id: str) -> dict[str, Any] | None:
        for rel in self.releases():
            if rel["id"] == release_id:
                return rel
        return None

    def releases_for(self, product_id: str) -> list[dict[str, Any]]:
        if not _UUID_RE.fullmatch(product_id):
            return []
        rows = self.catalog_repo.list_software_releases(product_id)
        return [self._map_release(r) for r in rows]

    def packages(self) -> list[dict[str, Any]]:
        return []

    def package(self, purl: str) -> dict[str, Any] | None:
        del purl
        return None

    def packages_for(self, release_id: str) -> list[dict[str, Any]]:
        del release_id
        return []

    def license_claims(self) -> list[dict[str, Any]]:
        return []

    def license_claim(self, claim_id: str) -> dict[str, Any] | None:
        del claim_id
        return None

    def claims_for(self, subject_id: str) -> list[dict[str, Any]]:
        del subject_id
        return []

    def current_claim(self, subject_id: str) -> str | None:
        del subject_id
        return None

    def has_ambiguous_license(self, subject_id: str) -> bool:
        del subject_id
        return False


# ---------------------------------------------------------------------------
# PgBackedRuntimeBackend
# ---------------------------------------------------------------------------


class PgBackedRuntimeBackend:
    """Unified PostgreSQL-backed runtime backend for ``ApiRuntimeApp`` and ``ObservationsEndpoint``."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        tenant_ids: Sequence[str] = (DEFAULT_TENANT_A, DEFAULT_TENANT_B),
        static_identities: Mapping[str, IdentityRecord] | None = None,
        static_memberships: Mapping[str, MembershipRecord] | None = None,
        static_enrollments: Mapping[str, EnrollmentRecord] | None = None,
        subject_uuid_map: Mapping[str, str] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.tx_manager = tx_manager
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.tenant_ids = tuple(validate_tenant_id(t) for t in dict.fromkeys(tenant_ids))

        self.observation_sink = PgObservationSink(tx_manager)
        self.tenant_repo = PgTenantReadRepo(tx_manager)
        self.catalog_repo = PgCatalogReadRepo(tx_manager)
        self.credential_store = PgCompositeIdentityStore(
            tx_manager,
            tenant_ids=self.tenant_ids,
            static_identities=static_identities,
            clock=self.clock,
        )
        self.membership_store = PgMembershipStore(
            self.tenant_repo,
            tenant_ids=self.tenant_ids,
            subject_uuid_map=subject_uuid_map,
            static_memberships=static_memberships,
        )
        self.enrollment_store = PgEnrollmentStore(
            tx_manager,
            tenant_ids=self.tenant_ids,
            static_enrollments=static_enrollments,
        )
        self.hardware_catalog_store = PgHardwareCatalogStore(self.catalog_repo)
        self.software_catalog_store = PgSoftwareCatalogStore(self.catalog_repo)
        self._supplemental: dict[str, dict[str, list[dict[str, Any]]]] = {
            res: {} for res in ("consents", "exports", "deletions")
        }

    def list_resource(
        self,
        *,
        resource: str,
        tenant_id: str,
        cursor: str | None,
        limit: int,
        cursor_secret: bytes,
        now_ts: int,
    ) -> dict[str, Any]:
        """List private tenant-plane resources with RLS enforcement and signed cursor pagination."""
        if resource not in _TENANT_RESOURCES:
            raise KeyError(resource)
        tid = validate_tenant_id(tenant_id)

        if resource == "devices":
            rows = self.tenant_repo.list_devices(tid, limit=500)
            all_items = [{**_json_safe(r), "id": str(r["device_id"])} for r in rows]
        elif resource == "observations":
            rows = self.tenant_repo.list_observations(tid, limit=500)
            all_items = [{**_json_safe(r), "id": str(r["observation_id"])} for r in rows]
        elif resource == "installations":
            rows = self.tenant_repo.list_installations(tid, limit=500)
            all_items = [{**_json_safe(r), "id": str(r["installation_id"])} for r in rows]
        elif resource == "consents":
            rows = self.tenant_repo.list_consent_events(tid, limit=500)
            all_items = [{**_json_safe(r), "id": str(r["consent_event_id"])} for r in rows]
            all_items.extend(
                dict(item) for item in self._supplemental["consents"].get(tid, [])
            )
        else:
            all_items = [
                dict(item)
                for item in self._supplemental[resource].get(tid, [])
                if item.get("tenant_id") == tid
            ]

        all_items.sort(key=lambda item: str(item.get("id", "")))
        start = 0
        if cursor is not None:
            pos = decode_cursor(
                cursor,
                cursor_secret,
                resource=resource,
                tenant_id=tid,
                now=now_ts,
            )
            ids = [str(item.get("id", "")) for item in all_items]
            if pos.last_key not in ids:
                raise ContractValidationError(
                    "UAD_REQ_INVALID_CURSOR", "cursor position no longer exists."
                )
            start = ids.index(pos.last_key) + 1

        page_items = all_items[start : start + limit]
        next_cursor = None
        if page_items and start + limit < len(all_items):
            next_cursor = encode_cursor(
                CursorPosition(
                    resource=resource,
                    tenant_id=tid,
                    last_key=str(page_items[-1]["id"]),
                    direction="next",
                    issued_at=now_ts,
                ),
                cursor_secret,
            )
        return Page(
            cursor=cursor,
            next_cursor=next_cursor,
            items=tuple(page_items),
        ).to_dict()

    def create_resource(
        self,
        *,
        resource: str,
        tenant_id: str,
        principal: ApiPrincipal,
        payload: dict[str, Any],
        now_iso: str,
    ) -> tuple[int, dict[str, Any]]:
        """Validate and create a tenant-plane resource."""
        if resource not in _TENANT_RESOURCES:
            raise KeyError(resource)
        tid = validate_tenant_id(tenant_id)
        record = dict(payload)
        record["tenant_id"] = tid
        record.setdefault("id", str(uuid.uuid4()))
        record.setdefault("created_at", now_iso)
        record.setdefault("created_by", principal.principal_id)

        if resource == "devices":
            device_id = str(record.get("device_id") or record["id"])
            validate_uuid(device_id, field_name="device_id")
            record["device_id"] = device_id
            record["id"] = device_id
            with self.tx_manager.transaction(PgRole.UAD_INGEST_WRITER, tenant_id=tid) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO user_data.devices (device_id, tenant_id)
                        VALUES (%s::uuid, %s::uuid)
                        ON CONFLICT DO NOTHING
                        """,
                        (device_id, tid),
                    )
            return 201, record

        if resource == "consents":
            purpose = record.get("purpose")
            if purpose not in {"passive_discovery", "compute_participation"}:
                raise ContractValidationError(
                    "UAD_REQ_INVALID_FORMAT",
                    "consent purpose must be passive_discovery or compute_participation.",
                )
            if record.get("bundled") is True:
                raise ContractValidationError(
                    "UAD_PASSIVE_POLICY_VIOLATION",
                    "bundled consent grants are forbidden.",
                )
            self._supplemental["consents"].setdefault(tid, []).append(record)
            return 201, record

        if resource in {"exports", "deletions"}:
            self._supplemental[resource].setdefault(tid, []).append(record)
            return 201, record

        if isinstance(principal, CollectorServicePrincipal):
            record["device_id"] = principal.device_id
        return 201, record

    def check_ready(self) -> bool:
        """Return True iff PostgreSQL connectivity and catalog read path succeed."""
        try:
            self.catalog_repo.list_hardware_products(limit=1)
            return True
        except Exception:
            return False

    def build_policy_engine(self, *, now: datetime | None = None) -> AuthorizationPolicyEngine:
        return AuthorizationPolicyEngine(
            object_store=StubObjectStore(),
            membership_store=self.membership_store,
            enrollment_store=self.enrollment_store,
            now=now or self.clock(),
        )

    def build_observations_endpoint(
        self,
        *,
        verifier: OidcJwtVerifier,
        clock: Callable[[], datetime] | None = None,
    ) -> obs_http.ObservationsEndpoint:
        return obs_http.ObservationsEndpoint(
            resolver=verifier,
            sink=self.observation_sink,
            clock=clock or self.clock,
        )

    def build_api_app(
        self,
        *,
        verifier: OidcJwtVerifier,
        budget_limiter: BudgetLimiter | None = None,
        cursor_secret: bytes | None = None,
        clock: Callable[[], datetime] | None = None,
        readiness_check: Callable[[], bool] | None = None,
    ) -> ApiRuntimeApp:
        eff_clock = clock or self.clock
        return ApiRuntimeApp(
            verifier=verifier,
            policy_engine=self.build_policy_engine(now=eff_clock()),
            budget_limiter=budget_limiter or BudgetLimiter(),
            tenant_backend=self,
            hardware_catalog_store=self.hardware_catalog_store,
            software_catalog_store=self.software_catalog_store,
            observations_endpoint=self.build_observations_endpoint(
                verifier=verifier, clock=eff_clock
            ),
            cursor_secret=cursor_secret,
            clock=eff_clock,
            readiness_check=readiness_check or self.check_ready,
        )

    def build_worker(
        self,
        *,
        worker_id: str = "alpha-live-lab-worker",
        clock: Callable[[], datetime] | None = None,
    ) -> IngestWorkerLoop:
        eff_clock = clock or self.clock
        return IngestWorkerLoop(
            self.tx_manager,
            worker_id=worker_id,
            queue=PgDurableQueue(self.tx_manager, clock=eff_clock),
            projection_writer=PgProjectionWriter(self.tx_manager),
            clock=eff_clock,
        )


# ---------------------------------------------------------------------------
# Remote JWKS loader + refreshing verifier
# ---------------------------------------------------------------------------


def fetch_oidc_keyring(
    oidc_url: str,
    *,
    timeout: float = 5.0,
) -> JwkKeyring:
    """Fetch public JWKS from ``oidc_url/.well-known/jwks.json``."""
    base = oidc_url.rstrip("/")
    req = urllib.request.Request(f"{base}/.well-known/jwks.json", method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    now = datetime.now(timezone.utc)
    records: list[JwkRecord] = []
    for jwk in data.get("keys", []):
        pub = public_key_from_jwk(jwk)
        records.append(
            JwkRecord(
                kid=pub.kid,
                alg=pub.alg,
                public_key=pub,
                not_before=now - timedelta(hours=1),
                expires_at=now + timedelta(days=7),
                rollover_grace_seconds=3600,
            )
        )
    return JwkKeyring(records)


class RemoteJwksOidcVerifier(OidcJwtVerifier):
    """``OidcJwtVerifier`` that loads and refreshes JWKS from ``UAD_OIDC_URL``."""

    def __init__(
        self,
        *,
        oidc_url: str,
        expected_issuer: str,
        expected_audience: str = DEFAULT_AUDIENCE,
        identity_store: IdentityStore,
    ) -> None:
        self.oidc_url = oidc_url.rstrip("/")
        self._refresh_lock = threading.Lock()
        try:
            keyring = fetch_oidc_keyring(self.oidc_url)
        except Exception:
            keyring = JwkKeyring()
        super().__init__(
            expected_issuer=expected_issuer,
            expected_audience=expected_audience,
            keyring=keyring,
            identity_store=identity_store,
        )

    def refresh_keyring(self) -> None:
        with self._refresh_lock:
            self._keyring = fetch_oidc_keyring(self.oidc_url)

    def resolve(self, token: str | None, *, now: datetime | None = None) -> ApiPrincipal:
        try:
            return super().resolve(token, now=now)
        except IdentityResolutionError as exc:
            if exc.audit_reason == "unknown_kid":
                try:
                    self.refresh_keyring()
                except Exception:
                    raise exc
                return super().resolve(token, now=now)
            raise


# ---------------------------------------------------------------------------
# Idempotent Synthetic Live-Lab DB Bootstrap (tenants, credentials, 5A seed)
# ---------------------------------------------------------------------------


def bootstrap_live_lab_database(
    dsn: str,
    *,
    hw_entries: Sequence[Mapping[str, Any]] = DEFAULT_5A_HW_ENTRIES,
    sw_entries: Sequence[Mapping[str, Any]] = DEFAULT_5A_SW_ENTRIES,
) -> dict[str, Any]:
    """Idempotently provision synthetic tenants, devices, memberships, credentials, and 5A catalogs."""
    import psycopg  # noqa: PLC0415

    now = datetime.now(timezone.utc)
    t_past = now - timedelta(days=1)
    t_future = now + timedelta(days=30)
    t_revoked = now - timedelta(hours=1)

    with psycopg.connect(dsn) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(20260408)")
                cur.execute("SET LOCAL ROLE uad_migrator")
                cur.execute(
                    """
                    INSERT INTO user_data.tenants (tenant_id)
                    VALUES (%s::uuid), (%s::uuid)
                    ON CONFLICT DO NOTHING
                    """,
                    (DEFAULT_TENANT_A, DEFAULT_TENANT_B),
                )
                cur.execute(
                    """
                    INSERT INTO user_data.devices (device_id, tenant_id)
                    VALUES (%s::uuid, %s::uuid), (%s::uuid, %s::uuid)
                    ON CONFLICT DO NOTHING
                    """,
                    (DEFAULT_DEVICE_A, DEFAULT_TENANT_A, DEFAULT_DEVICE_B, DEFAULT_TENANT_B),
                )
                cur.execute(
                    """
                    INSERT INTO user_data.tenant_members (
                        tenant_id, member_id, role, effective_from, effective_to
                    )
                    VALUES
                        (%s::uuid, %s::uuid, 'admin', %s::timestamptz, NULL),
                        (%s::uuid, %s::uuid, 'admin', %s::timestamptz, NULL)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        DEFAULT_TENANT_A,
                        DEFAULT_USER_A_UUID,
                        t_past,
                        DEFAULT_TENANT_B,
                        DEFAULT_USER_B_UUID,
                        t_past,
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO user_data.enrollments (
                        tenant_id, enrollment_id, device_id, collector_type, status,
                        token_digest, issued_by, issued_at, expires_at, redeemed_at, redeemed_device_id
                    )
                    VALUES
                        (%s::uuid, %s::uuid, %s::uuid, 'boinc', 'redeemed',
                         %s, %s::uuid, %s::timestamptz, %s::timestamptz, %s::timestamptz, %s::uuid),
                        (%s::uuid, %s::uuid, %s::uuid, 'boinc', 'revoked',
                         %s, %s::uuid, %s::timestamptz, %s::timestamptz, NULL, NULL)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        DEFAULT_TENANT_A,
                        DEFAULT_ENROLLMENT_A,
                        DEFAULT_DEVICE_A,
                        "a" * 64,
                        DEFAULT_USER_A_UUID,
                        t_past,
                        t_future,
                        t_past,
                        DEFAULT_DEVICE_A,
                        DEFAULT_TENANT_A,
                        DEFAULT_ENROLLMENT_REVOKED,
                        DEFAULT_DEVICE_A,
                        "b" * 64,
                        DEFAULT_USER_A_UUID,
                        t_past,
                        t_future,
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO user_data.collector_credentials (
                        tenant_id, credential_id, enrollment_id, scopes,
                        not_before, expires_at, revoked_at
                    )
                    VALUES
                        (%s::uuid, 'cred-col-a', %s::uuid, ARRAY['ingest:write'],
                         %s::timestamptz, %s::timestamptz, NULL),
                        (%s::uuid, 'cred-col-revoked', %s::uuid, ARRAY['ingest:write'],
                         %s::timestamptz, %s::timestamptz, %s::timestamptz)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        DEFAULT_TENANT_A,
                        DEFAULT_ENROLLMENT_A,
                        t_past,
                        t_future,
                        DEFAULT_TENANT_A,
                        DEFAULT_ENROLLMENT_REVOKED,
                        t_past,
                        t_future,
                        t_revoked,
                    ),
                )
                cur.execute("RESET ROLE")

            seed_res = seed_5a_synthetic_catalog(
                conn,
                hw_entries=hw_entries,
                sw_entries=sw_entries,
            )
    return seed_res


# ---------------------------------------------------------------------------
# Observation history partition rollover (0008 has no DEFAULT partition)
# ---------------------------------------------------------------------------

HISTORY_PARTITION_ROLLOVER_INTERVAL_S = 3600.0
HISTORY_PARTITION_ROLLOVER_RETRY_S = 60.0


def roll_history_partitions(conn: Any) -> list[str]:
    """Create any missing ``observation_history_monthly`` partitions up to two months ahead.

    Migration 0008 seeds the current month plus two and has no DEFAULT
    partition, so history inserts fail once the window runs out. This calls
    the same bounded, idempotent ``SECURITY DEFINER`` rollover function with
    the same window as 0008's seed, as ``uad_migrator`` (the role the
    live-lab bootstrap already uses). Returns the partitions it created.
    """
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SET LOCAL ROLE uad_migrator")
            cur.execute(
                """
                SELECT user_data.ensure_observation_history_partitions(
                    date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
                    date_trunc('month', (now() + interval '2 months') AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                )
                """
            )
            created = [str(row[0]) for row in cur.fetchall()]
            cur.execute("RESET ROLE")
    return created


class HistoryPartitionRollover:
    """Runs ``roll_history_partitions`` from a long-running loop, at most once per interval.

    A failure is reported (exception type only) and retried after
    ``retry_s``; it never stops the caller's loop.
    """

    def __init__(
        self,
        connect: Callable[[], Any],
        *,
        interval_s: float = HISTORY_PARTITION_ROLLOVER_INTERVAL_S,
        retry_s: float = HISTORY_PARTITION_ROLLOVER_RETRY_S,
        clock: Callable[[], float] = time.monotonic,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.connect = connect
        self.interval_s = interval_s
        self.retry_s = retry_s
        self.clock = clock
        self.log = log or (lambda msg: print(msg, file=sys.stderr, flush=True))
        self._next_due: float | None = None

    def run_if_due(self) -> list[str] | None:
        now = self.clock()
        if self._next_due is not None and now < self._next_due:
            return None
        try:
            with self.connect() as conn:
                created = roll_history_partitions(conn)
        except Exception as exc:
            self._next_due = now + self.retry_s
            self.log(f"[history-partitions] rollover error: {type(exc).__name__}")
            return None
        self._next_due = now + self.interval_s
        if created:
            self.log(f"[history-partitions] created {', '.join(created)}")
        return created


def _wait_and_bootstrap_db(dsn: str, *, retries: int = 20, delay_s: float = 1.0) -> None:
    if os.environ.get("UAD_BOOTSTRAP_SYNTHETIC", "1") != "1":
        return
    last_exc: Exception | None = None
    for _ in range(retries):
        try:
            bootstrap_live_lab_database(dsn)
            return
        except Exception as exc:
            last_exc = exc
            time.sleep(delay_s)
    if last_exc is not None:
        raise last_exc


# ---------------------------------------------------------------------------
# HTTP-backed catalog adapter for Dashboard BFF (talking to API over HTTP)
# ---------------------------------------------------------------------------


class ApiHttpHardwareCatalogStore:
    """Read-only hardware catalog store fetching products from ``UAD_API_URL`` when available."""

    def __init__(self, api_url: str, oidc_url: str) -> None:
        self.api_url = api_url.rstrip("/")
        self.oidc_url = oidc_url.rstrip("/")
        self.contract = hw_catalog.CONTRACT
        self._fallback = hw_catalog.HardwareCatalogStore(
            {"vendors": [], "products": [], "revisions": [], "identifiers": [], "aliases": [], "specifications": []}
        )

    def _fetch_products(self) -> list[dict[str, Any]]:
        try:
            tok_req = urllib.request.Request(
                f"{self.oidc_url}/oauth/token",
                data=json.dumps({"grant_type": "client_credentials", "client_id": "user-a"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(tok_req, timeout=3) as resp:
                token = json.loads(resp.read().decode("utf-8"))["access_token"]
            req = urllib.request.Request(
                f"{self.api_url}/api/v1/hardware/catalog/products",
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Request-Id": f"bff-{uuid.uuid4().hex[:12]}",
                },
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            items = data.get("items", [])
            out = []
            for it in items:
                out.append(
                    {
                        "id": it["id"],
                        "vendor_id": it.get("vendor_id", "uad-hw-ven:synthetic"),
                        "vendor_name": it.get("vendor_name", "Synthetic"),
                        "category": it.get("category", "cpu"),
                        "title": it.get("title", "Synthetic Hardware"),
                        "evidence": [
                            {
                                "kind": "publisher_document",
                                "source": "uad-api",
                                "rights": "synthetic",
                                "terms": None,
                                "retrieved_at": "2026-01-01T00:00:00Z",
                            }
                        ],
                    }
                )
            return out
        except Exception:
            return self._fallback.products()

    def products(self) -> list[dict[str, Any]]:
        return self._fetch_products()

    def product(self, product_id: str) -> dict[str, Any] | None:
        for p in self.products():
            if p["id"] == product_id:
                return p
        return None

    def vendor(self, vendor_id: str) -> dict[str, Any] | None:
        for p in self.products():
            if p["vendor_id"] == vendor_id:
                return {"id": vendor_id, "name": p.get("vendor_name", "Synthetic"), "evidence": p["evidence"]}
        return None

    def revisions(self) -> list[dict[str, Any]]:
        return []

    def revision(self, revision_id: str) -> dict[str, Any] | None:
        del revision_id
        return None

    def revisions_for(self, product_id: str) -> list[dict[str, Any]]:
        del product_id
        return []

    def aliases_for(self, product_id: str) -> list[dict[str, Any]]:
        del product_id
        return []

    def identifiers_for(self, subject_id: str) -> list[dict[str, Any]]:
        del subject_id
        return []

    def specifications_for(self, subject_id: str) -> list[dict[str, Any]]:
        del subject_id
        return []

    def identifier(self, namespace: str, value: str) -> dict[str, Any] | None:
        del namespace, value
        return None


class ApiHttpSoftwareCatalogStore:
    """Read-only software catalog store fetching products from ``UAD_API_URL`` when available."""

    def __init__(self, api_url: str, oidc_url: str) -> None:
        self.api_url = api_url.rstrip("/")
        self.oidc_url = oidc_url.rstrip("/")
        self.contract = sw_catalog.CONTRACT
        self._fallback = sw_catalog.SoftwareCatalogStore(
            {
                "publishers": [],
                "products": [],
                "editions": [],
                "releases": [],
                "packages": [],
                "license_claims": [],
            }
        )

    def _fetch_products(self) -> list[dict[str, Any]]:
        try:
            tok_req = urllib.request.Request(
                f"{self.oidc_url}/oauth/token",
                data=json.dumps({"grant_type": "client_credentials", "client_id": "user-a"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(tok_req, timeout=3) as resp:
                token = json.loads(resp.read().decode("utf-8"))["access_token"]
            req = urllib.request.Request(
                f"{self.api_url}/api/v1/software/catalog/products",
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Request-Id": f"bff-{uuid.uuid4().hex[:12]}",
                },
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            out = []
            for it in data.get("items", []):
                out.append(
                    {
                        "id": it["id"],
                        "publisher_id": it.get("publisher_id", "uad-sw-pub:synthetic"),
                        "publisher_name": it.get("publisher_name", "Synthetic"),
                        "name": it.get("name", "Synthetic Software"),
                        "evidence": [
                            {
                                "kind": "publisher_document",
                                "source": "uad-api",
                                "locator": "catalog",
                                "rights": "synthetic",
                                "terms": None,
                                "retrieved_at": "2026-01-01T00:00:00Z",
                            }
                        ],
                    }
                )
            return out
        except Exception:
            return self._fallback.products()

    def products(self) -> list[dict[str, Any]]:
        return self._fetch_products()

    def product(self, product_id: str) -> dict[str, Any] | None:
        for p in self.products():
            if p["id"] == product_id:
                return p
        return None

    def publisher(self, publisher_id: str) -> dict[str, Any] | None:
        for p in self.products():
            if p["publisher_id"] == publisher_id:
                return {
                    "id": publisher_id,
                    "name": p.get("publisher_name", "Synthetic"),
                    "evidence": p["evidence"],
                }
        return None

    def editions_for(self, product_id: str) -> list[dict[str, Any]]:
        del product_id
        return []

    def edition(self, edition_id: str) -> dict[str, Any] | None:
        del edition_id
        return None

    def releases(self) -> list[dict[str, Any]]:
        return []

    def release(self, release_id: str) -> dict[str, Any] | None:
        del release_id
        return None

    def releases_for(self, product_id: str) -> list[dict[str, Any]]:
        del product_id
        return []

    def packages(self) -> list[dict[str, Any]]:
        return []

    def package(self, purl: str) -> dict[str, Any] | None:
        del purl
        return None

    def packages_for(self, release_id: str) -> list[dict[str, Any]]:
        del release_id
        return []

    def license_claims(self) -> list[dict[str, Any]]:
        return []

    def license_claim(self, claim_id: str) -> dict[str, Any] | None:
        del claim_id
        return None

    def claims_for(self, subject_id: str) -> list[dict[str, Any]]:
        del subject_id
        return []

    def current_claim(self, subject_id: str) -> str | None:
        del subject_id
        return None

    def has_ambiguous_license(self, subject_id: str) -> bool:
        del subject_id
        return False


# ---------------------------------------------------------------------------
# Service Runners & CLI Entrypoints
# ---------------------------------------------------------------------------


def _serve_oidc_cli(host: str, port: int) -> int:
    now = datetime.now(timezone.utc)
    es_priv, es_pub = generate_es256_keypair("alpha-es256")
    rs_priv, rs_pub = generate_rs256_keypair("alpha-rs256", use_cache=True)
    keyring = JwkKeyring(
        [
            JwkRecord(
                "alpha-es256",
                "ES256",
                es_pub,
                now - timedelta(hours=1),
                now + timedelta(days=7),
                rollover_grace_seconds=3600,
                private_key=es_priv,
            ),
            JwkRecord(
                "alpha-rs256",
                "RS256",
                rs_pub,
                now - timedelta(hours=1),
                now + timedelta(days=7),
                rollover_grace_seconds=3600,
                private_key=rs_priv,
            ),
        ]
    )
    issuer = os.environ.get("UAD_OIDC_ISSUER", f"http://127.0.0.1:{port}")
    audience = os.environ.get("UAD_OIDC_AUDIENCE", DEFAULT_AUDIENCE)
    provider = OidcStubProvider(
        issuer=issuer,
        audience=audience,
        keyring=keyring,
        clients=_default_oidc_clients(),
    )

    class _OidcHealthHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def _handle(self, method: str) -> None:
            norm_path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if method == "GET" and norm_path in {"/healthz", "/readyz"}:
                raw = json.dumps({"status": "ok", "service": "oidc-stub"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            status, hdrs, payload = provider.dispatch(
                method, self.path, dict(self.headers.items()), body
            )
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((host, port), _OidcHealthHandler)
    server.serve_forever()
    return 0


def _build_live_api_app() -> ApiRuntimeApp:
    pg_dsn = os.environ.get("UAD_PG_DSN", "")
    if not pg_dsn:
        raise RuntimeError("UAD_PG_DSN is required")
    _wait_and_bootstrap_db(pg_dsn)
    tx_manager = PgTxManager(pg_dsn)
    backend = PgBackedRuntimeBackend(tx_manager)
    oidc_url = os.environ.get("UAD_OIDC_URL") or os.environ.get("UAD_OIDC_ISSUER", "http://oidc-stub:8090")
    issuer = os.environ.get("UAD_OIDC_ISSUER", oidc_url)
    audience = os.environ.get("UAD_OIDC_AUDIENCE", DEFAULT_AUDIENCE)
    verifier = RemoteJwksOidcVerifier(
        oidc_url=oidc_url,
        expected_issuer=issuer,
        expected_audience=audience,
        identity_store=backend.credential_store,
    )
    return backend.build_api_app(verifier=verifier)


def _serve_api_or_ingest_cli(host: str, port: int) -> int:
    app = _build_live_api_app()
    serve_api(app, host=host, port=port).serve_forever()
    return 0


def _serve_worker_cli() -> int:
    pg_dsn = os.environ.get("UAD_PG_DSN", "")
    if not pg_dsn:
        raise RuntimeError("UAD_PG_DSN is required")
    _wait_and_bootstrap_db(pg_dsn)
    tx_manager = PgTxManager(pg_dsn)
    backend = PgBackedRuntimeBackend(tx_manager)
    worker = backend.build_worker(worker_id=os.environ.get("UAD_WORKER_ID", "alpha-live-lab-worker"))

    def _connect() -> Any:
        import psycopg  # noqa: PLC0415

        return psycopg.connect(pg_dsn)

    rollover = HistoryPartitionRollover(_connect)
    raw_tenants = os.environ.get("UAD_TENANT_IDS", f"{DEFAULT_TENANT_A},{DEFAULT_TENANT_B}")
    tenants = [t.strip() for t in raw_tenants.split(",") if t.strip()]
    ready_marker = Path(os.environ.get("UAD_WORKER_READY_FILE", "/run/uad-worker/ready"))
    ready_marker.parent.mkdir(parents=True, exist_ok=True)
    ready_marker.write_text("ready\n", encoding="utf-8")

    stop = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    last_err_log = 0.0
    while not stop.is_set():
        rollover.run_if_due()
        try:
            worker.drain(tenants, max_messages=50)
            ready_marker.touch(exist_ok=True)
        except Exception as exc:
            now_mono = time.monotonic()
            if now_mono - last_err_log >= 10.0:
                last_err_log = now_mono
                print(
                    f"[ingest-worker] drain error: {type(exc).__name__}",
                    file=sys.stderr,
                    flush=True,
                )
        stop.wait(0.25)
    return 0


def _serve_dashboard_cli(host: str, port: int) -> int:
    from apps.dashboard_bff.server import DashboardBffApp, serve_bff  # noqa: PLC0415

    api_url = os.environ.get("UAD_API_URL", "http://api:8080").rstrip("/")
    oidc_url = os.environ.get("UAD_OIDC_URL") or os.environ.get("UAD_OIDC_ISSUER", "http://oidc-stub:8090")

    def _check_api_ready() -> bool:
        try:
            with urllib.request.urlopen(f"{api_url}/readyz", timeout=2) as resp:
                return resp.status == 200
        except Exception:
            return False

    app = DashboardBffApp(
        default_tenant_id=DEFAULT_TENANT_A,
        authorized_tenants={DEFAULT_TENANT_A},
        auto_provision_session=True,
        hardware_catalog_store=ApiHttpHardwareCatalogStore(api_url, oidc_url),  # type: ignore[arg-type]
        software_catalog_store=ApiHttpSoftwareCatalogStore(api_url, oidc_url),  # type: ignore[arg-type]
        readiness_check=_check_api_ready,
    )
    serve_bff(app, host=host, port=port).serve_forever()
    return 0


def _serve_emulators_cli(host: str, boinc_port: int, fah_port: int, fleet_port: int) -> int:
    from uad_transport.f2_emulators import (  # noqa: PLC0415
        BoincLoopbackEmulator,
        FahBastetLoopbackEmulator,
        FleetLoopbackEmulator,
    )

    boinc_emu = BoincLoopbackEmulator(password="uad-dev-throwaway")
    fah_emu = FahBastetLoopbackEmulator()
    fleet_emu = FleetLoopbackEmulator()
    fleet_emu._generate_ephemeral_cert()

    stop = threading.Event()

    def _run_tcp_accept(bind_port: int, handler: Callable[[socket.socket], None]) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, bind_port))
        srv.listen(16)
        srv.settimeout(0.5)
        try:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=handler, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_ctx.load_cert_chain(certfile=fleet_emu.cert_pem_path, keyfile=fleet_emu.key_pem_path)

    class _FleetHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            status, hdrs, body = fleet_emu.handle_request(
                "GET", self.path, dict(self.headers.items())
            )
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    class _FleetServer(ThreadingHTTPServer):
        allow_reuse_address = True

        def finish_request(self, request: Any, client_address: Any) -> None:
            try:
                tls_sock = tls_ctx.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
            try:
                self.RequestHandlerClass(tls_sock, client_address, self)
            finally:
                try:
                    tls_sock.close()
                except OSError:
                    pass

    fleet_httpd = _FleetServer((host, fleet_port), _FleetHandler)
    threads = [
        threading.Thread(target=_run_tcp_accept, args=(boinc_port, boinc_emu.handle_connection), daemon=True),
        threading.Thread(target=_run_tcp_accept, args=(fah_port, fah_emu.handle_connection), daemon=True),
        threading.Thread(target=fleet_httpd.serve_forever, daemon=True),
    ]
    for t in threads:
        t.start()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop.set()
        fleet_httpd.shutdown()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    stop.wait()
    fleet_httpd.server_close()
    return 0


def _run_collector_agent_cli(*, once: bool = False) -> int:
    if os.environ.get("UAD_PASSIVE_DISCOVERY_ONLY", "true").lower() != "true":
        raise RuntimeError("collector-agent requires UAD_PASSIVE_DISCOVERY_ONLY=true")
    ingest_url = os.environ.get(
        "UAD_INGEST_URL", "http://127.0.0.1:18082/v1/observations:batch"
    )
    token_url = os.environ.get("UAD_OIDC_TOKEN_URL") or (
        os.environ.get("UAD_OIDC_URL", "http://127.0.0.1:18090").rstrip("/") + "/oauth/token"
    )
    boinc_host = os.environ.get("UAD_EMULATOR_BOINC_HOST", "127.0.0.1")
    boinc_port = int(os.environ.get("UAD_EMULATOR_BOINC_PORT", "31416"))
    interval_s = float(os.environ.get("UAD_COLLECTOR_INTERVAL_SECONDS", "30"))
    stop = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    def _poll_and_ingest() -> None:
        cpu_count = 8
        try:
            with socket.create_connection((boinc_host, boinc_port), timeout=2.0) as sock:
                sock.sendall(b"<boinc_gui_rpc_request><get_host_info/></boinc_gui_rpc_request>\x03")
                data = sock.recv(4096).decode("utf-8", errors="replace")
                m = re.search(r"<p_ncpus>(\d+)</p_ncpus>", data)
                if m:
                    cpu_count = int(m.group(1))
        except OSError:
            pass

        tok_req = urllib.request.Request(
            token_url,
            data=json.dumps(
                {"grant_type": "client_credentials", "client_id": "collector-a"}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(tok_req, timeout=5.0) as resp:
            token = json.loads(resp.read().decode("utf-8"))["access_token"]

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        source_record_id = "collector-agent-boinc-heartbeat"
        digest = hashlib.sha256(
            f"{DEFAULT_SOURCE_A}\x1f{source_record_id}".encode("utf-8")
        ).hexdigest()
        envelope = {
            "tenant_id": DEFAULT_TENANT_A,
            "device_id": DEFAULT_DEVICE_A,
            "observation_id": str(uuid.uuid4()),
            "idempotency_key": f"uad-idem-v1/{DEFAULT_TENANT_A}/{digest}",
            "source_id": DEFAULT_SOURCE_A,
            "source_record_id": source_record_id,
            "observed_at": now_iso,
            "ingested_at": now_iso,
            "clock": {"origin": "collector", "quality": "synchronized", "skew_ms": 0},
            "collector_version": "1.0.0",
            "schema_version": "2.0.0",
            "consent": {
                "purpose": "passive_discovery",
                "consent_event_id": "44444444-4444-4444-8444-444444444444",
            },
            "payload_schema": {"id": "uad.payload.boinc.host", "version": "1.0.0"},
            "raw_value": {"field_name": "cpu_model", "label": "AlphaSynthCPU 1000", "ncpus": cpu_count},
            "normalized_value": {"field_name": "cpu_model", "value": "AlphaSynthCPU 1000"},
            "catalog_id": None,
            "match_confidence": None,
        }
        batch = {
            "batch_version": "1.0.0",
            "batch_id": str(uuid.uuid4()),
            "observations": [envelope],
        }
        ing_req = urllib.request.Request(
            ingest_url,
            data=json.dumps(batch).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "X-Request-Id": f"col-{uuid.uuid4().hex[:12]}",
                "X-Tenant-Id": DEFAULT_TENANT_A,
            },
            method="POST",
        )
        with urllib.request.urlopen(ing_req, timeout=5.0) as resp:
            resp.read()

    last_err_log = 0.0
    while not stop.is_set():
        try:
            _poll_and_ingest()
        except Exception as exc:
            now_mono = time.monotonic()
            if now_mono - last_err_log >= 10.0:
                last_err_log = now_mono
                print(
                    f"[collector-agent] poll/ingest error: {type(exc).__name__}",
                    file=sys.stderr,
                    flush=True,
                )
        if once:
            break
        stop.wait(interval_s)
    return 0


def _serve_obs_guard_cli(host: str, port: int) -> int:
    class _ObsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            norm = self.path.split("?", 1)[0].rstrip("/") or "/"
            if norm in {"/healthz", "/readyz"}:
                raw = json.dumps({"status": "ok", "service": "obs-guard"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    ThreadingHTTPServer((host, port), _ObsHandler).serve_forever()
    return 0


def _main_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    default_ports = {
        "serve-oidc": int(os.environ.get("UAD_PORT", "8090")),
        "serve-ingest-gateway": int(os.environ.get("UAD_PORT", "8082")),
        "serve-api": int(os.environ.get("UAD_PORT", "8080")),
        "serve-dashboard": int(os.environ.get("UAD_PORT", "8081")),
        "serve-obs-guard": int(os.environ.get("UAD_PORT", "9090")),
    }
    for cmd_name, default_port in default_ports.items():
        p = sub.add_parser(cmd_name)
        p.add_argument("--host", default=os.environ.get("UAD_HOST", "0.0.0.0"))
        p.add_argument("--port", type=int, default=default_port)

    emu = sub.add_parser("serve-emulators")
    emu.add_argument("--host", default=os.environ.get("UAD_EMULATOR_HOST", "0.0.0.0"))
    emu.add_argument(
        "--boinc-port", type=int, default=int(os.environ.get("UAD_EMULATOR_BOINC_PORT", "31416"))
    )
    emu.add_argument(
        "--fah-port", type=int, default=int(os.environ.get("UAD_EMULATOR_FAH_PORT", "7396"))
    )
    emu.add_argument(
        "--fleet-port", type=int, default=int(os.environ.get("UAD_EMULATOR_FLEET_PORT", "8443"))
    )

    sub.add_parser("serve-ingest-worker")
    col = sub.add_parser("run-collector-agent")
    col.add_argument("--once", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "serve-oidc":
        return _serve_oidc_cli(args.host, args.port)
    if args.command in {"serve-ingest-gateway", "serve-api"}:
        return _serve_api_or_ingest_cli(args.host, args.port)
    if args.command == "serve-ingest-worker":
        return _serve_worker_cli()
    if args.command == "serve-dashboard":
        return _serve_dashboard_cli(args.host, args.port)
    if args.command == "serve-emulators":
        return _serve_emulators_cli(args.host, args.boinc_port, args.fah_port, args.fleet_port)
    if args.command == "run-collector-agent":
        return _run_collector_agent_cli(once=bool(args.once))
    if args.command == "serve-obs-guard":
        return _serve_obs_guard_cli(args.host, args.port)
    return 1


if __name__ == "__main__":
    raise SystemExit(_main_cli())
