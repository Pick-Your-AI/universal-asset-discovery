"""PostgreSQL (psycopg v3) read, catalog, and retention repositories for services/api."""
from __future__ import annotations

from typing import Any

from services.api.isolation.tenant.tenant_scope import ScopeError

from .connection import (
    PgRole,
    PgTxManager,
    rows_as_dicts,
    validate_tenant_id,
    validate_uuid,
)

DEFAULT_LIMIT = 100
MAX_LIMIT = 500


def _clamp_limit(limit: int, *, maximum: int = MAX_LIMIT) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    return min(limit, maximum)


def _validate_offset(offset: int) -> int:
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    return offset


def _reject_tenant_kwargs(kwargs: dict[str, Any]) -> None:
    if "tenant_id" in kwargs and kwargs["tenant_id"] is not None:
        raise ScopeError("tenant_override_rejected", "catalog_repo_refuses_tenant_id")
    if kwargs:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(kwargs))}")


class PgTenantReadRepo:
    """Tenant-scoped read repository running under PgRole.UAD_TENANT_READER."""

    def __init__(self, tx_manager: PgTxManager) -> None:
        self.tx_manager = tx_manager

    def list_devices(
        self,
        tenant_id: str,
        *,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        lim = _clamp_limit(limit)
        off = _validate_offset(offset)
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT device_id::text AS device_id,
                           tenant_id::text AS tenant_id,
                           created_at
                      FROM user_data.devices
                     WHERE tenant_id = %s::uuid
                     ORDER BY created_at DESC, device_id
                     LIMIT %s OFFSET %s
                    """,
                    (tid, lim, off),
                )
                return rows_as_dicts(cur)

    def get_device(self, tenant_id: str, device_id: str) -> dict[str, Any] | None:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id")
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT device_id::text AS device_id,
                           tenant_id::text AS tenant_id,
                           created_at
                      FROM user_data.devices
                     WHERE tenant_id = %s::uuid AND device_id = %s::uuid
                    """,
                    (tid, did),
                )
                rows = rows_as_dicts(cur)
                return rows[0] if rows else None

    def list_observations(
        self,
        tenant_id: str,
        *,
        device_id: str | None = None,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id") if device_id is not None else None
        lim = _clamp_limit(limit)
        off = _validate_offset(offset)
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                if did is not None:
                    cur.execute(
                        """
                        SELECT observation_id::text AS observation_id,
                               tenant_id::text AS tenant_id,
                               device_id::text AS device_id,
                               envelope_id::text AS envelope_id,
                               source_id::text AS source_id,
                               source_record_id,
                               observed_at,
                               ingested_at,
                               collector_version,
                               schema_version,
                               normalized_value,
                               catalog_id::text AS catalog_id,
                               match_confidence,
                               quality_state,
                               quality_reasons,
                               catalog_subject_id,
                               catalog_kind
                          FROM user_data.observations
                         WHERE tenant_id = %s::uuid AND device_id = %s::uuid
                         ORDER BY observed_at DESC, observation_id
                         LIMIT %s OFFSET %s
                        """,
                        (tid, did, lim, off),
                    )
                else:
                    cur.execute(
                        """
                        SELECT observation_id::text AS observation_id,
                               tenant_id::text AS tenant_id,
                               device_id::text AS device_id,
                               envelope_id::text AS envelope_id,
                               source_id::text AS source_id,
                               source_record_id,
                               observed_at,
                               ingested_at,
                               collector_version,
                               schema_version,
                               normalized_value,
                               catalog_id::text AS catalog_id,
                               match_confidence,
                               quality_state,
                               quality_reasons,
                               catalog_subject_id,
                               catalog_kind
                          FROM user_data.observations
                         WHERE tenant_id = %s::uuid
                         ORDER BY observed_at DESC, observation_id
                         LIMIT %s OFFSET %s
                        """,
                        (tid, lim, off),
                    )
                return rows_as_dicts(cur)

    def get_observation(self, tenant_id: str, observation_id: str) -> dict[str, Any] | None:
        tid = validate_tenant_id(tenant_id)
        oid = validate_uuid(observation_id, field_name="observation_id")
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT observation_id::text AS observation_id,
                           tenant_id::text AS tenant_id,
                           device_id::text AS device_id,
                           envelope_id::text AS envelope_id,
                           source_id::text AS source_id,
                           source_record_id,
                           observed_at,
                           ingested_at,
                           collector_version,
                           schema_version,
                           normalized_value,
                           catalog_id::text AS catalog_id,
                           match_confidence,
                           quality_state,
                           quality_reasons,
                           catalog_subject_id,
                           catalog_kind
                      FROM user_data.observations
                     WHERE tenant_id = %s::uuid AND observation_id = %s::uuid
                    """,
                    (tid, oid),
                )
                rows = rows_as_dicts(cur)
                return rows[0] if rows else None

    def list_installations(
        self,
        tenant_id: str,
        *,
        device_id: str | None = None,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id") if device_id is not None else None
        lim = _clamp_limit(limit)
        off = _validate_offset(offset)
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                if did is not None:
                    cur.execute(
                        """
                        SELECT tenant_id::text AS tenant_id,
                               installation_id::text AS installation_id,
                               device_id::text AS device_id,
                               envelope_id::text AS envelope_id,
                               source_id::text AS source_id,
                               source_record_id,
                               observed_at,
                               ingested_at,
                               collector_version,
                               schema_version,
                               normalized_value,
                               software_catalog_id::text AS software_catalog_id,
                               match_confidence
                          FROM user_data.software_installations
                         WHERE tenant_id = %s::uuid AND device_id = %s::uuid
                         ORDER BY observed_at DESC NULLS LAST, installation_id DESC
                         LIMIT %s OFFSET %s
                        """,
                        (tid, did, lim, off),
                    )
                else:
                    cur.execute(
                        """
                        SELECT tenant_id::text AS tenant_id,
                               installation_id::text AS installation_id,
                               device_id::text AS device_id,
                               envelope_id::text AS envelope_id,
                               source_id::text AS source_id,
                               source_record_id,
                               observed_at,
                               ingested_at,
                               collector_version,
                               schema_version,
                               normalized_value,
                               software_catalog_id::text AS software_catalog_id,
                               match_confidence
                          FROM user_data.software_installations
                         WHERE tenant_id = %s::uuid
                         ORDER BY observed_at DESC NULLS LAST, installation_id DESC
                         LIMIT %s OFFSET %s
                        """,
                        (tid, lim, off),
                    )
                return rows_as_dicts(cur)

    def history_as_of(
        self,
        tenant_id: str,
        device_id: str,
        valid_at: Any,
        known_at: Any,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id")
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id::text AS tenant_id,
                           history_id::text AS history_id,
                           device_id::text AS device_id,
                           attribute,
                           source_id::text AS source_id,
                           source_record_id,
                           revision,
                           supersedes_history_id::text AS supersedes_history_id,
                           envelope_id::text AS envelope_id,
                           observed_at,
                           ingested_at,
                           value,
                           collector_version,
                           schema_version
                      FROM user_data.observation_history_as_of(%s::uuid, %s::uuid, %s::timestamptz, %s::timestamptz)
                    """,
                    (tid, did, valid_at, known_at),
                )
                return rows_as_dicts(cur)

    def history_between(
        self,
        tenant_id: str,
        device_id: str,
        observed_from: Any,
        observed_to: Any,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id")
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id::text AS tenant_id,
                           history_id::text AS history_id,
                           device_id::text AS device_id,
                           attribute,
                           source_id::text AS source_id,
                           source_record_id,
                           revision,
                           supersedes_history_id::text AS supersedes_history_id,
                           envelope_id::text AS envelope_id,
                           observed_at,
                           ingested_at,
                           value,
                           collector_version,
                           schema_version,
                           late
                      FROM user_data.observation_history_observed_between(
                               %s::uuid, %s::uuid, %s::timestamptz, %s::timestamptz
                           )
                     ORDER BY observed_at ASC NULLS LAST, ingested_at, history_id
                    """,
                    (tid, did, observed_from, observed_to),
                )
                return rows_as_dicts(cur)

    def search_private(
        self,
        tenant_id: str,
        query: str,
        *,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        lim = _clamp_limit(limit, maximum=100)
        if not isinstance(query, str) or not query.strip():
            return []
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 'device_identifier'::text AS result_type,
                           device_id::text AS subject_id,
                           namespace,
                           identifier AS label
                      FROM user_data.device_identifiers
                     WHERE tenant_id = %s::uuid
                       AND user_data.normalize_search_text(identifier)
                           LIKE '%%' || user_data.normalize_search_text(%s) || '%%'
                    UNION ALL
                    SELECT 'software_installation'::text AS result_type,
                           installation_id::text AS subject_id,
                           device_id::text AS namespace,
                           coalesce(normalized_value ->> 'name', normalized_value ->> 'field_name', '') AS label
                      FROM user_data.software_installations
                     WHERE tenant_id = %s::uuid
                       AND user_data.normalize_search_text(
                               coalesce(normalized_value ->> 'name', normalized_value ->> 'field_name', '')
                           ) LIKE '%%' || user_data.normalize_search_text(%s) || '%%'
                     LIMIT %s
                    """,
                    (tid, query, tid, query, lim),
                )
                return rows_as_dicts(cur)

    def list_enrollments(
        self,
        tenant_id: str,
        *,
        device_id: str | None = None,
        status: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id") if device_id is not None else None
        lim = _clamp_limit(limit)
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [tid]
        if did is not None:
            clauses.append("device_id = %s::uuid")
            params.append(did)
        if status is not None:
            clauses.append("status = %s")
            params.append(str(status))
        params.append(lim)
        where_sql = " AND ".join(clauses)
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT tenant_id::text AS tenant_id,
                           enrollment_id::text AS enrollment_id,
                           device_id::text AS device_id,
                           collector_type,
                           status,
                           issued_by::text AS issued_by,
                           issued_at,
                           expires_at,
                           redeemed_at,
                           redeemed_device_id::text AS redeemed_device_id,
                           revoked_at,
                           revoke_reason,
                           version
                      FROM user_data.enrollments
                     WHERE {where_sql}
                     ORDER BY issued_at DESC, enrollment_id
                     LIMIT %s
                    """,
                    tuple(params),
                )
                return rows_as_dicts(cur)

    def get_user_profile(self, tenant_id: str, principal_id: str) -> dict[str, Any] | None:
        tid = validate_tenant_id(tenant_id)
        pid = validate_uuid(principal_id, field_name="principal_id")
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id::text AS tenant_id,
                           principal_id::text AS principal_id,
                           display_name,
                           email,
                           preferences,
                           version,
                           updated_at
                      FROM user_data.user_profiles
                     WHERE tenant_id = %s::uuid AND principal_id = %s::uuid
                    """,
                    (tid, pid),
                )
                rows = rows_as_dicts(cur)
                return rows[0] if rows else None

    def list_memberships(
        self,
        tenant_id: str,
        *,
        member_id: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        mid = validate_uuid(member_id, field_name="member_id") if member_id is not None else None
        lim = _clamp_limit(limit)
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                if mid is not None:
                    cur.execute(
                        """
                        SELECT tenant_id::text AS tenant_id,
                               member_id::text AS member_id,
                               role,
                               effective_from,
                               effective_to
                          FROM user_data.tenant_members
                         WHERE tenant_id = %s::uuid AND member_id = %s::uuid
                         ORDER BY effective_from DESC, member_id
                         LIMIT %s
                        """,
                        (tid, mid, lim),
                    )
                else:
                    cur.execute(
                        """
                        SELECT tenant_id::text AS tenant_id,
                               member_id::text AS member_id,
                               role,
                               effective_from,
                               effective_to
                          FROM user_data.tenant_members
                         WHERE tenant_id = %s::uuid
                         ORDER BY effective_from DESC, member_id
                         LIMIT %s
                        """,
                        (tid, lim),
                    )
                return rows_as_dicts(cur)

    def list_consent_events(
        self,
        tenant_id: str,
        *,
        member_id: str | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        mid = validate_uuid(member_id, field_name="member_id") if member_id is not None else None
        lim = _clamp_limit(limit)
        with self.tx_manager.transaction(PgRole.UAD_TENANT_READER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                if mid is not None:
                    cur.execute(
                        """
                        SELECT tenant_id::text AS tenant_id,
                               consent_event_id::text AS consent_event_id,
                               member_id::text AS member_id,
                               purpose,
                               decision,
                               recorded_at,
                               supersedes_event_id::text AS supersedes_event_id
                          FROM user_data.consent_events
                         WHERE tenant_id = %s::uuid AND member_id = %s::uuid
                         ORDER BY recorded_at DESC, consent_event_id
                         LIMIT %s
                        """,
                        (tid, mid, lim),
                    )
                else:
                    cur.execute(
                        """
                        SELECT tenant_id::text AS tenant_id,
                               consent_event_id::text AS consent_event_id,
                               member_id::text AS member_id,
                               purpose,
                               decision,
                               recorded_at,
                               supersedes_event_id::text AS supersedes_event_id
                          FROM user_data.consent_events
                         WHERE tenant_id = %s::uuid
                         ORDER BY recorded_at DESC, consent_event_id
                         LIMIT %s
                        """,
                        (tid, lim),
                    )
                return rows_as_dicts(cur)


class PgCatalogReadRepo:
    """Tenant-free shared catalog repository running under PgRole.UAD_CATALOG_READER."""

    def __init__(self, tx_manager: PgTxManager) -> None:
        self.tx_manager = tx_manager

    def list_hardware_products(
        self,
        *,
        category: str | None = None,
        vendor_id: str | None = None,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        _reject_tenant_kwargs(kwargs)
        lim = _clamp_limit(limit)
        off = _validate_offset(offset)
        clauses: list[str] = []
        params: list[Any] = []
        if category is not None:
            clauses.append("p.category = %s")
            params.append(str(category))
        if vendor_id is not None:
            clauses.append("p.vendor_id = %s")
            params.append(str(vendor_id))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([lim, off])
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT p.product_id,
                           p.vendor_id,
                           v.name AS vendor_name,
                           p.category,
                           p.title,
                           p.evidence
                      FROM hardware_catalog.products AS p
                      JOIN hardware_catalog.vendors AS v ON v.vendor_id = p.vendor_id
                     {where_sql}
                     ORDER BY p.product_id
                     LIMIT %s OFFSET %s
                    """,
                    tuple(params),
                )
                return rows_as_dicts(cur)

    def get_hardware_product(self, product_id: str, **kwargs: Any) -> dict[str, Any] | None:
        _reject_tenant_kwargs(kwargs)
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT p.product_id,
                           p.vendor_id,
                           v.name AS vendor_name,
                           p.category,
                           p.title,
                           p.evidence
                      FROM hardware_catalog.products AS p
                      JOIN hardware_catalog.vendors AS v ON v.vendor_id = p.vendor_id
                     WHERE p.product_id = %s
                    """,
                    (str(product_id),),
                )
                rows = rows_as_dicts(cur)
                return rows[0] if rows else None

    def list_hardware_revisions(self, product_id: str, **kwargs: Any) -> list[dict[str, Any]]:
        _reject_tenant_kwargs(kwargs)
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT revision_id,
                           product_id,
                           revision_label,
                           revision_status,
                           evidence
                      FROM hardware_catalog.revisions
                     WHERE product_id = %s
                     ORDER BY revision_id
                    """,
                    (str(product_id),),
                )
                return rows_as_dicts(cur)

    def list_software_products(
        self,
        *,
        publisher: str | None = None,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        _reject_tenant_kwargs(kwargs)
        lim = _clamp_limit(limit)
        off = _validate_offset(offset)
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                if publisher is not None:
                    cur.execute(
                        """
                        SELECT product_id::text AS product_id,
                               publisher,
                               product_name,
                               family,
                               lifecycle_state,
                               verification_state,
                               source_id,
                               source_record_id,
                               created_at
                          FROM software_catalog.software_products
                         WHERE publisher = %s
                         ORDER BY publisher, product_name, product_id
                         LIMIT %s OFFSET %s
                        """,
                        (str(publisher), lim, off),
                    )
                else:
                    cur.execute(
                        """
                        SELECT product_id::text AS product_id,
                               publisher,
                               product_name,
                               family,
                               lifecycle_state,
                               verification_state,
                               source_id,
                               source_record_id,
                               created_at
                          FROM software_catalog.software_products
                         ORDER BY publisher, product_name, product_id
                         LIMIT %s OFFSET %s
                        """,
                        (lim, off),
                    )
                return rows_as_dicts(cur)

    def get_software_product(self, product_id: str, **kwargs: Any) -> dict[str, Any] | None:
        _reject_tenant_kwargs(kwargs)
        pid = validate_uuid(product_id, field_name="product_id")
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT product_id::text AS product_id,
                           publisher,
                           product_name,
                           family,
                           lifecycle_state,
                           verification_state,
                           source_id,
                           source_record_id,
                           created_at
                      FROM software_catalog.software_products
                     WHERE product_id = %s::uuid
                    """,
                    (pid,),
                )
                rows = rows_as_dicts(cur)
                return rows[0] if rows else None

    def list_software_releases(self, product_id: str, **kwargs: Any) -> list[dict[str, Any]]:
        _reject_tenant_kwargs(kwargs)
        pid = validate_uuid(product_id, field_name="product_id")
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT r.release_id::text AS release_id,
                           e.product_id::text AS product_id,
                           r.edition_id::text AS edition_id,
                           e.edition_name,
                           r.version,
                           r.version_scheme,
                           r.build,
                           r.release_date,
                           r.lifecycle_state,
                           r.verification_state,
                           r.source_id,
                           r.source_record_id,
                           r.created_at
                      FROM software_catalog.software_release_versions AS r
                      JOIN software_catalog.software_editions AS e
                        ON e.edition_id = r.edition_id
                     WHERE e.product_id = %s::uuid
                     ORDER BY e.edition_name, r.version, r.release_id
                    """,
                    (pid,),
                )
                return rows_as_dicts(cur)

    def search_catalog(self, query: str, *, limit: int = 20, **kwargs: Any) -> list[dict[str, Any]]:
        _reject_tenant_kwargs(kwargs)
        lim = _clamp_limit(limit, maximum=100)
        if not isinstance(query, str) or not query.strip():
            return []
        with self.tx_manager.transaction(PgRole.UAD_CATALOG_READER) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 'hardware_product'::text AS result_type,
                           p.product_id AS subject_id,
                           v.name || ' ' || p.title AS display_name
                      FROM hardware_catalog.products AS p
                      JOIN hardware_catalog.vendors AS v ON v.vendor_id = p.vendor_id
                     WHERE hardware_catalog.normalize_search_text(p.title)
                           LIKE '%%' || hardware_catalog.normalize_search_text(%s) || '%%'
                        OR hardware_catalog.normalize_search_text(v.name)
                           LIKE '%%' || hardware_catalog.normalize_search_text(%s) || '%%'
                    UNION ALL
                    SELECT 'software_product'::text AS result_type,
                           sp.product_id::text AS subject_id,
                           sp.publisher || ' ' || sp.product_name AS display_name
                      FROM software_catalog.software_products AS sp
                     WHERE software_catalog.normalize_search_text(
                               sp.publisher || ' ' || sp.product_name || ' ' || coalesce(sp.family, '')
                           ) LIKE '%%' || software_catalog.normalize_search_text(%s) || '%%'
                     LIMIT %s
                    """,
                    (query, query, query, lim),
                )
                return rows_as_dicts(cur)


class PgRetentionRepo:
    """Retention & raw-redaction repository (uad_retention_worker + uad_raw_redactor)."""

    def __init__(self, tx_manager: PgTxManager) -> None:
        self.tx_manager = tx_manager

    def list_policies(self, tenant_id: str) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tenant_id::text AS tenant_id,
                           record_class,
                           ttl::text AS ttl,
                           consent_grace::text AS consent_grace,
                           updated_at
                      FROM user_data.retention_policies
                     WHERE tenant_id = %s::uuid
                     ORDER BY record_class
                    """,
                    (tid,),
                )
                return rows_as_dicts(cur)

    def list_consents(
        self,
        tenant_id: str,
        *,
        device_id: str | None = None,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        did = validate_uuid(device_id, field_name="device_id") if device_id is not None else None
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                if did is not None:
                    cur.execute(
                        """
                        SELECT consent_id::text AS consent_id,
                               tenant_id::text AS tenant_id,
                               device_id::text AS device_id,
                               purpose,
                               granted_at,
                               revoked_at
                          FROM user_data.consents
                         WHERE tenant_id = %s::uuid AND device_id = %s::uuid
                         ORDER BY granted_at DESC, consent_id
                        """,
                        (tid, did),
                    )
                else:
                    cur.execute(
                        """
                        SELECT consent_id::text AS consent_id,
                               tenant_id::text AS tenant_id,
                               device_id::text AS device_id,
                               purpose,
                               granted_at,
                               revoked_at
                          FROM user_data.consents
                         WHERE tenant_id = %s::uuid
                         ORDER BY granted_at DESC, consent_id
                        """,
                        (tid,),
                    )
                return rows_as_dicts(cur)

    def list_active_legal_holds(self, tenant_id: str) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT hold_id::text AS hold_id,
                           tenant_id::text AS tenant_id,
                           scope,
                           target_id::text AS target_id,
                           reason,
                           placed_at,
                           released_at
                      FROM user_data.legal_holds
                     WHERE tenant_id = %s::uuid AND released_at IS NULL
                     ORDER BY placed_at DESC, hold_id
                    """,
                    (tid,),
                )
                return rows_as_dicts(cur)

    def record_tombstone(
        self,
        tenant_id: str,
        *,
        tombstone_id: str,
        record_class: str,
        record_id: str,
        payload_sha256: str,
        reason: str,
        effective_at: Any,
        device_id: str | None = None,
        source_id: str | None = None,
        source_record_id: str | None = None,
    ) -> None:
        tid = validate_tenant_id(tenant_id)
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.retention_tombstones (
                        tombstone_id, tenant_id, record_class, record_id,
                        device_id, source_id, source_record_id,
                        payload_sha256, reason, effective_at
                    )
                    VALUES (
                        %s::uuid, %s::uuid, %s, %s::uuid,
                        %s::uuid, %s::uuid, %s,
                        %s, %s, %s::timestamptz
                    )
                    ON CONFLICT (tenant_id, record_id) DO NOTHING
                    """,
                    (
                        validate_uuid(tombstone_id, field_name="tombstone_id"),
                        tid,
                        str(record_class),
                        validate_uuid(record_id, field_name="record_id"),
                        validate_uuid(device_id, field_name="device_id") if device_id is not None else None,
                        validate_uuid(source_id, field_name="source_id") if source_id is not None else None,
                        source_record_id,
                        str(payload_sha256),
                        str(reason),
                        effective_at,
                    ),
                )

    def list_tombstones(self, tenant_id: str) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT tombstone_id::text AS tombstone_id,
                           tenant_id::text AS tenant_id,
                           record_class,
                           record_id::text AS record_id,
                           device_id::text AS device_id,
                           source_id::text AS source_id,
                           source_record_id,
                           payload_sha256,
                           reason,
                           effective_at
                      FROM user_data.retention_tombstones
                     WHERE tenant_id = %s::uuid
                     ORDER BY effective_at DESC, tombstone_id
                    """,
                    (tid,),
                )
                return rows_as_dicts(cur)

    def record_audit_count(
        self,
        tenant_id: str,
        *,
        run_id: str,
        run_at: Any,
        record_class: str,
        action: str,
        record_count: int,
    ) -> None:
        tid = validate_tenant_id(tenant_id)
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO user_data.retention_audit_counts (
                        run_id, run_at, tenant_id, record_class, action, record_count
                    )
                    VALUES (%s::uuid, %s::timestamptz, %s::uuid, %s, %s, %s)
                    ON CONFLICT (run_id, tenant_id, record_class, action) DO NOTHING
                    """,
                    (
                        validate_uuid(run_id, field_name="run_id"),
                        run_at,
                        tid,
                        str(record_class),
                        str(action),
                        int(record_count),
                    ),
                )

    def list_audit_counts(
        self,
        tenant_id: str,
        *,
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        rid = validate_uuid(run_id, field_name="run_id") if run_id is not None else None
        with self.tx_manager.transaction(PgRole.UAD_RETENTION_WORKER, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                if rid is not None:
                    cur.execute(
                        """
                        SELECT run_id::text AS run_id,
                               run_at,
                               tenant_id::text AS tenant_id,
                               record_class,
                               action,
                               record_count
                          FROM user_data.retention_audit_counts
                         WHERE tenant_id = %s::uuid AND run_id = %s::uuid
                         ORDER BY record_class, action
                        """,
                        (tid, rid),
                    )
                else:
                    cur.execute(
                        """
                        SELECT run_id::text AS run_id,
                               run_at,
                               tenant_id::text AS tenant_id,
                               record_class,
                               action,
                               record_count
                          FROM user_data.retention_audit_counts
                         WHERE tenant_id = %s::uuid
                         ORDER BY run_at DESC, record_class, action
                        """,
                        (tid,),
                    )
                return rows_as_dicts(cur)

    def redact_raw_observation(
        self,
        tenant_id: str,
        envelope_id: str,
        reason: str,
    ) -> None:
        """Invoke SECURITY DEFINER user_data.redact_raw_observation(uuid, text) under uad_raw_redactor."""
        tid = validate_tenant_id(tenant_id)
        eid = validate_uuid(envelope_id, field_name="envelope_id")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("redaction reason must be a non-empty string")
        with self.tx_manager.transaction(PgRole.UAD_RAW_REDACTOR, tenant_id=tid) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT user_data.redact_raw_observation(%s::uuid, %s)",
                    (eid, reason),
                )
