-- E14-14 retention decision function (UAD-E14-WP14, #1065).
-- Contract: docs/architecture/contracts/e14-14-retention-policy.md, sections 3 and 6.
--
-- Apply after database/migrations/consolidated/0000..0012. Not numbered yet, like
-- database/retention/retention_schema.sql before 0005.
--
-- user_data.retention_decide() gives the same action as RetentionEngine.decide()
-- in database/retention/retention_policy.py for one record at one time:
--   1. an active legal hold covers the record          -> 'held'
--   2. raw_data or projected_history, and the latest
--      device or tenant-wide consent row was revoked
--      and revoked_at + consent_grace <= p_at          -> 'expired_consent'
--   3. created_at + ttl[class] <= p_at                 -> 'expired_ttl'
--   4. otherwise                                       -> 'retained'
--
-- It only reads retention_policies, consents and legal_holds. It never reads or
-- changes payloads. It is SECURITY INVOKER, so forced RLS on uad.tenant_id applies:
-- a caller that cannot see the tenant's complete policy gets an error, never a
-- decision (fail closed). Durations compare in seconds, so the result does not
-- depend on the session time zone, and it matches Python timedelta arithmetic.

SET LOCAL ROLE uad_migrator;

CREATE FUNCTION user_data.retention_decide(
    p_tenant_id uuid,
    p_record_class text,
    p_record_id uuid,
    p_device_id uuid,
    p_created_at timestamptz,
    p_at timestamptz
) RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_policy_count integer;
    v_ttl interval;
    v_grace interval;
    v_revoked_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_record_class IS NULL OR p_record_id IS NULL
       OR p_created_at IS NULL OR p_at IS NULL THEN
        RAISE EXCEPTION 'retention_decide: tenant, class, record, created_at and at are required'
            USING ERRCODE = 'null_value_not_allowed';
    END IF;
    IF p_record_class NOT IN ('raw_data', 'projected_history', 'audit_logs', 'platform_backups') THEN
        RAISE EXCEPTION 'retention_decide: unknown record class %', p_record_class
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Fail closed: the tenant must have a visible TTL for all four classes.
    SELECT count(*) INTO v_policy_count
      FROM user_data.retention_policies
     WHERE tenant_id = p_tenant_id;
    IF v_policy_count <> 4 THEN
        RAISE EXCEPTION 'retention_decide: no complete retention policy for tenant %', p_tenant_id
            USING ERRCODE = 'raise_exception';
    END IF;

    SELECT ttl, consent_grace INTO v_ttl, v_grace
      FROM user_data.retention_policies
     WHERE tenant_id = p_tenant_id AND record_class = p_record_class;

    -- 1. Legal hold wins over consent and TTL.
    IF EXISTS (
        SELECT 1
          FROM user_data.legal_holds h
         WHERE h.tenant_id = p_tenant_id
           AND h.placed_at <= p_at
           AND (h.released_at IS NULL OR p_at < h.released_at)
           AND (h.scope = 'tenant'
                OR (h.scope = 'device' AND h.target_id = p_device_id)
                OR (h.scope = 'record' AND h.target_id = p_record_id))
    ) THEN
        RETURN 'held';
    END IF;

    -- 2. Consent applies to raw_data and projected_history only. The latest row per
    --    key (device, then tenant-wide) is the current consent.
    IF p_record_class IN ('raw_data', 'projected_history') THEN
        IF p_device_id IS NOT NULL THEN
            SELECT c.revoked_at INTO v_revoked_at
              FROM user_data.consents c
             WHERE c.tenant_id = p_tenant_id AND c.device_id = p_device_id
             ORDER BY c.granted_at DESC, c.consent_id DESC
             LIMIT 1;
            IF v_revoked_at IS NOT NULL
               AND extract(epoch FROM p_at)
                   >= extract(epoch FROM v_revoked_at) + extract(epoch FROM v_grace) THEN
                RETURN 'expired_consent';
            END IF;
        END IF;
        v_revoked_at := NULL;
        SELECT c.revoked_at INTO v_revoked_at
          FROM user_data.consents c
         WHERE c.tenant_id = p_tenant_id AND c.device_id IS NULL
         ORDER BY c.granted_at DESC, c.consent_id DESC
         LIMIT 1;
        IF v_revoked_at IS NOT NULL
           AND extract(epoch FROM p_at)
               >= extract(epoch FROM v_revoked_at) + extract(epoch FROM v_grace) THEN
            RETURN 'expired_consent';
        END IF;
    END IF;

    -- 3. TTL.
    IF extract(epoch FROM p_at) >= extract(epoch FROM p_created_at) + extract(epoch FROM v_ttl) THEN
        RETURN 'expired_ttl';
    END IF;

    RETURN 'retained';
END
$$;

REVOKE ALL ON FUNCTION user_data.retention_decide(uuid, text, uuid, uuid, timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION user_data.retention_decide(uuid, text, uuid, uuid, timestamptz, timestamptz)
    TO uad_retention_worker;

RESET ROLE;
