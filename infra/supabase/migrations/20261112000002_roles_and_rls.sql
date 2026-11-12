-- Migration: 20261112000002_roles_and_rls.sql
-- Description: Roles, granular permissions, Row Level Security (RLS) and secure PL/pgSQL functions
-- Target: PostgreSQL 16 / Supabase

-- ----------------------------------------------------------------------
-- 1. Database Roles Creation (idempotent DO blocks)
-- ----------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'ingest_role') THEN
        CREATE ROLE ingest_role WITH NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'worker_role') THEN
        CREATE ROLE worker_role WITH NOLOGIN;
    END IF;
END
$$;

-- ----------------------------------------------------------------------
-- 2. Schema Usage Grants
-- ----------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO ingest_role, worker_role;

-- Revoke any default dangerous permissions
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

-- ----------------------------------------------------------------------
-- 3. Granular Table Grants
-- ingest_role: strictly INSERT-only on events (no UPDATE, DELETE, or SELECT on sensitive tables)
-- worker_role: operational access on tasks, plans, approvals, outbox, challenges
-- ----------------------------------------------------------------------
-- Grant ingest_role: INSERT only on public.events
GRANT INSERT ON TABLE public.events TO ingest_role;

-- Grant worker_role: full read/write operational workflow permissions
GRANT SELECT, INSERT, UPDATE ON TABLE public.events TO worker_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.tasks TO worker_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.plans TO worker_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.approvals TO worker_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.outbox TO worker_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.approval_challenges TO worker_role;
GRANT SELECT ON TABLE public.channel_identities TO worker_role;

-- ----------------------------------------------------------------------
-- 4. Row Level Security (RLS) Activation
-- Enabled on 100% of core schema tables
-- ----------------------------------------------------------------------
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approval_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.channel_identities ENABLE ROW LEVEL SECURITY;

-- ----------------------------------------------------------------------
-- 5. RLS Policies
-- ----------------------------------------------------------------------

-- Events RLS:
-- ingest_role can only INSERT rows
DROP POLICY IF EXISTS p_events_ingest_insert ON public.events;
CREATE POLICY p_events_ingest_insert ON public.events
    FOR INSERT
    TO ingest_role
    WITH CHECK (true);

-- worker_role can SELECT and UPDATE events
DROP POLICY IF EXISTS p_events_worker_all ON public.events;
CREATE POLICY p_events_worker_all ON public.events
    FOR ALL
    TO worker_role
    USING (true)
    WITH CHECK (true);

-- Tasks RLS: worker_role operational policy
DROP POLICY IF EXISTS p_tasks_worker_all ON public.tasks;
CREATE POLICY p_tasks_worker_all ON public.tasks
    FOR ALL
    TO worker_role
    USING (true)
    WITH CHECK (true);

-- Plans RLS: worker_role operational policy
DROP POLICY IF EXISTS p_plans_worker_all ON public.plans;
CREATE POLICY p_plans_worker_all ON public.plans
    FOR ALL
    TO worker_role
    USING (true)
    WITH CHECK (true);

-- Approvals RLS: worker_role operational policy
DROP POLICY IF EXISTS p_approvals_worker_all ON public.approvals;
CREATE POLICY p_approvals_worker_all ON public.approvals
    FOR ALL
    TO worker_role
    USING (true)
    WITH CHECK (true);

-- Outbox RLS: worker_role operational policy (transactional consumer)
DROP POLICY IF EXISTS p_outbox_worker_all ON public.outbox;
CREATE POLICY p_outbox_worker_all ON public.outbox
    FOR ALL
    TO worker_role
    USING (true)
    WITH CHECK (true);

-- Approval Challenges RLS: worker_role operational policy
DROP POLICY IF EXISTS p_approval_challenges_worker_all ON public.approval_challenges;
CREATE POLICY p_approval_challenges_worker_all ON public.approval_challenges
    FOR ALL
    TO worker_role
    USING (true)
    WITH CHECK (true);

-- Channel Identities RLS: worker_role read policy
DROP POLICY IF EXISTS p_channel_identities_worker_select ON public.channel_identities;
CREATE POLICY p_channel_identities_worker_select ON public.channel_identities
    FOR SELECT
    TO worker_role
    USING (is_active = true);

-- ----------------------------------------------------------------------
-- 6. Secure PL/pgSQL Function: verify_approval_challenge
-- Enforces GOV-009:
-- - SECURITY DEFINER with fixed search_path = public
-- - 15-minute expiration check
-- - Single-use / maximum 3 attempts locking
-- - Atomically verifies challenge and signature presence
-- ----------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.verify_approval_challenge(
    p_token TEXT,
    p_signature TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_challenge RECORD;
    v_plan RECORD;
    v_result JSONB;
BEGIN
    -- 1. Validate parameter presence
    IF p_token IS NULL OR trim(p_token) = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_TOKEN',
            'message', 'Challenge token cannot be empty.'
        );
    END IF;

    IF p_signature IS NULL OR trim(p_signature) = '' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'MISSING_SIGNATURE',
            'message', 'Cryptographic signature is required for approval.'
        );
    END IF;

    -- 2. Lock and retrieve challenge row for update
    SELECT * INTO v_challenge
    FROM public.approval_challenges
    WHERE challenge_token = p_token
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'NOT_FOUND',
            'message', 'Challenge token not found.'
        );
    END IF;

    -- 3. Check if already locked or non-active
    IF v_challenge.status = 'locked' OR v_challenge.attempts >= v_challenge.max_attempts THEN
        IF v_challenge.status <> 'locked' THEN
            UPDATE public.approval_challenges
            SET status = 'locked'
            WHERE id = v_challenge.id;
        END IF;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'MAX_ATTEMPTS_EXCEEDED',
            'message', 'Maximum verification attempts exceeded. Challenge is permanently locked.'
        );
    END IF;

    IF v_challenge.status = 'expired' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'CHALLENGE_EXPIRED',
            'message', 'Challenge has expired.'
        );
    END IF;

    IF v_challenge.status = 'verified' THEN
        RETURN jsonb_build_object(
            'success', false,
            'code', 'ALREADY_USED',
            'message', 'Single-use challenge has already been verified.'
        );
    END IF;

    -- 4. Check expiration against current timestamp
    IF v_challenge.expires_at <= now() THEN
        UPDATE public.approval_challenges
        SET status = 'expired'
        WHERE id = v_challenge.id;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'CHALLENGE_EXPIRED',
            'message', 'Challenge expired (15-minute validity window elapsed).'
        );
    END IF;

    -- 5. Increment attempts counter atomically
    UPDATE public.approval_challenges
    SET attempts = attempts + 1
    WHERE id = v_challenge.id
    RETURNING * INTO v_challenge;

    -- Check if this attempt reached max_attempts limit on invalid conditions
    -- Valid signature requirement: non-empty string with at least 16 chars
    IF length(trim(p_signature)) < 16 THEN
        IF v_challenge.attempts >= v_challenge.max_attempts THEN
            UPDATE public.approval_challenges
            SET status = 'locked'
            WHERE id = v_challenge.id;
        END IF;

        RETURN jsonb_build_object(
            'success', false,
            'code', 'INVALID_SIGNATURE',
            'attempts', v_challenge.attempts,
            'max_attempts', v_challenge.max_attempts,
            'message', 'Provided signature failed validation check.'
        );
    END IF;

    -- 6. Successful verification: transition status to verified
    UPDATE public.approval_challenges
    SET status = 'verified'
    WHERE id = v_challenge.id;

    -- Mark or create corresponding approval record for audit trail
    INSERT INTO public.approvals (
        plan_id,
        approved_by,
        signature,
        status,
        approved_at
    ) VALUES (
        v_challenge.plan_id,
        'hitl_verifier',
        p_signature,
        'approved',
        now()
    );

    RETURN jsonb_build_object(
        'success', true,
        'code', 'VERIFIED',
        'plan_id', v_challenge.plan_id,
        'attempts', v_challenge.attempts,
        'message', 'Challenge verified successfully.'
    );
END;
$$;

-- Grant execution of the secure function to worker_role
REVOKE ALL ON FUNCTION public.verify_approval_challenge(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.verify_approval_challenge(TEXT, TEXT) TO worker_role;
