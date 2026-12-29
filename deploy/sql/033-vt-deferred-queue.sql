-- Durable async rate-paced VirusTotal deferred lookup queue and late-hit escalation (v2026.12.24 PR 3).
--
-- Keeps Round-1 intake nonblocking while allowing up to 10 total live domain-only
-- VirusTotal lookups per delivery at a shared paced rate (<=1 req/16s, reserving
-- >=1 of 4 rolling-minute slots for foreground intake). Late malicious hits record
-- a durable delivery-keyed escalation drained by the single-writer mailbox daemon
-- independently of Stage-2 investigator state.

ALTER TABLE dokimasia.vt_quota_state
    ADD COLUMN IF NOT EXISTS last_paced_at double precision NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS dokimasia.vt_delivery_budget (
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL CHECK (uidvalidity >= 0),
    uid bigint NOT NULL CHECK (uid >= 0),
    live_requests integer NOT NULL DEFAULT 0 CHECK (live_requests >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (mailbox, uidvalidity, uid)
);

CREATE TABLE IF NOT EXISTS dokimasia.vt_deferred_lookup (
    lookup_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL CHECK (uidvalidity >= 0),
    uid bigint NOT NULL CHECK (uid >= 0),
    message_id text NOT NULL DEFAULT '',
    delivery_sha256 text NOT NULL DEFAULT '',
    host text NOT NULL CHECK (host <> ''),
    priority smallint NOT NULL DEFAULT 3 CHECK (priority >= 0 AND priority <= 9),
    cand_order integer NOT NULL DEFAULT 0 CHECK (cand_order >= 0),
    status text NOT NULL DEFAULT 'queued'
        CHECK (status = ANY (ARRAY['queued'::text, 'running'::text, 'done'::text, 'skipped'::text, 'failed'::text])),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    claim_token text,
    lease_until timestamptz,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
    result_status text NOT NULL DEFAULT '',
    malicious integer NOT NULL DEFAULT 0 CHECK (malicious >= 0),
    suspicious integer NOT NULL DEFAULT 0 CHECK (suspicious >= 0),
    total integer NOT NULL DEFAULT 0 CHECK (total >= 0),
    error_detail text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    CONSTRAINT vt_deferred_lookup_unique_delivery_host UNIQUE (mailbox, uidvalidity, uid, host)
);

CREATE INDEX IF NOT EXISTS vt_deferred_lookup_runnable_idx
    ON dokimasia.vt_deferred_lookup (mailbox, priority, next_attempt_at, cand_order, lookup_id)
    WHERE (status = ANY (ARRAY['queued'::text, 'running'::text]));

CREATE INDEX IF NOT EXISTS vt_deferred_lookup_delivery_pending_idx
    ON dokimasia.vt_deferred_lookup (mailbox, uidvalidity, uid)
    WHERE (status = ANY (ARRAY['queued'::text, 'running'::text]));

CREATE TABLE IF NOT EXISTS dokimasia.vt_late_escalation (
    escalation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL CHECK (uidvalidity >= 0),
    uid bigint NOT NULL CHECK (uid >= 0),
    message_id text NOT NULL DEFAULT '',
    delivery_sha256 text NOT NULL DEFAULT '',
    host text NOT NULL CHECK (host <> ''),
    malicious integer NOT NULL DEFAULT 0 CHECK (malicious >= 0),
    suspicious integer NOT NULL DEFAULT 0 CHECK (suspicious >= 0),
    total integer NOT NULL DEFAULT 0 CHECK (total >= 0),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    effect_key text NOT NULL CHECK (effect_key <> ''),
    target_level smallint NOT NULL DEFAULT 2 CHECK (target_level >= 1 AND target_level <= 3),
    target_action text NOT NULL DEFAULT 'flag_only'
        CHECK (target_action = ANY (ARRAY['flag_only'::text, 'move_review'::text])),
    target_colour text NOT NULL DEFAULT 'orange'
        CHECK (target_colour = ANY (ARRAY['red'::text, 'orange'::text, 'yellow'::text])),
    status text NOT NULL DEFAULT 'queued'
        CHECK (status = ANY (ARRAY['queued'::text, 'applied'::text, 'skipped'::text, 'uncertain'::text])),
    detail text NOT NULL DEFAULT '',
    stage2_recheck_requested boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    applied_at timestamptz,
    CONSTRAINT vt_late_escalation_unique_effect UNIQUE (mailbox, effect_key)
);

CREATE INDEX IF NOT EXISTS vt_late_escalation_queued_idx
    ON dokimasia.vt_late_escalation (mailbox, escalation_id)
    WHERE (status = 'queued'::text);

CREATE INDEX IF NOT EXISTS vt_late_escalation_delivery_idx
    ON dokimasia.vt_late_escalation (mailbox, uidvalidity, uid);

ALTER TABLE dokimasia.vt_delivery_budget ENABLE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.vt_delivery_budget NO FORCE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.vt_deferred_lookup ENABLE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.vt_deferred_lookup NO FORCE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.vt_late_escalation ENABLE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.vt_late_escalation NO FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE dokimasia.vt_delivery_budget FROM PUBLIC;
REVOKE ALL ON TABLE dokimasia.vt_deferred_lookup FROM PUBLIC;
REVOKE ALL ON TABLE dokimasia.vt_late_escalation FROM PUBLIC;

DO $$
DECLARE
    v_sys_roles text;
    v_worker_roles text;
    v_tbl text;
BEGIN
    SELECT string_agg(quote_ident(rolname), ', ')
    INTO v_sys_roles
    FROM pg_roles
    WHERE rolname = ANY(ARRAY[
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_cards',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ]);

    SELECT string_agg(quote_ident(rolname), ', ')
    INTO v_worker_roles
    FROM pg_roles
    WHERE rolname = ANY(ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base'
    ]);

    FOREACH v_tbl IN ARRAY ARRAY[
        'vt_delivery_budget',
        'vt_deferred_lookup',
        'vt_late_escalation'
    ]
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS rls_system_roles ON dokimasia.%I', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS rls_backup_read ON dokimasia.%I', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS rls_worker_mailbox ON dokimasia.%I', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS rls_worker_mailbox_restrictive ON dokimasia.%I', v_tbl);

        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            EXECUTE format(
                'CREATE POLICY rls_system_roles ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s USING (true) WITH CHECK (true)',
                v_tbl, v_sys_roles
            );
        END IF;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_backup') THEN
            EXECUTE format(
                'CREATE POLICY rls_backup_read ON dokimasia.%I AS PERMISSIVE FOR SELECT TO dokimasia_backup USING (true)',
                v_tbl
            );
            EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO dokimasia_backup', v_tbl);
        END IF;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
            EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO dokimasia_ops', v_tbl);
        END IF;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_monitor') THEN
            EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO dokimasia_monitor', v_tbl);
        END IF;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
            EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO dokimasia_cards', v_tbl);
        END IF;

        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            EXECUTE format(
                'CREATE POLICY rls_worker_mailbox ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s '
                || 'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
                || 'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))',
                v_tbl, v_worker_roles
            );
            EXECUTE format(
                'CREATE POLICY rls_worker_mailbox_restrictive ON dokimasia.%I AS RESTRICTIVE FOR ALL TO %s '
                || 'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
                || 'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))',
                v_tbl, v_worker_roles
            );
            EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.%I TO %s', v_tbl, v_worker_roles);
        END IF;
    END LOOP;

    IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
        EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE dokimasia.vt_deferred_lookup_lookup_id_seq TO ' || v_worker_roles;
        EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE dokimasia.vt_late_escalation_escalation_id_seq TO ' || v_worker_roles;
    END IF;
END $$;
