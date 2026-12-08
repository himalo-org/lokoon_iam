-- Auth event log + outbox. Every row is kept for the Admin REST events API (retention purge),
-- and delivered to webhooks; rows with `bus = true` are also published to RabbitMQ `iam.events`
-- with `payload` in the platform event-contract shape (packages/event-contracts).
CREATE TABLE auth_events (
    id              BIGSERIAL PRIMARY KEY,
    event_id        UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    realm           TEXT NOT NULL,
    type            TEXT NOT NULL,
    user_id         UUID,
    client_id       TEXT,
    ip              TEXT NOT NULL DEFAULT '',
    payload         JSONB NOT NULL DEFAULT '{}',
    bus             BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at    TIMESTAMPTZ,
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX auth_events_pending ON auth_events (next_attempt_at) WHERE delivered_at IS NULL;
CREATE INDEX auth_events_realm_time ON auth_events (realm, created_at DESC);
CREATE INDEX auth_events_user ON auth_events (user_id, created_at DESC);

-- The id other services know the user by (user-service keys profiles on global_user_id).
CREATE FUNCTION auth_global_user_id(uid UUID) RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT coalesce((SELECT attributes->'global_user_id'->>0 FROM users WHERE id = uid), uid::text)
$$;

CREATE FUNCTION auth_credential_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    r RECORD;
    realm_name TEXT;
    kind TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN r := OLD; ELSE r := NEW; END IF;
    realm_name := (SELECT realm FROM users WHERE id = r.user_id);
    IF realm_name IS NULL THEN RETURN NULL; END IF;  -- the user itself is being deleted
    kind := CASE r.type WHEN 'otp' THEN 'totp'
                        WHEN 'webauthn-passwordless' THEN 'webauthn'
                        WHEN 'recovery-authn-codes' THEN 'recovery_codes'
                        ELSE r.type END;
    INSERT INTO auth_events (realm, type, user_id, payload, bus)
    VALUES (realm_name, 'iam.credentials.changed', r.user_id,
            jsonb_build_object('user_id', auth_global_user_id(r.user_id), 'credential_type', kind,
                               'action', CASE TG_OP WHEN 'DELETE' THEN 'removed' ELSE 'added' END),
            TRUE);
    RETURN NULL;
END $$;
CREATE TRIGGER credentials_events AFTER INSERT OR DELETE ON credentials
    FOR EACH ROW EXECUTE FUNCTION auth_credential_event();

CREATE FUNCTION auth_password_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Real changes only: rehash-on-login keeps password_changed_at.
    IF NEW.password_hash IS NOT NULL AND NEW.password_changed_at IS DISTINCT FROM OLD.password_changed_at THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.credentials.changed', NEW.id,
                jsonb_build_object('user_id', auth_global_user_id(NEW.id), 'credential_type', 'password',
                                   'action', CASE WHEN OLD.password_hash IS NULL THEN 'added' ELSE 'rotated' END),
                TRUE);
    ELSIF NEW.password_hash IS NULL AND OLD.password_hash IS NOT NULL THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.credentials.changed', NEW.id,
                jsonb_build_object('user_id', auth_global_user_id(NEW.id), 'credential_type', 'password',
                                   'action', 'removed'),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_password_events AFTER UPDATE OF password_hash, password_changed_at ON users
    FOR EACH ROW EXECUTE FUNCTION auth_password_event();

CREATE FUNCTION auth_session_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revoked AND NOT OLD.revoked THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.session.revoked', NEW.user_id,
                jsonb_build_object('user_id', auth_global_user_id(NEW.user_id), 'session_id', NEW.id::text,
                                   'revoke_all', FALSE, 'reason', 'explicit_logout'),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER sessions_events AFTER UPDATE OF revoked ON sessions
    FOR EACH ROW EXECUTE FUNCTION auth_session_event();

CREATE FUNCTION auth_lockout_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.locked_until > now() AND (OLD.locked_until IS NULL OR OLD.locked_until <= now()) THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.security.alert', NEW.id,
                jsonb_build_object('alert_id', gen_random_uuid()::text, 'severity', 'medium',
                                   'category', 'brute_force', 'subject_id', auth_global_user_id(NEW.id),
                                   'details', jsonb_build_object('reason', 'account_locked',
                                                                 'locked_until', NEW.locked_until::text)),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_lockout_events AFTER UPDATE OF locked_until ON users
    FOR EACH ROW EXECUTE FUNCTION auth_lockout_event();
