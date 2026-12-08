-- Announce the rest of the user lifecycle on the bus (payloads match lokoon_events contracts), so
-- user-service, notification-service and the Places/Events sync queues see sign-ups, verification,
-- and disable/enable done in auth-service (self-registration, social login, Admin API).
-- Service-account users are internal and never announced.

CREATE FUNCTION auth_user_created_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.service_account_client_id IS NULL THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.user.created', NEW.id,
                jsonb_build_object('user_id', coalesce(NEW.attributes->'global_user_id'->>0, NEW.id::text),
                                   'idp_id', NEW.id::text, 'username', NEW.username,
                                   'email_verified', NEW.email_verified,
                                   'status', CASE WHEN NOT NEW.enabled THEN 'suspended'
                                                  WHEN NEW.email_verified THEN 'active'
                                                  ELSE 'pending_verification' END),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_created_events AFTER INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION auth_user_created_event();

CREATE FUNCTION auth_user_status_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    gid TEXT := coalesce(NEW.attributes->'global_user_id'->>0, NEW.id::text);
BEGIN
    IF NEW.service_account_client_id IS NOT NULL THEN
        RETURN NULL;
    END IF;
    IF NEW.enabled IS DISTINCT FROM OLD.enabled THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm,
                CASE WHEN NEW.enabled THEN 'iam.user.reactivated' ELSE 'iam.user.suspended' END,
                NEW.id,
                CASE WHEN NEW.enabled
                     THEN jsonb_build_object('user_id', gid, 'reactivated_by', 'auth-service')
                     ELSE jsonb_build_object('user_id', gid, 'reason_code', 'disabled',
                                             'suspended_by', 'auth-service') END,
                TRUE);
    END IF;
    IF NEW.email_verified AND NOT OLD.email_verified THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.user.verified', NEW.id,
                jsonb_build_object('user_id', gid, 'verification_channel', 'email',
                                   'verification_level', 'email'),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_status_events AFTER UPDATE OF enabled, email_verified ON users
    FOR EACH ROW EXECUTE FUNCTION auth_user_status_event();
