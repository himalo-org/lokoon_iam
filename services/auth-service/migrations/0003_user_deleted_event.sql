-- Announce user deletion (Admin API, realm deletion, any path) on the bus as iam.user.deleted,
-- so user-service and notification-service (push tokens) drop the user too.
-- AFTER DELETE: the row is gone, so the global id comes from OLD, not auth_global_user_id().
CREATE FUNCTION auth_user_deleted_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.service_account_client_id IS NULL THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (OLD.realm, 'iam.user.deleted', OLD.id,
                jsonb_build_object('user_id', coalesce(OLD.attributes->'global_user_id'->>0, OLD.id::text),
                                   'deletion_mode', 'hard_delete', 'requested_by', 'auth-service'),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_deleted_events AFTER DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION auth_user_deleted_event();
