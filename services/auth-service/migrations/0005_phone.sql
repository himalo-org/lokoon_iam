-- Phone numbers: verified by SMS code, then usable to sign in. One verified owner per number.
ALTER TABLE users ADD COLUMN phone_number TEXT, ADD COLUMN phone_verified BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX users_realm_verified_phone ON users (realm, phone_number) WHERE phone_verified;

-- One-time SMS codes (stored hashed). purpose: login | verify. user_id: who may use it.
CREATE TABLE phone_codes (
    id         BIGSERIAL PRIMARY KEY,
    realm      TEXT NOT NULL,
    phone      TEXT NOT NULL,
    purpose    TEXT NOT NULL,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    attempts   INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX phone_codes_lookup ON phone_codes (realm, phone, purpose, created_at DESC);

-- Messages sent per SMS provider and day, so free daily quotas are never exceeded (all replicas).
CREATE TABLE sms_usage (
    provider TEXT NOT NULL,
    day      DATE NOT NULL,
    sent     INT NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, day)
);

CREATE FUNCTION auth_user_phone_verified_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.service_account_client_id IS NULL AND NEW.phone_verified
       AND (NOT OLD.phone_verified OR NEW.phone_number IS DISTINCT FROM OLD.phone_number) THEN
        INSERT INTO auth_events (realm, type, user_id, payload, bus)
        VALUES (NEW.realm, 'iam.user.verified', NEW.id,
                jsonb_build_object('user_id', coalesce(NEW.attributes->'global_user_id'->>0, NEW.id::text),
                                   'verification_channel', 'phone', 'verification_level', 'phone'),
                TRUE);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_phone_verified_events AFTER UPDATE OF phone_verified, phone_number ON users
    FOR EACH ROW EXECUTE FUNCTION auth_user_phone_verified_event();
