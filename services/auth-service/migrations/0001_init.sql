-- Lokoon auth-service schema. Everything user-facing is scoped by realm.

CREATE TABLE realms (
    name                  TEXT PRIMARY KEY,
    display_name          TEXT NOT NULL DEFAULT '',
    enabled               BOOLEAN NOT NULL DEFAULT TRUE,
    registration_allowed  BOOLEAN NOT NULL DEFAULT TRUE,
    verify_email          BOOLEAN NOT NULL DEFAULT TRUE,
    reset_password_allowed BOOLEAN NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id                        UUID PRIMARY KEY,          -- = sub (kept from Keycloak on import)
    realm                     TEXT NOT NULL REFERENCES realms(name) ON DELETE CASCADE,
    username                  TEXT NOT NULL,
    email                     TEXT,
    email_verified            BOOLEAN NOT NULL DEFAULT FALSE,
    first_name                TEXT NOT NULL DEFAULT '',
    last_name                 TEXT NOT NULL DEFAULT '',
    password_hash             TEXT,                      -- PHC string (argon2 / pbkdf2-sha*)
    password_changed_at       TIMESTAMPTZ,
    enabled                   BOOLEAN NOT NULL DEFAULT TRUE,
    -- Keycloak-style multi-valued attributes: {"global_user_id": ["..."], ...}
    attributes                JSONB NOT NULL DEFAULT '{}',
    required_actions          TEXT[] NOT NULL DEFAULT '{}',
    service_account_client_id TEXT,
    failed_logins             INT NOT NULL DEFAULT 0,
    locked_until              TIMESTAMPTZ,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_realm_username ON users (realm, lower(username));
CREATE UNIQUE INDEX users_realm_email ON users (realm, lower(email));
CREATE UNIQUE INDEX users_realm_sa ON users (realm, service_account_client_id);

CREATE TABLE password_history (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX password_history_user ON password_history (user_id, created_at DESC);

-- Second factors: type = otp | recovery-codes | webauthn
CREATE TABLE credentials (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type            TEXT NOT NULL,
    user_label      TEXT NOT NULL DEFAULT '',
    secret_data     TEXT NOT NULL DEFAULT '',   -- AES-GCM encrypted (otp secret / recovery hashes / passkey)
    credential_data JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX credentials_user ON credentials (user_id, type);

CREATE TABLE federated_identities (
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    realm            TEXT NOT NULL,
    provider         TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    provider_username TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, provider),
    UNIQUE (realm, provider, provider_user_id)
);

CREATE TABLE clients (
    id               UUID PRIMARY KEY,           -- Keycloak-style internal id
    realm            TEXT NOT NULL REFERENCES realms(name) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    name             TEXT NOT NULL DEFAULT '',
    description      TEXT NOT NULL DEFAULT '',
    secret_hash      TEXT,                        -- sha256 hex; secrets are high-entropy
    public           BOOLEAN NOT NULL DEFAULT FALSE,
    standard_flow    BOOLEAN NOT NULL DEFAULT FALSE,
    service_accounts BOOLEAN NOT NULL DEFAULT FALSE,
    redirect_uris    TEXT[] NOT NULL DEFAULT '{}',
    web_origins      TEXT[] NOT NULL DEFAULT '{}',
    post_logout_uris TEXT[] NOT NULL DEFAULT '{}',
    default_scopes   TEXT[] NOT NULL DEFAULT '{}',
    optional_scopes  TEXT[] NOT NULL DEFAULT '{}',
    attributes       JSONB NOT NULL DEFAULT '{}',
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    managed          BOOLEAN NOT NULL DEFAULT FALSE, -- defined in code; re-seeded on start
    UNIQUE (realm, client_id)
);

CREATE TABLE roles (
    id          UUID PRIMARY KEY,
    realm       TEXT NOT NULL REFERENCES realms(name) ON DELETE CASCADE,
    client_id   TEXT,                 -- NULL = realm role
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    UNIQUE NULLS NOT DISTINCT (realm, client_id, name)
);

CREATE TABLE user_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE sessions (
    id          UUID PRIMARY KEY,     -- = sid claim
    realm       TEXT NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    amr         TEXT[] NOT NULL DEFAULT '{}',
    auth_time   TIMESTAMPTZ NOT NULL DEFAULT now(),
    mfa_time    TIMESTAMPTZ,
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    clients     TEXT[] NOT NULL DEFAULT '{}',
    revoked     BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE auth_codes (
    code_hash      TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id     UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    nonce          TEXT,
    code_challenge TEXT,
    scope          TEXT NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    used           BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id  UUID NOT NULL,
    client_id  TEXT NOT NULL,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    scope      TEXT NOT NULL,
    nonce      TEXT,
    offline    BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    revoked    BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_session ON refresh_tokens (session_id);
CREATE INDEX refresh_tokens_user_client ON refresh_tokens (user_id, client_id);

-- Single-use email links (verify email, reset password, magic link, admin actions).
CREATE TABLE used_action_tokens (
    jti        TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE signing_keys (
    kid             TEXT PRIMARY KEY,
    private_pem_enc TEXT NOT NULL,    -- AES-256-GCM, key = sha256(AUTH_SECRET_KEY)
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Upstream identity providers (social login / brokering). Secrets AES-GCM encrypted.
CREATE TABLE identity_providers (
    realm             TEXT NOT NULL REFERENCES realms(name) ON DELETE CASCADE,
    alias             TEXT NOT NULL,
    provider_id       TEXT NOT NULL,          -- oidc | google | microsoft | apple | github
    display_name      TEXT NOT NULL DEFAULT '',
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    client_id         TEXT NOT NULL,
    client_secret_enc TEXT NOT NULL,
    issuer            TEXT NOT NULL DEFAULT '',
    authorization_url TEXT NOT NULL,
    token_url         TEXT NOT NULL,
    userinfo_url      TEXT NOT NULL DEFAULT '',
    scopes            TEXT NOT NULL DEFAULT 'openid email profile',
    managed           BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (realm, alias)
);
