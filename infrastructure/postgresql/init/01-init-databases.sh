#!/bin/sh
set -eu

# Provision dedicated least-privilege roles and isolated databases for Lokoon IAM.
# Executed once by postgres:16-alpine entrypoint during first cluster initialization.

# Production (REQUIRE_DB_SECRETS=true): refuse to fall back to the dev passwords below.
if [ "${REQUIRE_DB_SECRETS:-false}" = "true" ]; then
  for v in AUTH_DB_PASSWORD IAM_DB_PASSWORD USER_DB_PASSWORD AUDIT_DB_PASSWORD NOTIF_DB_PASSWORD; do
    eval "val=\${$v:-}"
    case "$val" in ""|dev_*|*change_me*) echo "FATAL: $v is missing or a dev placeholder" >&2; exit 1 ;; esac
  done
fi

create_isolated_db() {
  db_name="$1"
  db_user="$2"
  db_pass="$3"
  enable_extensions="${4:-true}"

  echo "Provisioning database '${db_name}' with least-privilege role '${db_user}'..."

  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname postgres <<-EOSQL
    DO \$\$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${db_user}') THEN
        CREATE ROLE ${db_user} WITH
          LOGIN
          NOSUPERUSER
          NOCREATEDB
          NOCREATEROLE
          NOINHERIT
          NOREPLICATION
          CONNECTION LIMIT 50
          PASSWORD '${db_pass}';
      END IF;
    END
    \$\$;

    SELECT 'CREATE DATABASE ${db_name} OWNER ${db_user} ENCODING ''UTF8'' LC_COLLATE ''C'' LC_CTYPE ''C'' TEMPLATE template0'
    WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '${db_name}')\gexec

    REVOKE ALL ON DATABASE ${db_name} FROM PUBLIC;
    GRANT CONNECT, TEMP ON DATABASE ${db_name} TO ${db_user};
EOSQL

  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${db_name}" <<-EOSQL
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    GRANT USAGE, CREATE ON SCHEMA public TO ${db_user};
    ALTER DEFAULT PRIVILEGES FOR ROLE ${db_user} IN SCHEMA public
      GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${db_user};
    ALTER DEFAULT PRIVILEGES FOR ROLE ${db_user} IN SCHEMA public
      GRANT USAGE, SELECT ON SEQUENCES TO ${db_user};
EOSQL

  if [ "${enable_extensions}" = "true" ]; then
    psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${db_name}" <<-EOSQL
      CREATE EXTENSION IF NOT EXISTS pgcrypto;
      CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
      CREATE EXTENSION IF NOT EXISTS citext;
EOSQL
  fi
}

create_isolated_db "${IAM_DB_NAME:-lokoon_iam}" "${IAM_DB_USER:-lokoon_iam_user}" "${IAM_DB_PASSWORD:-dev_iam_db_pass_change_me}" "true"
create_isolated_db "${USER_DB_NAME:-lokoon_user_service}" "${USER_DB_USER:-lokoon_user_service_user}" "${USER_DB_PASSWORD:-dev_user_db_pass_change_me}" "true"
create_isolated_db "${AUDIT_DB_NAME:-lokoon_audit}" "${AUDIT_DB_USER:-lokoon_audit_user}" "${AUDIT_DB_PASSWORD:-dev_audit_db_pass_change_me}" "true"
create_isolated_db "${AUTH_DB_NAME:-lokoon_auth}" "${AUTH_DB_USER:-lokoon_auth_user}" "${AUTH_DB_PASSWORD:-dev_auth_db_pass_change_me}" "false"
create_isolated_db "${NOTIF_DB_NAME:-lokoon_notifications}" "${NOTIF_DB_USER:-lokoon_notifications_user}" "${NOTIF_DB_PASSWORD:-dev_notif_db_pass_change_me}" "true"

echo "PostgreSQL database and role provisioning complete."
