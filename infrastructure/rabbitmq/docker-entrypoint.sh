#!/bin/sh
set -eu

TEMPLATE="/etc/rabbitmq/definitions.template.json"
TARGET="/tmp/rabbitmq-definitions.json"

RMQ_USER="${RABBITMQ_DEFAULT_USER:-lokoon_mq}"
RMQ_PASS="${RABBITMQ_DEFAULT_PASS:-dev_rabbitmq_pass_change_me}"
RMQ_VHOST="${RABBITMQ_DEFAULT_VHOST:-/lokoon}"

# Compute RabbitMQ salted SHA-256 password hash via rabbitmqctl
PASS_HASH="$(rabbitmqctl hash_password "${RMQ_PASS}" | tail -n 1 | tr -d '\r\n')"

# Inject users and permissions into definitions JSON cleanly
USER_BLOCK=$(cat <<EOF
  "users": [
    {
      "name": "${RMQ_USER}",
      "password_hash": "${PASS_HASH}",
      "hashing_algorithm": "rabbit_password_hashing_sha256",
      "tags": ["administrator"]
    }
  ],
  "permissions": [
    {
      "user": "${RMQ_USER}",
      "vhost": "${RMQ_VHOST}",
      "configure": ".*",
      "write": ".*",
      "read": ".*"
    },
    {
      "user": "${RMQ_USER}",
      "vhost": "/",
      "configure": ".*",
      "write": ".*",
      "read": ".*"
    }
  ],
EOF
)

awk -v blk="$USER_BLOCK" '
  NR == 1 { print; print blk; next }
  { print }
' "$TEMPLATE" > "$TARGET"

chown rabbitmq:rabbitmq "$TARGET"
chmod 0600 "$TARGET"
echo "Rendered RabbitMQ definitions with user '${RMQ_USER}' on vhost '${RMQ_VHOST}'."

exec /usr/local/bin/docker-entrypoint.sh "$@"
