#!/bin/bash
set -euo pipefail

TEMPLATE_FILE="/opt/keycloak/templates/lokoon-realm.json.template"
IMPORT_DIR="/opt/keycloak/data/import"
TARGET_FILE="${IMPORT_DIR}/lokoon-realm.json"

# Production (REQUIRE_REALM_SECRETS=true): never import the realm with dev client secrets.
if [[ "${REQUIRE_REALM_SECRETS:-false}" == "true" ]]; then
  for v in KC_CLIENT_ADMIN_WEB_SECRET KC_CLIENT_PLACES_API_SECRET KC_CLIENT_EVENTS_API_SECRET            KC_CLIENT_USER_SERVICE_SECRET KC_CLIENT_IAM_MGMT_API_SECRET SMTP_HOST SMTP_FROM_ADDRESS; do
    val="${!v:-}"
    if [[ -z "${val}" || "${val}" == dev_* || "${val}" == *change_me* || "${val}" == mailpit || "${val}" == *example.com* ]]; then
      echo "FATAL: ${v} is missing or a dev placeholder" >&2
      exit 1
    fi
  done
  # Client URLs must be set explicitly and must not allow localhost in production.
  for v in KC_LOKOON_PLACES_WEB_REDIRECT_URIS KC_LOKOON_PLACES_WEB_WEB_ORIGINS KC_LOKOON_PLACES_WEB_POST_LOGOUT_URIS KC_LOKOON_EVENTS_WEB_REDIRECT_URIS KC_LOKOON_EVENTS_WEB_WEB_ORIGINS KC_LOKOON_EVENTS_WEB_POST_LOGOUT_URIS KC_LOKOON_MOBILE_REDIRECT_URIS KC_LOKOON_MOBILE_WEB_ORIGINS KC_LOKOON_MOBILE_POST_LOGOUT_URIS KC_LOKOON_ADMIN_WEB_REDIRECT_URIS KC_LOKOON_ADMIN_WEB_WEB_ORIGINS KC_LOKOON_ADMIN_WEB_POST_LOGOUT_URIS KC_LOKOON_ACCOUNT_PORTAL_REDIRECT_URIS KC_LOKOON_ACCOUNT_PORTAL_WEB_ORIGINS KC_LOKOON_ACCOUNT_PORTAL_POST_LOGOUT_URIS; do
    val="${!v:-}"
    if [[ -z "${val}" || "${val}" == *localhost* || "${val}" == *.lokoon.local* || "${val}" == *example.com* ]]; then
      echo "FATAL: ${v} is missing or points at localhost/.local/example.com" >&2
      exit 1
    fi
  done
fi

if [[ -f "${TEMPLATE_FILE}" ]]; then
  mkdir -p "${IMPORT_DIR}"
  content="$(<"${TEMPLATE_FILE}")"

  replace_var() {
    local var_name="$1"
    local default_val="$2"
    local val="${!var_name:-$default_val}"
    # Quoted replacement: bash >= 5.2 would otherwise expand '&' in values to the matched text.
    content="${content//\$\{${var_name}\}/"${val}"}"
  }

  replace_var "KC_CLIENT_ADMIN_WEB_SECRET" "dev_admin_web_secret_change_me"
  replace_var "KC_CLIENT_PLACES_API_SECRET" "dev_places_api_secret_change_me"
  replace_var "KC_CLIENT_EVENTS_API_SECRET" "dev_events_api_secret_change_me"
  replace_var "KC_CLIENT_USER_SERVICE_SECRET" "dev_user_service_secret_change_me"
  replace_var "KC_CLIENT_IAM_MGMT_API_SECRET" "dev_iam_mgmt_api_secret_change_me"

  # Credentials may contain any character: escape them for the JSON string they land in.
  replace_json_str() {
    local val="${!1:-}"
    val="${val//\\/\\\\}"
    val="${val//\"/\\\"}"
    content="${content//\$\{${1}\}/"${val}"}"
  }
  replace_var "SMTP_HOST" ""
  replace_var "SMTP_PORT" "587"
  replace_var "SMTP_FROM_ADDRESS" ""
  replace_var "SMTP_FROM_NAME" "Lokoon Identity"
  replace_var "SMTP_START_TLS" "true"
  replace_var "SMTP_USE_TLS" "false"
  if [[ -n "${SMTP_USERNAME:-}" ]]; then SMTP_AUTH=true; else SMTP_AUTH=false; fi
  replace_var "SMTP_AUTH" "false"
  replace_json_str "SMTP_USERNAME"
  replace_json_str "SMTP_PASSWORD"

  replace_var "IDP_GOOGLE_ENABLED" "false"
  replace_var "IDP_GOOGLE_CLIENT_ID" "replace-with-google-client-id"
  replace_var "IDP_GOOGLE_CLIENT_SECRET" "replace-with-google-client-secret"

  replace_var "IDP_MICROSOFT_ENABLED" "false"
  replace_var "IDP_MICROSOFT_CLIENT_ID" "replace-with-microsoft-client-id"
  replace_var "IDP_MICROSOFT_CLIENT_SECRET" "replace-with-microsoft-client-secret"

  replace_var "IDP_APPLE_ENABLED" "false"
  replace_var "IDP_APPLE_CLIENT_ID" "replace-with-apple-client-id"
  replace_var "IDP_APPLE_CLIENT_SECRET" "replace-with-apple-client-secret"

  replace_var "IDP_GITHUB_ENABLED" "false"
  replace_var "IDP_GITHUB_CLIENT_ID" "replace-with-github-client-id"
  replace_var "IDP_GITHUB_CLIENT_SECRET" "replace-with-github-client-secret"

  # Per-environment client URLs (JSON arrays / '##'-joined logout URIs). Defaults are local dev only.
  replace_var "KC_LOKOON_PLACES_WEB_REDIRECT_URIS" '["http://localhost:3000/auth/callback", "http://localhost:3000/api/auth/callback/keycloak", "http://localhost:8080/places/auth/callback", "https://places.lokoon.local/auth/callback"]'
  replace_var "KC_LOKOON_PLACES_WEB_WEB_ORIGINS" '["http://localhost:3000", "http://localhost:8080", "https://places.lokoon.local"]'
  replace_var "KC_LOKOON_PLACES_WEB_POST_LOGOUT_URIS" 'http://localhost:3000/*##http://localhost:8080/*##https://places.lokoon.local/*'
  replace_var "KC_LOKOON_EVENTS_WEB_REDIRECT_URIS" '["http://localhost:3103/auth/callback", "http://localhost:8080/events/auth/callback", "https://events.lokoon.local/auth/callback"]'
  replace_var "KC_LOKOON_EVENTS_WEB_WEB_ORIGINS" '["http://localhost:3103", "http://localhost:8080", "https://events.lokoon.local"]'
  replace_var "KC_LOKOON_EVENTS_WEB_POST_LOGOUT_URIS" 'http://localhost:3103/*##http://localhost:8080/*##https://events.lokoon.local/*'
  replace_var "KC_LOKOON_MOBILE_REDIRECT_URIS" '["lokoon://auth/callback", "http://localhost:8081/auth/callback", "http://localhost:19006/auth/callback"]'
  replace_var "KC_LOKOON_MOBILE_WEB_ORIGINS" '["http://localhost:8081", "http://localhost:19006"]'
  replace_var "KC_LOKOON_MOBILE_POST_LOGOUT_URIS" 'lokoon://auth/logout##http://localhost:8081/*'
  replace_var "KC_LOKOON_ADMIN_WEB_REDIRECT_URIS" '["http://localhost:3102/auth/callback", "http://localhost:3102/api/auth/callback", "http://localhost:8080/admin/auth/callback", "https://admin.lokoon.local/auth/callback"]'
  replace_var "KC_LOKOON_ADMIN_WEB_WEB_ORIGINS" '["http://localhost:3102", "http://localhost:8080", "https://admin.lokoon.local"]'
  replace_var "KC_LOKOON_ADMIN_WEB_POST_LOGOUT_URIS" 'http://localhost:3102/*##http://localhost:8080/*##https://admin.lokoon.local/*'
  replace_var "KC_LOKOON_ACCOUNT_PORTAL_REDIRECT_URIS" '["http://localhost:3101/auth/callback", "http://localhost:8080/account/auth/callback", "https://account.lokoon.local/auth/callback"]'
  replace_var "KC_LOKOON_ACCOUNT_PORTAL_WEB_ORIGINS" '["http://localhost:3101", "http://localhost:8080", "https://account.lokoon.local"]'
  replace_var "KC_LOKOON_ACCOUNT_PORTAL_POST_LOGOUT_URIS" 'http://localhost:3101/*##http://localhost:8080/*##https://account.lokoon.local/*'

  printf '%s\n' "${content}" > "${TARGET_FILE}"
  echo "Rendered Keycloak realm import to ${TARGET_FILE}"
fi

exec /opt/keycloak/bin/kc.sh "$@"
