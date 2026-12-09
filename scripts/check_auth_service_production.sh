#!/usr/bin/env bash
# Production-readiness check for the auth-service image, run against the local Compose Postgres:
#  1. ENVIRONMENT=production refuses to start on each dev placeholder.
#  2. A complete production config starts healthy under the K8s hardening (read-only FS,
#     UID 10001, all capabilities dropped, no-new-privileges) and serves an https issuer.
#  3. Without SMS providers, phone features stay off even where a realm turns them on.
# Uses a scratch DB + role (dropped at the end), never lokoon_auth.
# Usage: scripts/check_auth_service_production.sh [image]   (default: lokoon_iam-auth-service)
set -euo pipefail
IMAGE=${1:-lokoon_iam-auth-service}
NET=lokoon_iam_lokoon-iam-net
PGC=lokoon-iam-postgres
NAME=auth-prod-check
rnd() { openssl rand -hex 24; }
DBPW=$(rnd)
psql_su() { docker exec -i "$PGC" psql -v ON_ERROR_STOP=1 -q -U postgres "$@"; }

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  psql_su -c "DROP DATABASE IF EXISTS auth_prod_check" -c "DROP ROLE IF EXISTS auth_prod_check" >/dev/null || true
}
trap cleanup EXIT
cleanup
psql_su -c "CREATE ROLE auth_prod_check LOGIN PASSWORD '$DBPW'" -c "CREATE DATABASE auth_prod_check OWNER auth_prod_check"

PUB=https://auth.prod-check.lokoon.com
APP=https://app.prod-check.lokoon.com
GOOD=(
  -e ENVIRONMENT=production
  -e "DATABASE_URL=postgres://auth_prod_check:$DBPW@$PGC:5432/auth_prod_check"
  -e "AUTH_SECRET_KEY=$(rnd)"
  -e "AUTH_PUBLIC_URL=$PUB"
  -e SMTP_HOST=smtp.prod-check.lokoon.com -e SMTP_FROM_ADDRESS=no-reply@lokoon.com
)
for c in ACCOUNT_PORTAL ADMIN_WEB; do
  GOOD+=(-e "AUTH_LOKOON_${c}_ORIGINS=$APP")
done
for s in ADMIN_WEB IAM_MGMT_API USER_SERVICE; do
  GOOD+=(-e "AUTH_CLIENT_${s}_SECRET=$(rnd)")
done
HARDEN=(--read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --network "$NET")

fail=0
expect_refusal() { # $1 = expected log text, rest = env overrides
  local want=$1; shift
  local out
  out=$(docker run --rm "${HARDEN[@]}" "${GOOD[@]}" "$@" "$IMAGE" 2>&1) && { echo "FAIL started with: $*"; fail=1; return; }
  if grep -q "$want" <<<"$out"; then echo "ok   refused: $want"; else echo "FAIL wrong error for $*:"; tail -3 <<<"$out"; fail=1; fi
}
expect_refusal "AUTH_SECRET_KEY" -e AUTH_SECRET_KEY=dev_auth_secret_change_me
expect_refusal "must be https" -e AUTH_PUBLIC_URL=http://auth.prod-check.lokoon.com
expect_refusal "SMTP_HOST is required" -e SMTP_HOST=
expect_refusal "dev placeholders" -e SMTP_HOST=mailpit
expect_refusal "AUTH_PLATFORM_ADMIN_SECRET" -e AUTH_PLATFORM_ADMIN_SECRET=dev_platform_admin_secret_change_me
expect_refusal "not allowed in production" -e "AUTH_LOKOON_ADMIN_WEB_ORIGINS=http://localhost:3102"
expect_refusal "AUTH_CLIENT_USER_SERVICE_SECRET is required" -e AUTH_CLIENT_USER_SERVICE_SECRET=
expect_refusal "AUTH_CLIENT_ADMIN_WEB_SECRET is a dev placeholder" -e AUTH_CLIENT_ADMIN_WEB_SECRET=dev_admin_web_secret_change_me
expect_refusal "SOCIAL_GOOGLE_JWKS_URL is for tests only" -e SOCIAL_GOOGLE_CLIENT_IDS=x -e SOCIAL_GOOGLE_JWKS_URL=https://keys.example.org
expect_refusal "SOCIAL_GITHUB_CLIENT_SECRET is required" -e SOCIAL_GITHUB_CLIENT_ID=x
expect_refusal "SMS_GW_URL must be https" -e SMS_PROVIDERS=gw -e SMS_GW_TYPE=http -e SMS_GW_URL=http://sms.example.com/send

docker run -d --name "$NAME" "${HARDEN[@]}" "${GOOD[@]}" "$IMAGE" >/dev/null
for _ in $(seq 1 40); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null)" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || break
  sleep 1
done
if [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null)" = healthy ]; then
  echo "ok   hardened production container healthy"
  issuer=$(docker run --rm --network "$NET" curlimages/curl:8.11.1 -fs "http://$NAME:8005/realms/lokoon/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"')
  [ "$issuer" = "\"issuer\":\"$PUB/realms/lokoon\"" ] && echo "ok   $issuer" || { echo "FAIL issuer: $issuer"; fail=1; }
  dev=$(psql_su -d auth_prod_check -tAc "SELECT count(*) FROM clients WHERE web_origins::text LIKE '%localhost%'")
  [ "$dev" = 0 ] && echo "ok   no localhost client origins seeded" || { echo "FAIL $dev clients with localhost origins"; fail=1; }
  redir=$(psql_su -d auth_prod_check -tAc "SELECT count(*) FROM information_schema.columns WHERE table_name = 'clients' AND column_name IN ('redirect_uris', 'post_logout_uris')")
  [ "$redir" = 0 ] && echo "ok   no client can hold redirect or logout URLs" || { echo "FAIL clients still have redirect columns"; fail=1; }
  pa=$(psql_su -d auth_prod_check -tAc "SELECT enabled FROM clients WHERE realm='master' AND client_id='lokoon-platform-admin'")
  [ "$pa" != t ] && echo "ok   platform-admin client disabled (got '${pa:-absent}')" || { echo "FAIL platform-admin enabled"; fail=1; }
  psql_su -d auth_prod_check -c "UPDATE realms SET phone_login = TRUE, phone_registration = TRUE, sms_mfa = TRUE" >/dev/null
  curl_in() { docker run --rm --network "$NET" curlimages/curl:8.11.1 -s "$@"; }
  opts=$(curl_in "http://$NAME:8005/realms/lokoon/login-actions/sign-in-options")
  grep -q '"phoneLogin":false' <<<"$opts" && grep -q '"smsSecondFactor":false' <<<"$opts"     && echo "ok   no SMS providers: phone features report off" || { echo "FAIL sign-in options: $opts"; fail=1; }
  code=$(curl_in -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{"phone":"+15550001111"}'     "http://$NAME:8005/realms/lokoon/login-actions/phone-code")
  [ "$code" = 403 ] && echo "ok   no SMS providers: phone code refused (403)" || { echo "FAIL phone code: $code"; fail=1; }
else
  echo "FAIL production container not healthy:"; docker logs "$NAME" 2>&1 | tail -15; fail=1
fi
exit $fail
