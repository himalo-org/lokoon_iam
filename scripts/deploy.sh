#!/usr/bin/env bash
# Deploy Lokoon IAM on a Docker Compose server (lokoon1): the one command to run there.
#   1. Refuses to start if .env isn't production or still has a dev placeholder.
#   2. Pulls, builds every service (the apps profile too), backs up the databases.
#   3. Runs each service's database migrations, starts everything, waits until healthy.
# Usage, from the repo on the server: scripts/deploy.sh   (--no-pull to deploy the checkout as is)
set -euo pipefail
cd "$(dirname "$0")/.."
dc() { docker compose --profile apps "$@"; }
say() { printf '\n== %s\n' "$*"; }

[ -f .env ] || { echo "No .env here: copy .env.example to .env and set production values."; exit 1; }

if [ "${1:-}" != "--no-pull" ]; then
  say "Pull"
  git pull --ff-only
fi

say "Check settings"
config=$(dc config)
grep -qE '^ +ENVIRONMENT: "?production' <<<"$config" \
  || { echo "ENVIRONMENT isn't production in .env: refusing to deploy."; exit 1; }
# Every dev default in docker-compose.yml contains one of these markers; production refuses them.
bad=$(grep -oiE '[a-z0-9_.:/@-]*(change_me|change-me|changeme|change-in-production)[a-z0-9_.-]*' <<<"$config" | sort -u || true)
if [ -n "$bad" ]; then
  echo "These dev placeholders are still in use; set real values in .env (openssl rand -hex 32):"
  sed 's/^/  /' <<<"$bad"
  exit 1
fi
echo "ok"

say "Build"
dc build

say "Back up the databases"
dc up -d --wait postgres
python3 scripts/backup_restore.py backup --out-dir backups >/dev/null
echo "ok: $(ls -t backups/manifest-*.json | head -1)"

say "Migrate"
# auth-service migrates itself on start; the Python services don't.
for s in iam-management-api user-service audit-service notification-service; do
  echo "-- $s"
  dc run --rm --no-deps -T "$s" .venv/bin/alembic upgrade head
done

say "Start"
if ! dc up -d --wait --wait-timeout 240; then
  echo "Not everything became healthy:"
  dc ps -a --format 'table {{.Name}}\t{{.Status}}'
  for c in $(dc ps -a --format '{{.Name}} {{.Status}}' | grep -E 'Restarting|Exited|unhealthy' | cut -d' ' -f1); do
    printf '\n-- %s (last 20 log lines)\n' "$c"; docker logs --tail 20 "$c" 2>&1
  done
  exit 1
fi
dc ps --format 'table {{.Name}}\t{{.Status}}'
echo
echo "Deployed $(git log --oneline -1)"
