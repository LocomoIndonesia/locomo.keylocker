#!/usr/bin/env bash
# Smart Launcher for locomo.keylocker:
# - Generates a local .env (chmod 600) with a strong random DB password on first run.
# - Auto-detects existing locomo-pgvector-db container (shared isolated DB mode).
# - Falls back to standalone locomo-keylocker-db container if locomo-pgvector-db is absent.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="$ROOT_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
  echo "[KeyLocker] Creating local .env (chmod 600) with cryptographically random DB password..."
  GEN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  umask 077
  sed "s|^KEYLOCKER_DB_PASSWORD=$|KEYLOCKER_DB_PASSWORD=${GEN_PASS}|" "$ROOT_DIR/.env.example" > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
fi

# Load .env safely
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

if [ -z "${KEYLOCKER_DB_PASSWORD:-}" ]; then
  echo "ERROR: KEYLOCKER_DB_PASSWORD is empty in .env" >&2
  exit 1
fi

SHARED_DB_RUNNING="$(docker ps --filter 'name=^locomo-pgvector-db$' --filter 'status=running' --format '{{.Names}}' || true)"

if [ "$SHARED_DB_RUNNING" = "locomo-pgvector-db" ]; then
  echo "[KeyLocker] Detected running 'locomo-pgvector-db' -> using SHARED CONTAINER / ISOLATED DB mode."
  export KEYLOCKER_DB_MODE="shared"
  export KEYLOCKER_DB_HOST="locomo-pgvector-db"
  bash "$ROOT_DIR/scripts/init-shared-db.sh"
  docker compose -f "$ROOT_DIR/docker-compose.yml" up -d --build
else
  echo "[KeyLocker] 'locomo-pgvector-db' not found -> using STANDALONE DB fallback ('locomo-keylocker-db')."
  export KEYLOCKER_DB_MODE="standalone"
  export KEYLOCKER_DB_HOST="locomo-keylocker-db"
  docker compose -f "$ROOT_DIR/docker-compose.yml" -f "$ROOT_DIR/docker-compose.standalone.yml" up -d --build
fi

# Connect locomo-keylocker to locomoid_sail if present so locomo-keylocker.localhost Nginx vhost can route to it
if docker network inspect locomoid_sail >/dev/null 2>&1; then
  docker network connect locomoid_sail locomo-keylocker 2>/dev/null || true
fi

echo "[KeyLocker] Waiting for healthcheck on http://127.0.0.1:${KEYLOCKER_PORT:-8250}/health ..."
for _ in $(seq 1 20); do
  if curl -sS --max-time 2 "http://127.0.0.1:${KEYLOCKER_PORT:-8250}/health" >/dev/null 2>&1; then
    echo ""
    curl -sS "http://127.0.0.1:${KEYLOCKER_PORT:-8250}/health"
    echo ""
    exit 0
  fi
  sleep 1
done

echo "WARNING: KeyLocker did not become healthy within 20s. Check: docker logs locomo-keylocker" >&2
exit 1
