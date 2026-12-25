#!/usr/bin/env bash
# Initializes an isolated PostgreSQL database (locomo_keylocker) and
# least-privilege role (keylocker_user) inside the existing locomo-pgvector-db container.
# keylocker_user has ZERO privileges on locomo_memory or locomo_memory_dev.

set -euo pipefail

PG_CONTAINER="${PG_CONTAINER:-locomo-pgvector-db}"
PG_ADMIN_USER="${PG_ADMIN_USER:-locomo}"
DB_NAME="${KEYLOCKER_DB_NAME:-locomo_keylocker}"
DB_USER="${KEYLOCKER_DB_USER:-keylocker_user}"
DB_PASS="${KEYLOCKER_DB_PASSWORD:?KEYLOCKER_DB_PASSWORD must be set}"

# Validate identifiers strictly (alphanumeric + underscore only)
if [[ ! "$DB_NAME" =~ ^[a-z_][a-z0-9_]{1,48}$ ]]; then
  echo "ERROR: Invalid DB_NAME identifier" >&2
  exit 1
fi
if [[ ! "$DB_USER" =~ ^[a-z_][a-z0-9_]{1,48}$ ]]; then
  echo "ERROR: Invalid DB_USER identifier" >&2
  exit 1
fi

echo "[KeyLocker DB Init] Ensuring isolated role '${DB_USER}' and database '${DB_NAME}' on ${PG_CONTAINER}..."

# 1. Create or update role password safely via psql variable (no shell interpolation in SQL)
docker exec -i "$PG_CONTAINER" psql -U "$PG_ADMIN_USER" -d postgres -v ON_ERROR_STOP=1 \
  -v db_user="$DB_USER" -v db_pass="$DB_PASS" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'db_user', :'db_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'db_user')
\gexec
SELECT format('ALTER ROLE %I WITH PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'db_user', :'db_pass')
\gexec
SQL

# 2. Create database owned by keylocker_user if missing
docker exec -i "$PG_CONTAINER" psql -U "$PG_ADMIN_USER" -d postgres -v ON_ERROR_STOP=1 \
  -v db_name="$DB_NAME" -v db_user="$DB_USER" <<'SQL'
SELECT format('CREATE DATABASE %I OWNER %I', :'db_name', :'db_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db_name')
\gexec
SQL

# 3. Hard isolation: revoke CONNECT from PUBLIC on locomo_keylocker AND revoke CONNECT for keylocker_user on other Locomo DBs
docker exec -i "$PG_CONTAINER" psql -U "$PG_ADMIN_USER" -d postgres -v ON_ERROR_STOP=1 \
  -v db_name="$DB_NAME" -v db_user="$DB_USER" <<'SQL'
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'db_name') \gexec
SELECT format('GRANT CONNECT, TEMP ON DATABASE %I TO %I', :'db_name', :'db_user') \gexec
DO $$
DECLARE
    other_db TEXT;
BEGIN
    FOR other_db IN
        SELECT datname FROM pg_database
        WHERE datname IN ('locomo_memory', 'locomo_memory_dev', 'mandeh_id_db', 'postgres')
    LOOP
        EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', other_db);
        EXECUTE format('REVOKE ALL ON DATABASE %I FROM %I', other_db, current_setting('keylocker.target_user', true));
    END LOOP;
EXCEPTION WHEN OTHERS THEN
    NULL;
END $$;
SQL

# Explicit revokes per known sibling database (clean & deterministic)
for sibling in locomo_memory locomo_memory_dev mandeh_id_db postgres; do
  if docker exec "$PG_CONTAINER" psql -U "$PG_ADMIN_USER" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='${sibling}'" | grep -q 1; then
    docker exec "$PG_CONTAINER" psql -U "$PG_ADMIN_USER" -d "$sibling" -v ON_ERROR_STOP=1 \
      -c "REVOKE ALL ON DATABASE \"${sibling}\" FROM PUBLIC;" \
      -c "REVOKE ALL ON DATABASE \"${sibling}\" FROM \"${DB_USER}\";" \
      -c "REVOKE ALL ON SCHEMA public FROM \"${DB_USER}\";" >/dev/null
  fi
done

# Ensure keylocker_user owns schema public inside its own database and has pgcrypto
docker exec "$PG_CONTAINER" psql -U "$PG_ADMIN_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 \
  -c "CREATE EXTENSION IF NOT EXISTS pgcrypto;" \
  -c "ALTER SCHEMA public OWNER TO \"${DB_USER}\";" >/dev/null

echo "[KeyLocker DB Init] Isolation complete: '${DB_USER}' can access ONLY '${DB_NAME}'."
