#!/bin/sh
# Create the role Fettle's web tier connects as, and hand it the database.
#
# Same pattern as Cairn: POSTGRES_USER is the superuser the image creates; the
# app never needs superuser, so it connects as a LOGIN role that owns the
# Fettle database and nothing more.
#
# Fresh volume: runs automatically, once. Existing volume: run by hand, it is
# idempotent:
#
#   docker compose exec postgres sh /docker-entrypoint-initdb.d/10-fettle-app-role.sh
set -e

: "${FETTLE_DB_USER:=fettle_app}"
: "${FETTLE_DB_PASSWORD:?FETTLE_DB_PASSWORD is required for the Fettle app role}"
: "${POSTGRES_USER:?}"
: "${POSTGRES_DB:=$POSTGRES_USER}"

if [ "$FETTLE_DB_USER" = "$POSTGRES_USER" ]; then
    echo "FETTLE_DB_USER must differ from POSTGRES_USER; the app is not the superuser." >&2
    exit 1
fi

psql -v ON_ERROR_STOP=1 --no-psqlrc \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_user="$FETTLE_DB_USER" -v app_pw="$FETTLE_DB_PASSWORD" -v db="$POSTGRES_DB" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', :'app_user')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_user', :'app_pw') \gexec
SELECT format('ALTER DATABASE %I OWNER TO %I', :'db', :'app_user') \gexec
SELECT format('ALTER SCHEMA public OWNER TO %I', :'app_user') \gexec
SQL
