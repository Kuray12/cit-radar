#!/usr/bin/env bash
# Replace the database with a backup. Usage: scripts/restore.sh backups/citradar-….dump
set -euo pipefail
cd "$(dirname "$0")/.."
file="${1:?Usage: scripts/restore.sh backups/file.dump}"
[ -f "$file" ] || { echo "$file does not exist" >&2; exit 1; }
if [ "${2:-}" != "--yes" ]; then
  read -r -p "This replaces all current data with $file. Type RESTORE to continue: " answer
  [ "$answer" = "RESTORE" ] || { echo "Cancelled."; exit 1; }
fi
docker compose exec -T postgres pg_restore --list < "$file" > /dev/null
docker compose stop api worker scheduler
# Restore into a new database first, so a failure leaves the current one untouched.
psql() { docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U citradar -d postgres -c "$1"; }
psql 'DROP DATABASE IF EXISTS citradar_restore'
psql 'CREATE DATABASE citradar_restore'
if ! docker compose exec -T postgres pg_restore -U citradar -d citradar_restore --no-owner --exit-on-error < "$file"; then
  psql 'DROP DATABASE citradar_restore'
  docker compose start api worker scheduler
  echo "Restore failed. The current database was not changed." >&2
  exit 1
fi
psql 'DROP DATABASE citradar WITH (FORCE)'
psql 'ALTER DATABASE citradar_restore RENAME TO citradar'
docker compose up -d --wait
echo "Restored $file"
