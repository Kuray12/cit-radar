#!/usr/bin/env bash
# Save the database to backups/. Reports are stored in the database, so they are included.
# Usage: scripts/backup.sh [days-to-keep]
set -euo pipefail
cd "$(dirname "$0")/.."
keep="${1:-14}"
umask 077
mkdir -p backups
file="backups/citradar-$(date -u +%Y%m%dT%H%M%SZ).dump"
trap 'rm -f "$file.part"' EXIT
trap 'exit 130' INT TERM
docker compose exec -T postgres pg_dump -U citradar -d citradar --format=custom --compress=6 > "$file.part"
# A dump that cannot be listed is not a backup.
docker compose exec -T postgres pg_restore --list < "$file.part" > /dev/null
mv "$file.part" "$file"
find backups -name 'citradar-*.dump' -mtime "+$keep" -delete
echo "Saved $file ($(du -h "$file" | cut -f1)). Store .env separately: it holds the encryption key."
