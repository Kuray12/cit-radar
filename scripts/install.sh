#!/usr/bin/env bash
# Build and start CIT RADAR, then create the first Super Admin. Safe to run again.
# Usage: scripts/install.sh admin@example.com [public-url]
#   https://radar.example.com   published on 127.0.0.1:8088 for a reverse proxy that handles HTTPS
#   http://192.0.2.10:8088      published on every interface at that port, without encryption
set -euo pipefail
cd "$(dirname "$0")/.."
email="${1:?Usage: scripts/install.sh admin@example.com [public-url]}"
url="${2:-http://localhost:8088}"; url="${url%/}"

command -v python3 >/dev/null || { echo "Python 3 is required." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Engine with Compose v2 is required: https://docs.docker.com/engine/install/" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Cannot use Docker. Start it, or run this script with sudo." >&2; exit 1; }

if [ -f .env ]; then
  echo "Using the existing .env. The address given here is ignored; change it in .env."
else
  bind=127.0.0.1 port=8088
  if [[ "$url" == http://* ]]; then
    host="${url#http://}"
    if [[ "$host" =~ :([0-9]+)$ ]]; then port="${BASH_REMATCH[1]}"; host="${host%:*}"; else port=80; fi
    [[ "$host" == localhost || "$host" == 127.0.0.1 ]] || bind=0.0.0.0
  fi
  python3 scripts/init_env.py --public-url "$url" --bind "$bind" --port "$port"
  [ "$bind" = 127.0.0.1 ] || echo "WARNING: plain HTTP on every interface. Passwords are not encrypted in transit; use HTTPS in production."
fi

docker compose build
docker compose up -d --wait
docker compose exec -T api python -m app.cli create-admin --email "$email" || true
echo "Open $(grep '^CITRADAR_PUBLIC_URL=' .env | cut -d= -f2-)"
