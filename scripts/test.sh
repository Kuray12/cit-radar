#!/usr/bin/env bash
# Run the backend tests, one database per file so that files can run at the same time.
# Needs PostgreSQL with pgvector and Redis; see docs/TESTING.md. Usage: scripts/test.sh [parallel-jobs]
set -uo pipefail
cd "$(dirname "$0")/../backend"
pg="${TEST_PG:-postgresql+psycopg://citradar:citradar@127.0.0.1:25440}"
redis="${TEST_REDIS:-redis://127.0.0.1:26379}"
jobs="${1:-3}" out="$(mktemp -d)" n=5  # redis has 16 databases, so at most 10 files
python - "$pg" tests/test_*.py <<'PY'
import sys
from pathlib import Path
from sqlalchemy import create_engine, text
with create_engine(sys.argv[1] + "/postgres", isolation_level="AUTOCOMMIT").connect() as c:
    have = set(c.scalars(text("SELECT datname FROM pg_database")))
    for f in sys.argv[2:]:
        name = f"citradar_{Path(f).stem.removeprefix('test_')}_test"
        if name not in have:
            c.execute(text(f'CREATE DATABASE "{name}"'))
PY
for f in tests/test_*.py; do
  name="$(basename "$f" .py)"; name="${name#test_}"; n=$((n + 1))
  while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do wait -n; done
  ( CITRADAR_DATABASE_URL="$pg/citradar_${name}_test" CITRADAR_REDIS_URL="$redis/$n" \
      python -m pytest -q --tb=short -p no:cacheprovider "$f" > "$out/$name" 2>&1; echo $? > "$out/$name.rc" ) &
done
wait
rc=0
for r in "$out"/*.rc; do
  [ "$(cat "$r")" = 0 ] || { rc=1; cat "${r%.rc}"; }
  echo "$(basename "${r%.rc}"): $(tail -n 1 "${r%.rc}")"
done
rm -rf "$out"
exit $rc
