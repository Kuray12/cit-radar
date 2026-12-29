# Testing

## Backend

Needs Python 3.12, PostgreSQL 16 with pgvector and Redis. The tests delete everything in their databases, and refuse to
run on a database whose name does not end in `_test`.

```bash
docker run -d --name citradar-test-db -p 127.0.0.1:25440:5432 -e POSTGRES_USER=citradar -e POSTGRES_PASSWORD=citradar pgvector/pgvector:pg16
docker run -d --name citradar-test-redis -p 127.0.0.1:26379:6379 redis:7.4.12-alpine
python3.12 -m venv .venv && . .venv/bin/activate && pip install -r backend/requirements-dev.txt
scripts/test.sh
cd backend && ruff check app tests && pip-audit -r requirements.txt
```

| File | Covers |
|---|---|
| `test_auth.py` | Argon2id, cookies, Remember Me, lockout, rate limit, CSRF, MFA and replay, every route denied to anonymous users, every change denied to viewers, privilege escalation, secrets in responses and audit |
| `test_net.py` | SSRF, DNS answers that point inside, redirects, size limits, secrets in errors, CSV formulas |
| `test_ingest.py` | Normalization, repeated synchronization, source records, failures, recovery of interrupted runs |
| `test_intel.py` | Evidence rules, no duplicates, leak-site claims, comparisons, filters, search, detail |
| `test_ai.py` | Reported and estimated tokens, dated prices, local models, limits and alerts, invented citations and identifiers, prompt injection, private history |
| `test_reports.py` | The full pipeline, PDF, DOCX and JSON, access, schedules |
| `test_investigation.py` | Reports about one CVE, actor, campaign or IOC: detection, live connector answers, two-step links, verdicts, access |

No test contacts a real source or model. External answers are recorded shapes.

## Frontend

```bash
cd frontend && npm ci && npx tsc --noEmit && npx eslint src && npm run build && npm audit --omit=dev
```

## Images

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy image --severity HIGH,CRITICAL --ignore-unfixed cit-radar-backend:1.0.0
```
