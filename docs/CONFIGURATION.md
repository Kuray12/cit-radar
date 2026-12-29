# Configuration

## Environment (`.env`)

`.env.example` describes every variable. Restart with `docker compose up -d` after a change.

| Variable | Default | Meaning |
|---|---|---|
| `CITRADAR_PUBLIC_URL` | `http://localhost:8088` | Address people open |
| `HTTP_BIND`, `HTTP_PORT`, `HTTPS_PORT` | `127.0.0.1`, `8088`, `8443` | Published interface and ports |
| `CITRADAR_COOKIE_SECURE` | `true` when unset | Session cookie only over HTTPS |
| `CITRADAR_SECRET_KEY` | none, required | Encrypts API keys and MFA secrets |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | none, required | Internal service passwords |
| `CITRADAR_SESSION_HOURS` | 12 | Longest normal session |
| `CITRADAR_SESSION_IDLE_MINUTES` | 120 | Sign-out after inactivity |
| `CITRADAR_REMEMBER_DAYS` | 30 | Session length with Remember Me |
| `CITRADAR_NVD_BACKFILL_DAYS` | 30 | CVE history of the first load, at most 119 |
| `CITRADAR_PRIVATE_SOURCE_HOSTS` | empty | Private hosts that sources may contact |
| `CITRADAR_AI_ALLOW_PRIVATE` | `true` | Allows LLM endpoints on private networks |
| `CITRADAR_WORKER_CONCURRENCY` | 2 | Background jobs at the same time |
| `CITRADAR_API_DOCS` | `true` | Serves `/api/docs` |
| `POSTGRES_MEMORY`, `WORKER_MEMORY` | `1g` | Container memory limits |

## Settings in the application

| Page | Settings |
|---|---|
| Settings, General | Deadlines of asset alerts, data retention |
| Settings, Security | Password policy, lockout, mandatory MFA for administrators |
| Settings, AI Settings | AI on or off, default models, temperature, output tokens, context, timeout, instructions, pricing, token limits |
| Integration, Intelligence Sources | Keys, endpoints, intervals, custom sources |
| Integration, Notification Channels | Mail server, Telegram and e-mail channels |
| Integration, API Keys | Keys for other tools |
| Integration, AI Integration | Providers, models per feature, embedding model, retrieval |
| Account | Password, MFA, notification preferences |

## Language

Each person selects the language of the interface on the sign-in page or in the top bar: English, Indonesian, Simplified
Chinese, Japanese, Spanish or French. The choice is kept in this browser. Collected texts (news, descriptions of CVEs,
MITRE weakness texts) stay in the language of their source. The language of a report is a separate choice: English or
Indonesian.

Dictionaries are in `frontend/public/i18n/`. The English text is the key. `python scripts/i18n.py` lists texts without a
translation, and a backend test fails when one is missing. For another language, add it to `LANGUAGES` in
`frontend/src/lib/i18n.ts`, add its locale there, and create the file.

## Token limits

A limit applies to the whole platform, one user, every user, or a model, for a day, a month or a single request.
Days and months start at 00:00 UTC. When a limit is reached the policy is:

- **Warn**: requests continue and administrators are notified.
- **Throttle**: one request per minute for each user.
- **Block**: requests are refused. The assistant then answers with collected evidence only.

Alerts are sent once per period for each threshold, by default 50, 75, 90 and 100 percent.

## Pricing

Prices are entered for each model per million tokens, with a date from which they apply. Each request stores the price
that was in force, so later changes do not alter past costs. A model without a price shows an unknown cost, not zero.
Providers marked as local never show an API cost.
