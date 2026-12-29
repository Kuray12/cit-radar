# Administrator guide

## Users and roles

| Role | Can do |
|---|---|
| Super Admin | Everything, including custom roles |
| Administrator | Users, sources, integrations, settings, audit logs |
| Security Analyst | Investigate, export, run correlation, use AI, generate reports |
| Viewer | Read intelligence and reports |

Actions without an explicit permission are refused. Administrators cannot create or change a Super Admin.
Deactivating a user or resetting a password ends that user's sessions at once.

Each user turns on MFA under **Account**. **Settings, Security** can require it for administrators.

Lost access: `docker compose exec api python -m app.cli reset-password <username>` prints a new one-time password.

## Daily checks

**System Health** runs a real check for each component and shows CPU, memory, storage, the job queue and failed jobs.
"Healthy" is shown only when a check succeeded. Storage becomes "degraded" above 90 percent.

**Intelligence Sources** shows the last success, last failure, volume and error log of every feed. A source that keeps
failing is retried less often, up to eight times its interval. Three failures in a row create a notification.

## Retention

Defaults can be changed in **Settings, General**. Vulnerabilities, actors, campaigns and reports are not deleted
automatically. Raw records, indicators, news and logs are removed when they pass their limit.

## Audit

**Audit Logs** records sign-ins, changes to users, roles, sources and settings, exports and report downloads. API keys
are never written to it. AI requests have their own log under **AI Settings**, which stores usage but no prompt text.

## Logs

`docker compose logs -f api worker scheduler` prints structured JSON. Each HTTP response carries `X-Request-ID`, which
is also in the log.

## Troubleshooting

| Symptom | Check |
|---|---|
| Sign-in succeeds but returns to the sign-in page | Plain HTTP with `CITRADAR_COOKIE_SECURE=true` |
| "Too many requests" at sign-in | Wait one minute. Accounts lock for 15 minutes after five wrong passwords |
| Dashboard shows no percentages | The earlier period was not completely collected yet |
| Source reports a non-public address | Add the host to `CITRADAR_PRIVATE_SOURCE_HOSTS` |
| AI answers list evidence without analysis | No model, a limit was reached, or the model cited no evidence; the answer says which |
| AI requests time out | Raise the timeout in AI Settings or use a smaller model |

## Hardening included

Containers run without root, with a read-only file system and no Linux capabilities, except PostgreSQL, which needs
its data directory. The database and Redis are on a network without a route outside. Outbound requests refuse private,
loopback and cloud metadata addresses. The site sends a strict Content Security Policy.

Keep the host patched, publish only the HTTPS port, and rebuild the images regularly to receive security updates.

## Dashboard view

- **Time range** (24h, 7d, 30d or custom) applies to the cards, the map and the trends. With 24h, slow-moving cards keep the
  longer period named on them, for example 90 days for campaigns.
- **Auto refresh** (off, 30s, 1m, 5m or custom from 10 seconds to 24 hours) reloads what is stored. How often new
  intelligence arrives depends on the sync frequency in Intelligence Sources. A hidden browser tab waits until it is shown.
- **Moving arrows** on the map show the direction of a claim or a target, not a live attack. The pause button on the map stops
  them. They move even when the operating system asks for reduced motion, because the map has its own switch.
- These choices and the opened or closed sidebar groups are remembered per browser.
