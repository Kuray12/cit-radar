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

## Customer assets

**Assets → Customers & Assets** holds your customers and what they run. An asset has a name, an optional model and a version.
**Assets → Asset Alerts** lists the intelligence that concerns them; the menu shows how many alerts are new.

- **Product.** The product is recognised from the name and model ("FortiGate 100F" runs FortiOS). The form shows the result;
  use *Change* to pick another product. Without a product no CVE can be compared.
- **Affected.** A CVE record states a version range that contains the version of the asset. Threat actors, campaigns, ransomware groups,
  incidents and news follow when stored evidence links them to such a CVE.
- **Needs check.** The range cannot be compared with the version (shown for exploited or recent CVEs only), or a report of the last
  90 days names the product without a CVE. These never send a notification.
- **Named as victim.** A ransomware claim or incident carries the customer's name. Legal forms such as PT and Tbk are ignored. It is a claim, not proof.
- **Versions.** Enter the complete version. Windows needs the build number, for example 10.0.17763.6414.
- **Older CVEs.** Scheduled synchronization keeps recent CVEs and the KEV catalog. For every product of an asset, the full CVE history is
  loaded from NVD once. Only the product name is sent, never the customer or the version.
- **When it runs.** After an asset or customer is saved and after each correlation run. When an updated version is no longer affected, its
  alerts close by themselves. An alert that a person resolved stays resolved.
- **Permissions.** `assets.read` and `assets.manage`. Viewers have neither by default.

**Customer report.** *Generate Report* on the customer page, or the subject type *Customer* in **Generate Report**, makes a PDF or DOCX about
the active alerts of one customer: exposure and update plan per asset, exploited CVEs, linked actors and campaigns, indicators and
actions. Resolved alerts are left out. Reading these reports needs `assets.read`. When an AI model is configured it receives the
products, versions and CVEs, but not the names of the customer and its assets.

**Presentation data.** `docker compose exec api python -m app.cli demo-assets` adds four fictional customers marked "(Demo)" with 13 assets.
Their alerts come from the real intelligence. `demo-assets --remove` deletes these customers, including anything added to them, and nothing else.

A missing alert is not proof that an asset is safe: a source can be late or leave versions out.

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
