# Administrator guide

## Users and roles

| Role | Can do |
|---|---|
| Super Admin | Everything, including custom roles |
| Administrator | Users, settings, AI settings, audit logs. The Integration menu belongs to the Super Admin |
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

**Handling.** The clipboard icon of an alert opens its details: status, result, person in charge, deadline, notes and proof (PNG, JPG, PDF, TXT
or LOG up to 2 MB). Every change is kept in the history. A new alert gets a deadline from its severity: 3 days when critical or exploited,
7 high, 30 medium, 90 low; change this in **Settings, General**. Alerts that pass their deadline are reported once a day per customer.

**Risk score.** 0 to 100, lower is better. Every open, affecting CVE counts once by the strongest fact: CISA KEV 100 points, public exploit 30,
critical 10, high 4, medium 1, low 0.25. A linked actor or campaign adds 20. An asset scores `25 * log10(1 + points)`, at most 100; the
customer scores 70 percent of its riskiest asset plus 30 percent of the average. A report that names the customer as a victim sets at least 58.
Alerts resolved as *Risk accepted* still count. From 75 is critical, 50 high, 25 medium. One value is kept per day for three years.

**Customer report.** *Generate Report* on the customer page, or the subject type *Customer* in **Generate Report**, makes a PDF or DOCX about
the active alerts of one customer: exposure and update plan per asset, exploited CVEs, linked actors and campaigns, indicators and
actions. Resolved alerts are left out. Reading these reports needs `assets.read`. When an AI model is configured it receives the
products, versions and CVEs, but not the names of the customer and its assets.

**Presentation data.** `docker compose exec api python -m app.cli demo-assets` adds four fictional customers marked "(Demo)" with 13 assets.
Their alerts come from the real intelligence. `demo-assets --remove` deletes these customers, including anything added to them, and nothing else.

A missing alert is not proof that an asset is safe: a source can be late or leave versions out.

## Notification channels

**Integration → Notification Channels** (permission `integration.manage`, Super Admin only) sends notifications and reports out of the platform.

- **Telegram.** Create a bot with @BotFather, send it a message or add it to a group, paste the token and press *Find chats*.
- **E-mail.** Set up the mail server once, then only enter recipients per channel. The sender is `no-reply@citradar` until you change it.
  That is not an Internet domain, so most servers refuse or replace it: use an address of your own domain and publish SPF and DKIM for it.
  Gmail and Microsoft 365 replace or refuse a sender that differs from the account, and need an app password.
- **Content.** An internal channel gets the chosen categories. A channel of one customer gets only that customer's alerts and reports, without
  links into the platform.
- **Sending.** New notifications are collected into one message about once a minute. A failed channel shows the error and is tried again after
  5 minutes, up to 4 hours. Notifications older than 24 hours are not sent.
- **Reports.** A schedule can send its report to channels, including a customer report. *Send to* on a finished report does it once.

The bot token and the mail password are encrypted and never shown again.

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

## Customers: asset import and domain monitoring

**Import.** On the page of a customer, *Import Excel/CSV* reads the columns asset name, model (optional) and version. It shows
every row before anything is stored. Keep the version column as Text in Excel, or 7.10 becomes 7.1; the template does this.

**Domain monitoring.** For every domain, a daily scan builds up to 1,600 similar names, asks public DNS which are registered, reads
their registration (RDAP or WHOIS), DNS, hosting network and certificate, and requests the site's first page once. A new
dangerous name raises a notification, also on the channels of that customer. The worker needs outbound HTTPS to
`cloudflare-dns.com` or `dns.google`, to `data.iana.org` and the registries, port 43 for endings without RDAP, and ports 80
and 443 for the sites. These services see the similar names and the server's address, not the customer's name. Names that are
registered but have no name servers cannot be found this way.

## Hardening included

Containers run without root, with a read-only file system and no Linux capabilities, except PostgreSQL, which needs
its data directory. The database and Redis are on a network without a route outside. Outbound requests refuse private,
loopback and cloud metadata addresses. The site sends a strict Content Security Policy.

Every API route needs a session or an API key and checks a permission; pages without a session lead to the sign-in page.
The list of API endpoints is not published. Customers, assets, their alerts, reports, schedules and channels need
`assets.read`. That permission covers all customers: roles do not separate one customer from another.

Keep the host patched, publish only the HTTPS port, and rebuild the images regularly to receive security updates.

## Dashboard view

- **Time range** (24h, 7d, 30d or custom) applies to the cards, the map and the trends. With 24h, slow-moving cards keep the
  longer period named on them, for example 90 days for campaigns.
- **Auto refresh** (off, 30s, 1m, 5m or custom from 10 seconds to 24 hours) reloads what is stored. How often new
  intelligence arrives depends on the sync frequency in Intelligence Sources. A hidden browser tab waits until it is shown.
- **Moving arrows** on the map show the direction of a claim or a target, not a live attack. The pause button on the map stops
  them. They move even when the operating system asks for reduced motion, because the map has its own switch.
- These choices and the opened or closed sidebar groups are remembered per browser.
