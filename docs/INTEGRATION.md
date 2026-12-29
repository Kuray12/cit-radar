# Integration guide

## Intelligence sources

These work without credentials: CISA KEV, NVD, FIRST EPSS, GitHub Security Advisories, OSV.dev, Exploit-DB, MITRE
ATT&CK, MISP Galaxy, DB-IP, ransomware.live (groups, victims and cyberattacks), Have I Been Pwned catalog, CERT Polska,
OpenPhish, Feodo Tracker, SANS ISC, CIRCL and Botvrij.eu OSINT feeds, The Hacker News, BleepingComputer, Krebs on
Security, SecurityWeek, Dark Reading and CISA Advisories.

CISA filters automated clients on its advisory feed, so CISA Advisories can show HTTP 403 on some networks. CISA KEV
is not affected. Disable the source if it never succeeds.

These need a key, entered under **Intelligence Sources**:

| Source | Where to get the key |
|---|---|
| URLhaus, ThreatFox, MalwareBazaar | One free Auth-Key from <https://auth.abuse.ch/> |
| AlienVault OTX | Free account, API Integration page |
| AbuseIPDB | Free account, API tab |
| PhishTank | Account and application key |
| VirusTotal | Free or licensed key; the free key may not be used commercially |
| VulnCheck KEV | Community or licensed token |
| MISP, OpenCTI | Your own instance: endpoint and automation key |
| NVD, GitHub (optional) | Raises the rate limit |

Keys are encrypted in the database, sent only to the configured host, and never returned by the API. Only the last
characters are shown.

**Licences.** OpenPhish community and SANS ISC data are for non-commercial use. Check the terms of each source for your
use. For news only the headline, excerpt and link are stored.

**Save and connect** stores the settings, makes one real request, and enables and synchronizes the source only when that
request succeeded.

A MISP or OpenCTI host with a private address must also be listed in `CITRADAR_PRIVATE_SOURCE_HOSTS`.

#### OpenCTI

1. In OpenCTI create a user for CIT RADAR with the capabilities *Access knowledge* and *Use API tokens*.
2. Sign in as that user, open **Profile, API access**, generate a token and copy it when it is shown. The list afterwards
   only has a masked version, such as `****abcd`.
3. In CIT RADAR enter the address you use to open OpenCTI and the token, then choose **Save and connect**.

Each run reads the newest actors, campaigns, malware and tools (2,000), vulnerabilities (1,000), indicators (2,000) and
relationships between them (5,000). A vulnerability is only linked when its CVE is already stored.

#### ransomware.live API Pro

ransomware.live works without a key through its public API. With a key of API Pro (free at https://my.ransomware.live/)
CIT RADAR uses `api-pro.ransomware.live` instead. Open ransomware.live in Intelligence Sources, enter the key and select
Save and connect. The address changes by itself, and the same key is used for ransomware.live Cyberattacks. An address
that an administrator changed is left alone and does not get the key.

| | Public API | API Pro |
|---|---|---|
| First synchronization | Claims of this and last month | Claims of the last 12 months |
| Groups | Description, tools, techniques | Also exploited CVEs and indicators (IP, domain, URL, hash, e-mail) |

Details are read for 40 groups per run, the most active first, and again after 7 days, which stays below the limit of 60
requests a minute. Indicators and CVEs become relationships with the basis "the source lists ...". Leak-site addresses
are not stored. Removing the key returns both sources to the public API.

#### Screenshots of claims

Claims with a screenshot at ransomware.live show it on their page and through the camera button in the ransomware list.
CIT RADAR keeps only the address. The API requests the picture when somebody opens it and passes it on, so the source does
not see who is looking and possibly stolen data is not stored here. The browser keeps the picture for a day. The API
container needs outbound HTTPS to `images.ransomware.live`. The first synchronization after an update adds the addresses to
claims of this and last month, or of the last 12 months with an API Pro key.

### Custom sources

**Add source** supports RSS or Atom, STIX/TAXII 2.1, MISP, JSON and CSV feeds. For JSON and CSV, map the fields of the
feed to indicator, type, malware and dates. **Test connection** makes one real request and stores nothing.

### How facts are labelled

- A leak-site post is an **unconfirmed** claim. Press coverage makes it **reported**. It never becomes verified, and
  its confidence never becomes high.
- Exploit availability comes only from an exploit reference, never from the severity.
- The map separates victim, incident, hosting and source-IP locations. An IP address shows where it is registered, not
  where an attacker is.
- Arrows on the map are drawn only from directions a source states. **Ransomware claims** run from a group to the country of
  the victims it claimed in the time range; the group's location is unknown, so the arrow starts outside the map. **Actor
  targeting** runs from the suspected origin of an actor to the countries it targets (MITRE ATT&CK, MISP Galaxy) and does
  not depend on the time range. IP addresses never produce an arrow.

## AI providers

| Kind | Endpoint example |
|---|---|
| Ollama | `http://ollama:11434` |
| OpenAI | `https://api.openai.com/v1` |
| OpenAI-compatible (vLLM, llama.cpp, LM Studio, gateways) | `https://host/v1` |

1. **AI Integration, Add provider**, then **Test connection**. Models are discovered where the provider supports it.
2. Choose the default model, or one for each feature.
3. Optional: choose an embedding model. Without one, retrieval uses full-text search.

Use a model that follows instructions reliably: 7 billion parameters or more is a sensible minimum. Very small models
often fail to cite evidence, and CIT RADAR then discards their text and shows the evidence itself.

With an external provider, questions and the matching records leave your network.

## Reports about one subject

**Generate Report, By CVE, actor, campaign, IOC, customer** takes up to five subjects. The worker asks every configured connector
that can answer, stores the answers with their source records, and follows recorded relationships two steps out.

| Subject | Asked live |
|---|---|
| CVE | NVD, FIRST EPSS, GitHub Security Advisories, OSV.dev, VulnCheck KEV, AlienVault OTX, MISP |
| IP address | SANS ISC, AbuseIPDB, VirusTotal, ThreatFox, URLhaus, AlienVault OTX, MISP |
| Domain, URL, hash | VirusTotal (not URLs), ThreatFox, URLhaus, MalwareBazaar (hashes), AlienVault OTX, MISP |
| Actor, campaign | ransomware.live (known groups; API Pro with a key), AlienVault OTX, MISP |

Other sources are used from the collected data. The subject itself is sent to the sources that are asked; the form can turn
that off. Private IP addresses are never sent. API: `POST /api/v1/reports/subjects` (preview) and
`POST /api/v1/reports/investigations`.

## Report JSON

The `schema` field is `cit-radar-report/1.0`.

| Field | Content |
|---|---|
| `meta` | Title, category, period, language, classification, generation time |
| `scope` | Filters used |
| `executive_summary` | Text |
| `statistics` | Counts of the period and of the previous one, with series |
| `findings[]` | `id`, `title`, `source`, `url`, `first_seen`, `last_updated`, `severity`, `confidence`, `claim`, `facts`, `evidence[]`, `related_cves`, `related_iocs`, `relationships[]`, `validation_status`, `checks` |
| `dossiers[]` | Per subject: `name`, `aliases`, `summary`, `assessment`, `kpis`, `chapters[]` with `blocks`, `actions`, `references` |
| `risk[]`, `recommendations[]` | Refer to finding IDs |
| `ai` | Whether AI text was used, the model and its validation, or the reason it is missing |
| `validation` | Result of the final checks |

`validation_status` is `validated`, `single_source`, `reported_claim`, `unconfirmed_claim` or `unverified`.

## API

The guide at `/docs/quickstart` in the application shows examples for cURL, Python and PowerShell. The full list of endpoints is not published. Other tools use an API key from **Integration → API Keys**. The key is shown once; the database keeps a hash.

```bash
curl -H "X-API-Key: crk_..." "https://radar.example.com/api/v1/intel/iocs?size=50"
curl -H "Authorization: Bearer crk_..." "https://radar.example.com/api/v1/asset-alerts?status=open"
```

- A key has the permissions chosen for it, and never more than its creator has now. Users, settings, secrets and keys are out of reach.
- Limit: 120 requests a minute per key. The answer is 429 above that, 401 for a wrong, expired or revoked key, 403 without the permission.
- Changes made with a key appear in the audit log with the name of the key. Deactivating its creator stops the key.
- *Revoke* stops a key and keeps it in the list. *Delete* also removes it from the list; the audit log keeps its name.

Browsers use the session cookie: sign in with `POST /api/v1/auth/login` and send the
returned `csrf_token` in `X-CSRF-Token` with every change.
