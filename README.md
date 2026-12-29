# CIT RADAR

**SEE EVERY THREAT. UNDERSTAND EVERY MOVE.**

CIT RADAR collects cyber threat intelligence from public and licensed sources, normalizes and correlates it, and lets
analysts search it, question it with AI, and turn it into evidence-based reports.

- Vulnerabilities (NVD, CISA KEV, EPSS, GitHub, OSV), ransomware, phishing, incidents, news, IOCs, actors and campaigns
- Correlation in which every relationship has recorded evidence and a confidence
- Dashboard with a threat map, trends, automatic refresh and an AI assistant that cites its evidence
- Reports by period or by CVE, actor, campaign or IOC, as PDF, DOCX and JSON
- Roles, MFA, audit log, notifications, system health, and AI token and cost monitoring

## Quick install

Needs a 64-bit Linux server with 2 CPUs, 4 GB of memory, 20 GB of free disk, Git, Python 3, Docker Engine 24+ with Compose
v2.24+, and outbound HTTPS.

```bash
# 1. Docker, if it is not installed yet
curl -fsSL https://get.docker.com | sudo sh

# 2. The code
sudo git clone https://github.com/<owner>/<repository>.git /opt/cit-radar
cd /opt/cit-radar

# 3. Install. Choose one:
sudo scripts/install.sh admin@example.com https://radar.example.com   # domain with HTTPS, for production
sudo scripts/install.sh admin@example.com http://192.0.2.10:8088      # IP address without encryption, for a trial
```

The script creates `.env` with random secrets, builds the images, starts the services and prints a **one-time password**
for the user `admin`. The password must be changed at first sign-in.

**With a domain** the application listens on `127.0.0.1:8088` only, and a reverse proxy adds HTTPS. The shortest way is
[Caddy](https://caddyserver.com/docs/install), which gets the certificate by itself. Point the domain at the server, open
ports 80 and 443, put this in `/etc/caddy/Caddyfile`, and run `sudo systemctl reload caddy`:

```
radar.example.com {
    reverse_proxy 127.0.0.1:8088
}
```

**With an IP address** limit who can reach the port in the firewall of your provider or network. Ports published by Docker
bypass `ufw`.

### After signing in

1. The database fills by itself. The first CVE load takes the longest because NVD limits how fast it can be read; follow it
   in **Intelligence Sources**.
2. Enter the API keys you have in **Intelligence Sources**. Sources without a key work immediately.
3. Add a model in **AI Integration**. Until then the assistant lists evidence without analysis.

### Everyday commands

Run them in `/opt/cit-radar`.

| Task | Command |
|---|---|
| Status | `sudo docker compose ps` |
| Logs | `sudo docker compose logs -f --tail 100 api worker` |
| Upgrade | `sudo scripts/backup.sh && sudo git pull && sudo docker compose build && sudo docker compose up -d --wait` |
| Backup | `sudo scripts/backup.sh` |
| Reset a password | `sudo docker compose exec api python -m app.cli reset-password admin` |
| Stop, keeping the data | `sudo docker compose down` |

Never commit `.env`. Keep a copy in a safe place: it holds the key that encrypts stored API keys and MFA secrets.

## Documentation

| Guide | Content |
|---|---|
| [Installation](docs/INSTALLATION.md) | Install, HTTPS, upgrade, backup and restore |
| [Configuration](docs/CONFIGURATION.md) | Environment variables and settings in the application |
| [Administrator guide](docs/ADMINISTRATION.md) | Users, roles, MFA, health, retention, troubleshooting |
| [Integration guide](docs/INTEGRATION.md) | Intelligence sources, AI providers, report JSON, API |
| [Architecture](docs/ARCHITECTURE.md) | Services, data model, correlation rules, AI safeguards, design decisions |
| [Testing](docs/TESTING.md) | Automated tests and what they cover |

API documentation is served by the application at `/api/docs`.

## Repository

```
backend/    FastAPI application, worker, scheduler, migrations, tests
  app/ingest    source connectors and normalization
  app/intel     correlation, scoring, statistics
  app/ai        providers, gateway (usage and limits), retrieval, assistant
  app/reports   report pipeline, PDF, DOCX and JSON
  app/worker    job queue, worker, scheduler
  app/api       HTTP API
frontend/   Next.js application
brand/      logo geometry; `npm run brand` in frontend/ generates every logo and icon from it
nginx/      reverse proxy
scripts/    install, backup, restore, test
```
