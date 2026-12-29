# Installation

## 1. Start the platform

```bash
git clone <your-repository> cit-radar && cd cit-radar
scripts/install.sh admin@example.com https://radar.example.com
```

Or step by step:

```bash
python3 scripts/init_env.py --public-url https://radar.example.com   # creates .env with random secrets
docker compose build
docker compose up -d --wait
docker compose exec api python -m app.cli create-admin --email admin@example.com
```

With an `http://` address other than localhost, the script publishes the application on every interface at the port of that
address. With `https://` it stays on `127.0.0.1:8088` for a reverse proxy.

`create-admin` prints a password once. It must be changed at first sign-in. The command is refused when a Super Admin
already exists. Add `--prompt` to choose the password yourself.

Migrations and default roles, sources and report templates are applied by the `migrate` service at every start.

## 2. Choose how people reach it

Nginx listens on `HTTP_BIND:HTTP_PORT`, by default `127.0.0.1:8088`.

**Behind your own reverse proxy.** Forward to `127.0.0.1:8088` and send `Host` and `X-Forwarded-Proto: https`.
The audit log then shows the address of your proxy, because CIT RADAR does not trust `X-Forwarded-For` from outside.
To record real addresses, add `set_real_ip_from <proxy address>;` and `real_ip_header X-Forwarded-For;` to
`nginx/locations.conf`.

**HTTPS in the bundled Nginx.** Put `fullchain.pem` and `privkey.pem` in `./certs`, readable by UID 101, set
`HTTP_BIND=0.0.0.0`, `HTTP_PORT=80` and `HTTPS_PORT=443` in `.env`, then:

```bash
docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d --wait
```

`CITRADAR_COOKIE_SECURE` must be `true` with HTTPS and `false` with plain HTTP on any address other than localhost.
Use plain HTTP only for a trial.

## 3. Optional: local AI

```bash
docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d
docker compose exec ollama ollama pull qwen3:8b
docker compose exec ollama ollama pull nomic-embed-text
```

Add the provider in **AI Integration** with the endpoint `http://ollama:11434`. For Ollama on the host itself use
`http://host.docker.internal:11434`. See the [integration guide](INTEGRATION.md#ai-providers).

## Upgrade

```bash
scripts/backup.sh
git pull
docker compose build --pull && docker compose up -d --wait
```

## Backup and restore

```bash
scripts/backup.sh 14                       # keeps 14 days in backups/
scripts/restore.sh backups/citradar-….dump # asks for confirmation
```

A nightly backup with cron: `15 1 * * * cd /opt/cit-radar && scripts/backup.sh 14 >> /var/log/citradar-backup.log 2>&1`

Copy the dumps to another machine, and store `.env` separately. Without `CITRADAR_SECRET_KEY`, stored API keys and MFA
secrets cannot be read again. Everything else restores without it.

Restore writes into a new database first and switches only when that succeeded.

## Remove

`docker compose down` stops the platform and keeps the data. `docker compose down -v` also deletes the database.
