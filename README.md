# CloudPulse ☁️💓

**Serverless uptime monitoring on Microsoft Azure.** Paste a link to see instantly whether a website is up. Then click once to keep watching it every minute, with a public status page and alerts when it goes down.

> Most people learn that their site is down from their users. CloudPulse tells them first.

---

## Features

- **Instant check:** paste any URL and see up/down, response time, status code, SSL certificate expiry and DNS time in seconds.
- **One-click monitoring, no account needed:** checks every 1–60 minutes and builds uptime history (24 h / 7 d / 30 d).
- **Public status page** at `/s/<slug>` with a 30-day uptime bar, a response-time chart and an incident history.
- **Uptime badge** for GitHub READMEs: `![uptime](…/badge.svg)`
- **Alerts** by email, Discord or Slack when a site goes down and when it recovers.
- **Smart incidents:** an outage opens only after 2 failed checks in a row, so one network blip isn't a false alarm.
- **Secure by design:** SSRF protection, rate limiting, hashed secrets, email verification (see [Security](#security)).

## Architecture

```mermaid
flowchart LR
    U[User's browser] -->|static site| SWA[Azure Static Web Apps]
    U -->|/api| F[Azure Functions<br/>HTTP API]
    T[Timer trigger<br/>every minute] -->|due monitors| Q1[(Queue: checks)]
    F -->|first check| Q1
    Q1 --> C[Checker function]
    C -->|HTTP GET| W[Monitored websites]
    C --> DB[(Azure SQL)]
    F --> DB
    C -->|down / up| Q2[(Queue: alerts)]
    Q2 --> N[Notifier function]
    N --> E[Email · Discord · Slack]
    KV[Key Vault] -.secrets.-> F
    AI[Application Insights] -.logs & metrics.-> F
```

**Why a queue between the scheduler and the checker?** The scheduler only decides *what* is due. Each check runs as its own queue message, so 1,000 sites are checked in parallel by many function instances, a slow site never blocks the others, and a failed check is retried automatically.

| Azure service | Used for |
|---|---|
| Azure Functions (Python) | HTTP API, scheduler (timer), checker and notifier (queue triggers) |
| Queue Storage | `checks` and `alerts` queues that decouple the work |
| Azure SQL Database | Monitors, check results, incidents, alert channels |
| Static Web Apps | The website (HTML/CSS/JS, no build step) |
| Communication Services | Email alerts |
| Key Vault | Database password and email connection string |
| Application Insights | Logs, failures, performance |

Locally, **Azurite** stands in for Azure Storage, **SQLite** for Azure SQL and **nginx** for Static Web Apps, so you can build everything for free.

## Run it on your laptop

You need **Docker Desktop**.

```bash
git clone https://github.com/SoujanyAgnihotri/cloudpulse.git
cd cloudpulse
docker compose up --build
```

- Website: <http://localhost:8090>
- API health check: <http://localhost:7071/api/health>

> Port 8090 is used because 8080 is often taken by Jenkins or Tomcat. If 8090 or 7071 is busy on your machine, change the left-hand number under `ports:` in `docker-compose.yml` (and `PUBLIC_BASE_URL`).

Try it: paste `github.com`, click **Check**, then **Keep watching**. Within a minute or two your status page starts filling in.

**To see an outage:** watch a URL that returns an error, such as `https://github.com/this-page-does-not-exist-xyz`. After 2 checks an incident opens. Add a Discord webhook on the manage page to get the alert. Locally, emails aren't sent. They're printed in the `backend` logs, including the confirmation link.

### Run the tests

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest
```

The tests cover the SSRF rules, incident logic and uptime maths.

### Run without Docker (optional)

Install [Azure Functions Core Tools](https://learn.microsoft.com/azure/azure-functions/functions-run-local) and [Azurite](https://learn.microsoft.com/azure/storage/common/storage-use-azurite), then:

```bash
cd backend
cp local.settings.example.json local.settings.json
pip install -r requirements.txt
func start                       # API on http://localhost:7071
```

Serve `frontend/` with any static server and set `window.CLOUDPULSE_API_BASE = "http://localhost:7071"` in `frontend/config.js`.

## API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/check` | – | Instant check `{ "url": "example.com" }` (rate limited) |
| `POST` | `/api/monitors` | – | Start watching `{ "url", "name"? }` → status link + private manage link |
| `GET` | `/api/status/{slug}` | – | Status page data |
| `GET` | `/api/status/{slug}/badge.svg` | – | Uptime badge (7 days) |
| `GET` / `PATCH` / `DELETE` | `/api/monitors/{id}` | Manage token | View, change interval/name/pause, or delete |
| `POST` | `/api/monitors/{id}/alerts` | Manage token | Add `{ "kind": "email" \| "discord" \| "slack", "target" }` |
| `DELETE` | `/api/monitors/{id}/alerts/{channel_id}` | Manage token | Remove an alert |
| `POST` | `/api/alerts/verify` | Email token | Confirm an email alert |
| `GET` | `/api/health` | – | Health check |

The manage token travels in the `X-Manage-Token` header. It is shown once, when the monitor is created, and only its SHA-256 hash is stored.

## Security

CloudPulse makes outbound requests to URLs typed by strangers, which makes it a classic target for **SSRF (server-side request forgery)**. The defences:

| Threat | Defence |
|---|---|
| `http://169.254.169.254/…` to steal cloud credentials from the metadata endpoint | Only `http`/`https` on ports 80/443. The hostname is resolved and **every** IP must be public: private, loopback, link-local, CGNAT, multicast and Azure's `168.63.129.16` are blocked. |
| A public domain whose DNS points at `127.0.0.1` | We validate the **resolved IPs**, not the text of the URL. |
| Redirect to an internal address | Every redirect hop is re-validated (max 5). |
| DNS rebinding (DNS answer changes between check and connect) | After connecting, we read the IP we *actually* connected to and reject private ones. The SSL check connects to the already-validated IP. |
| Using CloudPulse to flood someone else's site | Rate limits per visitor (10 instant checks/min, 5 new monitors/hour), max 5 monitors each, minimum interval 1 minute, no response bodies downloaded. |
| Using alerts to spam strangers | Email alerts need confirmation via a link. Webhooks are allow-listed to `discord.com` and `hooks.slack.com` (also SSRF-safe). |
| Leaked database | Manage tokens and visitor IPs are stored only as hashes. Secrets live in Key Vault, not in code. |
| Email link scanners auto-confirming alerts | The confirm page needs a button click (POST), not just opening the link. |

Known limitations: IP-based rate limiting can be bypassed by attackers with many IPs (the next step is Azure Front Door WAF rate rules). The rate limiter is a simple fixed window in the database.

## Project structure

```
cloudpulse/
├── backend/                    Azure Functions app (Python)
│   ├── function_app.py         HTTP API + timer + queue triggers
│   ├── cloudpulse/
│   │   ├── safety.py           SSRF protection & input validation
│   │   ├── checker.py          One uptime check (DNS, HTTP, redirects, SSL)
│   │   ├── incidents.py        When outages open and close
│   │   ├── stats.py            Uptime %, daily bars, charts
│   │   ├── db.py               SQLAlchemy models (SQLite locally, Azure SQL in cloud)
│   │   ├── notify.py           Email / Discord / Slack
│   │   └── config.py           Settings from environment variables
│   ├── tests/                  pytest unit tests
│   ├── host.json               Functions host settings (queue batch size, retries)
│   └── Dockerfile              Local Functions container
├── frontend/                   Static website (deploys to Static Web Apps)
│   ├── index.html / app.js     Instant check + keep watching
│   ├── status.html / status.js Public status page
│   ├── manage.html / manage.js Private settings + alerts
│   └── verify.html             Email alert confirmation
├── nginx/default.conf          Local stand-in for Static Web Apps routing
└── docker-compose.yml          Azurite + Functions + website
```

## Roadmap

- [x] **v0.1 (local MVP):** instant check, monitoring, incidents, status page, badge, alerts, SSRF protection
- [ ] **v0.2 (deploy to Azure):** Function App, Storage, Azure SQL (serverless), Static Web Apps, Key Vault references, managed identity, Application Insights dashboard and alert rules
- [ ] **v0.3 (infrastructure as code + CI/CD):** Terraform for all resources, GitHub Actions to test and deploy on every push
- [ ] **v0.4 (multi-region):** checker in 3 regions (e.g. Central India, West Europe, East US) to tell "down everywhere" from "down in one region"; Front Door + WAF rate limiting
- [ ] Ideas: keyword checks ("page must contain …"), Telegram alerts, maintenance windows, data rollups for long-term history

## Configuration

All settings are environment variables (Function App settings on Azure). See [`backend/cloudpulse/config.py`](backend/cloudpulse/config.py).

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | SQLite | Azure SQL: `mssql+pyodbc://…?driver=ODBC+Driver+18+for+SQL+Server` |
| `PUBLIC_BASE_URL` | `http://localhost:8090` | Website address used in alert links |
| `CLOUDPULSE_REGION` | `local` | Stored on every check result |
| `FAILURES_TO_OPEN_INCIDENT` | `2` | Failed checks in a row before an outage opens |
| `ACS_CONNECTION_STRING`, `ACS_SENDER_ADDRESS` | – | Email via Azure Communication Services (Key Vault reference) |
| `IP_HASH_SALT` | – | **Set a random value in production** |
| `ALLOW_PRIVATE_TARGETS` | `false` | Never enable in the cloud |
