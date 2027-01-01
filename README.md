# Sentinel — Autonomous Security Operations (SOC) Agent

![Status](https://img.shields.io/badge/status-active%20prototype-38bdf8)
![Backend](https://img.shields.io/badge/backend-FastAPI%20%7C%20Python%203.12-009688)
![Frontend](https://img.shields.io/badge/frontend-React%2018%20%7C%20Vite-61dafb)
![Security](https://img.shields.io/badge/policy-human--in--the--loop-34d399)
![Framework](https://img.shields.io/badge/mapping-MITRE%20ATT%26CK-f97316)

**Sentinel** is an autonomous, policy-gated **Security Operations Center (SOC) agent** built for startups, indie developers, and small engineering teams that lack dedicated 24/7 security analysts.

It ingests application, server, firewall, and authentication telemetry; detects suspicious behavior using deterministic rules and statistical anomalies; enriches IPs with threat intelligence; correlates multi-stage attacks into prioritized incidents; generates plain-English AI investigation reports; and executes **human-approved, reversible** response playbooks with an immutable audit trail.

---

## Table of Contents

- [Why Sentinel? (Real-World Problem)](#why-sentinel-real-world-problem)
- [Core Safety Invariant](#core-safety-invariant)
- [Architecture & Pipeline](#architecture--pipeline)
- [Key Features](#key-features)
- [Example Simulated Incident](#example-simulated-incident)
- [MITRE ATT&CK Detection Rules](#mitre-attck-detection-rules)
- [Integrating Sentinel Into Your Applications](#integrating-sentinel-into-your-applications)
- [Project Structure](#project-structure)
- [Quickstart](#quickstart)
- [Environment Configuration](#environment-configuration)
- [API Reference](#api-reference)
- [Current Limitations (MVP Scope)](#current-limitations-mvp-scope)
- [Detailed Future Roadmap](#detailed-future-roadmap)
- [Branching Possibilities](#branching-possibilities)
- [Git Branching Strategy](#git-branching-strategy)

---

## Why Sentinel? (Real-World Problem)

Enterprise SIEM and SOAR platforms (Splunk, Microsoft Sentinel, CrowdStrike) are powerful—but expensive, complex to operate, and designed for large security teams. Small businesses and developer teams are typically left with raw logs and no practical way to answer:

- *Is someone brute-forcing our login endpoint right now?*
- *Was that login from another country legitimate or a stolen credential?*
- *Which alerts are actually part of the same attack?*
- *What should we do first—without accidentally locking out real users or admins?*

Sentinel bridges that gap with a lightweight, self-hostable SOC agent that runs locally with zero external dependencies and scales up via Docker Compose.

---

## Core Safety Invariant

> **An LLM can NEVER independently execute destructive security actions.**

All AI-generated recommendations and playbook triggers pass through `backend/app/policy_engine.py`, which deterministically enforces:

1. **Strict Action Allowlist** — Only explicitly defined actions (`suspend_account`, `block_ip`, `revoke_sessions`, `require_password_reset`, `create_alert_ticket`) are permitted.
2. **Mandatory Human Approval** — Medium- and high-risk actions are always queued in `pending_approval` status until an administrator approves or rejects them.
3. **Hard Target Guardrails** — Protected break-glass/system accounts (`root`, `breakglass-admin`, `sentinel-system`) and loopback IPs (`127.0.0.1`, `::1`) cannot be modified or blocked by automated playbooks.
4. **Reversibility by Design** — Account suspensions, password-reset flags, and IP blocks can be rolled back from the **Approvals** or **Enforcement State** views.
5. **Immutable Audit Trail** — Every proposal, policy check (pass/deny), approval, rejection, execution, and rollback is recorded in `AuditEvent`.

---

## Architecture & Pipeline

### Event-to-Action Pipeline

```mermaid
flowchart LR
  A["Logs: Auth / API / Server / Firewall"] --> B["FastAPI Ingestion & OpenSearch"]
  B --> C["Threat Intel Enrichment"]
  C --> D["Detection Rules + Statistical Anomaly"]
  D --> E["Incident Correlation & Risk Scoring (0-100)"]
  E --> F["AI Investigator Explanation"]
  F --> G["Deterministic Policy Engine"]
  G --> H{"Human Admin Approval"}
  H -->|Approve| I["Execute Reversible Playbook"]
  H -->|Reject| J["Record Rejection"]
  I --> K["Immutable Audit Trail"]
  J --> K
```

### Stack Components

| Layer | Technology | Local Mode | Production / Docker Mode |
|-------|------------|------------|--------------------------|
| **API & Orchestration** | Python 3.12 + FastAPI | `uvicorn` | Containerized FastAPI |
| **Database** | SQLAlchemy ORM | Zero-config SQLite | PostgreSQL 16 |
| **Log Search & Indexing** | `search_index.py` | DB-backed local search | OpenSearch 2.17 |
| **Background Jobs** | `tasks.py` | In-process execution | Celery + Redis 7 |
| **Threat Intelligence** | `threat_intel.py` | Built-in offline feed + GeoIP heuristics | Optional live AbuseIPDB API |
| **AI Investigation** | `ai_investigator.py` | Evidence-grounded deterministic analyst | Gemini or OpenAI API |
| **SOC Dashboard** | React 18 + Vite | `localhost:5173` | Nginx-served static build |

---

## Key Features

- **Multi-Source Log Ingestion**: Single (`POST /api/logs/ingest`) and batch (`POST /api/logs/ingest/batch`) endpoints for auth, API, server, and firewall logs.
- **Detection Engine**: Deterministic threshold rules paired with statistical anomaly detection (24-hour IP baseline z-score + 4xx/5xx error rate).
- **IP Reputation & Threat Intelligence**: Flags Tor exit nodes, VPN exits, known scanners, and internal RFC1918 addresses, cached in `ThreatIntelCache`.
- **Incident Correlation & Prioritization**: Groups related events by user, IP, and rolling time window into a unified incident with a deterministic 0–100 risk score.
- **AI-Generated Investigations**: Produces concise technical narratives, confidence levels, and remediation checklists grounded strictly in correlated evidence.
- **Human-in-the-Loop Playbooks**: Queue, approve, reject, execute, and roll back containment actions with policy-check transparency.
- **Built-In Attack Simulator**: Fire realistic multi-stage scenarios (`brute_force_geo`, `api_abuse`, `priv_esc_probe`, `protected_target_test`, `baseline_traffic`) directly from the UI or API.
- **SOC Command Center UI**: Dark-mode React dashboard with **Overview**, **Incidents**, **Approvals**, **Log Explorer**, **Rules & Playbooks**, **Enforcement State**, **Audit Trail**, and **Attack Simulator**.

---

## Example Simulated Incident

**Scenario:** `brute_force_geo` (High / Critical Severity)

1. Six failed login attempts hit `/api/v1/auth/login` for `alex.chen` from Tor exit node `185.220.101.42`.
2. A successful login follows from an unusual location (`Frankfurt, DE` vs baseline `San Francisco, US`).
3. Sentinel enriches `185.220.101.42` (reputation score `94/100`, `tor_exit_node`).
4. The correlation engine merges all events into a single multi-stage incident mapped to `T1110.001`, `T1078`, and `T1190`.
5. The AI Investigator explains the compromise sequence and recommends temporary account suspension and IP blocking.
6. The deterministic policy engine verifies the target is not protected and queues the actions for human approval.
7. An admin clicks **Approve & Execute** — Sentinel suspends `alex.chen` (or blocks the IP) and logs every step in the audit trail.
8. If it turns out to be legitimate travel, the admin clicks **Rollback** to restore access immediately.

---

## MITRE ATT&CK Detection Rules

| Rule ID | Rule Name | Tactic | Technique | Default Threshold | Severity |
|---------|-----------|--------|-----------|-------------------|----------|
| `rule-brute-force` | Brute-Force Authentication Attempts | Credential Access | `T1110.001` | 5 failed logins / 15m | High |
| `rule-unusual-location` | Unusual Login Location / Travel Anomaly | Initial Access | `T1078` | Country mismatch vs baseline | High |
| `rule-api-anomaly` | Statistical API Activity Anomaly | Discovery | `T1046` | 8 reqs / 10m (z-score ≥ 2 or ≥ 45% errors) | High / Critical |
| `rule-malicious-ip` | Known Malicious IP / Threat Intel Hit | Initial Access | `T1190` | Reputation score ≥ 70 | Critical |
| `rule-priv-esc` | Privilege Escalation / Admin Probe | Privilege Escalation | `T1548` | 2 unauthorized probes / 20m | High |

Rules can be toggled live from the **Rules & Playbooks** page or updated via `PATCH /api/rules/{id}`.

---

## Integrating Sentinel Into Your Applications

Any application (Node.js, Python, Go, Java, Next.js, Django, Express, etc.) can stream events to Sentinel over HTTP.

### 1. Send a Single Event

```bash
curl -X POST http://127.0.0.1:8000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "source": "auth",
    "event_type": "login_failed",
    "severity": "medium",
    "source_ip": "185.220.101.42",
    "username": "alex.chen",
    "endpoint": "/api/login",
    "http_method": "POST",
    "status_code": 401,
    "geo_country": "DE",
    "geo_city": "Frankfurt",
    "message": "Invalid credentials"
  }'
```

### 2. Batch Shipping from Log Collectors / Middleware

For higher throughput, send arrays to `POST /api/logs/ingest/batch` from **Fluent Bit**, **Vector**, **Logstash**, or your backend middleware:

```json
{
  "events": [
    {
      "source": "api",
      "event_type": "api_request",
      "source_ip": "45.142.212.91",
      "endpoint": "/api/v1/admin/config",
      "status_code": 403
    }
  ]
}
```

### 3. Wiring Real Enforcement Actions

In the MVP, `backend/app/playbooks.py` updates Sentinel's internal `ManagedAccount` and `BlockedIP` tables. To enforce actions against real infrastructure, extend the executor functions in `playbooks.py`:

| Playbook Action | Real-World Integration Target |
|-----------------|-------------------------------|
| `suspend_account` | Auth0, Clerk, Cognito, Firebase Auth, Keycloak, or internal DB |
| `block_ip` | Cloudflare WAF, AWS WAF, Nginx deny list, or Kubernetes NetworkPolicy |
| `revoke_sessions` | Redis session store, OAuth2 token revocation endpoint, JWT blocklist |
| `require_password_reset` | Identity provider forced-reset flag + email notification |
| `create_alert_ticket` | Jira, Linear, GitHub Issues, PagerDuty, or Slack |

---

## Project Structure

```text
sentinel/
├── backend/
│   ├── app/
│   │   ├── main.py             # FastAPI routes, CORS & startup seeding
│   │   ├── config.py           # Environment settings & safety guardrails
│   │   ├── models.py           # SQLAlchemy ORM schema
│   │   ├── schemas.py          # Pydantic request/response models
│   │   ├── database.py         # Engine setup & default rules/playbooks/accounts
│   │   ├── detection.py        # Deterministic & statistical detection engine
│   │   ├── threat_intel.py     # IP reputation cache + optional AbuseIPDB hook
│   │   ├── correlation.py      # Incident correlation & 0-100 risk scoring
│   │   ├── ai_investigator.py  # Gemini / OpenAI + deterministic fallback analyst
│   │   ├── policy_engine.py    # Action allowlist & protected-account guardrails
│   │   ├── playbooks.py        # Approval, execution, rejection & rollback logic
│   │   ├── search_index.py     # OpenSearch indexing adapter with local fallback
│   │   ├── tasks.py            # Celery + Redis background task definitions
│   │   └── simulator.py        # Built-in multi-stage attack scenarios
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── App.jsx             # SOC Command Center multi-view dashboard
│   │   ├── api.js              # Typed REST client wrapper
│   │   ├── index.css           # Dark SOC design tokens & layout
│   │   └── main.jsx            # React entrypoint
│   ├── Dockerfile
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── docker-compose.yml          # PostgreSQL + Redis + OpenSearch + API + Worker + UI
├── .env.example
└── README.md
```

---

## Quickstart

### Option A: Local Zero-Config Mode (Fastest)

**Terminal 1 — Backend**
```powershell
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
- API Docs (Swagger): `http://127.0.0.1:8000/docs`

**Terminal 2 — Frontend**
```powershell
cd frontend
npm install
npm run dev
```
- SOC Dashboard: `http://localhost:5173`

> On first launch, Sentinel automatically initializes the database, loads default detection rules & playbooks, and seeds baseline telemetry plus one high-severity correlated incident so the dashboard is immediately interactive.

### Option B: Full-Stack Docker Compose

Runs **PostgreSQL**, **Redis**, **OpenSearch**, **FastAPI**, **Celery worker**, and **React (Nginx)**:

```bash
cp .env.example .env
docker compose up --build
```

---

## Environment Configuration

Copy `.env.example` to `.env` and configure any optional services:

| Variable | Default | Purpose |
|----------|---------|---------|
| `DATABASE_URL` | `sqlite:///./sentinel.db` | PostgreSQL connection string for production |
| `REDIS_URL` | *(unset)* | Enables Celery/Redis async worker pipeline |
| `OPENSEARCH_URL` | *(unset)* | Enables live OpenSearch log indexing |
| `OPENSEARCH_INDEX` | `sentinel-logs` | Target OpenSearch index name |
| `GEMINI_API_KEY` | *(unset)* | Enables Gemini for AI incident investigations |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model override |
| `OPENAI_API_KEY` | *(unset)* | Enables OpenAI for AI incident investigations |
| `OPENAI_MODEL` | `gpt-4o-mini` | OpenAI model override |
| `ABUSEIPDB_API_KEY` | *(unset)* | Enables live AbuseIPDB reputation lookups |
| `PROTECTED_ACCOUNTS` | `root,breakglass-admin,sentinel-system` | Accounts blocked from automated modification |
| `CORS_ORIGINS` | `http://localhost:5173,...` | Allowed dashboard origins |

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Infrastructure, database, LLM & safety-mode status |
| `GET` | `/api/dashboard/stats` | KPIs, timeline velocity buckets, MITRE coverage, top incidents |
| `POST` | `/api/logs/ingest` | Ingest a single event and run detection/correlation |
| `POST` | `/api/logs/ingest/batch` | Ingest multiple events in one request |
| `GET` | `/api/logs` | Search and filter logs (`q`, `source`, `severity`, `limit`) |
| `GET` | `/api/incidents` | List correlated incidents (filterable by `status`, `severity`) |
| `GET` | `/api/incidents/{id}` | Full incident details with events, threat intel & actions |
| `PATCH` | `/api/incidents/{id}/status` | Update incident lifecycle status |
| `POST` | `/api/incidents/{id}/investigate` | Re-run AI investigation on updated evidence |
| `GET` | `/api/actions` | List queued, approved, executed, rejected & blocked actions |
| `POST` | `/api/actions/{id}/approve` | Admin approves & executes a policy-passing action |
| `POST` | `/api/actions/{id}/reject` | Admin rejects a proposed action |
| `POST` | `/api/actions/{id}/rollback` | Revert a reversible executed action |
| `GET` | `/api/rules` | List all MITRE-mapped detection rules |
| `PATCH` | `/api/rules/{id}` | Enable/disable a rule or tune threshold/window |
| `GET` | `/api/playbooks` | List configured response playbooks |
| `GET` | `/api/threat-intel/{ip}` | Look up or enrich IP reputation |
| `GET` | `/api/accounts` | List managed accounts and enforcement status |
| `POST` | `/api/accounts/{username}/restore` | Manually restore a suspended/flagged account |
| `GET` | `/api/blocked-ips` | List blocked IP addresses |
| `POST` | `/api/blocked-ips/{ip}/unblock` | Manually unblock an IP |
| `GET` | `/api/audit` | Retrieve immutable chronological audit trail |
| `GET` | `/api/mitre/matrix` | MITRE ATT&CK tactic/technique coverage & detection counts |
| `POST` | `/api/simulate/{scenario}` | Trigger a built-in attack or baseline scenario |

---

## Current Limitations (MVP Scope)

To be transparent about where Sentinel stands today:
- **No built-in dashboard auth/RBAC yet** — Protect it behind a VPN/reverse proxy or add SSO/JWT before exposing publicly.
- **No API-key auth on `/api/logs/ingest` yet** — Required before accepting internet-facing telemetry.
- **Simulated enforcement layer** — Actions modify Sentinel's internal DB tables until connected to real IdP/WAF webhooks.
- **Small offline threat feed** — Set `ABUSEIPDB_API_KEY` for live global IP reputation.

---

## Detailed Future Roadmap

### Phase 1 — Production Hardening (Security & Auth)
- **Ingestion API Keys**: Scoped, rotatable API keys (`X-Sentinel-Key`) with per-tenant rate limiting and HMAC payload signing.
- **Dashboard Auth & RBAC**: JWT/OIDC login (Google/GitHub/Okta SSO) with roles:
  - `viewer` — Read-only access to dashboards and logs
  - `analyst` — Investigate incidents, tune rules, submit action proposals
  - `admin` — Approve, execute, and roll back high-risk playbooks
- **Two-Person Rule (Dual Control)**: Require two distinct admins to approve critical actions (e.g., global IP-range blocks or VIP account suspensions).
- **Tamper-Evident Audit Chain**: Hash-chain each `AuditEvent` (`prev_hash` + `SHA-256`) so unauthorized DB edits are immediately detectable.
- **Comprehensive Test Suite**: Pytest unit/integration suite, frontend Vitest/Playwright tests, CI workflow (GitHub Actions), and Grafana k6 load/breakpoint tests (`crashtest.js`) for ingestion throughput.

### Phase 2 — Real-World Integrations (Ecosystem Connectors)
- **Outbound Alerting & ChatOps**: Slack, Discord, Microsoft Teams, email, and PagerDuty notifications with **interactive Approve / Reject buttons**.
- **Real Enforcement Connectors**:
  - *Identity Providers:* Auth0, Clerk, AWS Cognito, Firebase Auth, Okta, Keycloak
  - *WAF & Edge:* Cloudflare, AWS WAF, Vercel Firewall, Nginx/Fail2ban webhook agents
  - *Ticketing:* Linear, Jira, GitHub Issues
- **Multi-Source Threat Intelligence**: AlienVault OTX, GreyNoise, Shodan, VirusTotal, AbuseIPDB, and STIX/TAXII feeds with TTL-based caching.
- **Log Collector Templates**: Ready-to-drop configs for Fluent Bit, Vector, Logstash, OpenTelemetry (OTLP), and AWS CloudTrail / CloudWatch.
- **Drop-In App Middleware / SDKs**: Lightweight packages for FastAPI, Express/Next.js, Django, and Go that emit structured auth/API events automatically.

### Phase 3 — Advanced Detection, ML & Real-Time Streaming
- **Streaming Dashboard Updates**: Replace 15s polling with WebSockets / Server-Sent Events (SSE) for instant alert pop-ins and live log tailing.
- **Detection-as-Code (Sigma Rules)**: Import/export community **Sigma** YAML rules and version-control custom detections in Git.
- **True ML Anomaly Detection**: Move beyond z-score rules to per-user/per-endpoint behavioral baselines using Isolation Forest / EWMA seasonality models and impossible-travel haversine velocity checks.
- **Graph-Based Attack Correlation**: Model relationships (`User ↔ IP ↔ Session ↔ Endpoint ↔ ASN`) to catch distributed low-and-slow credential stuffing across rotating IPs.
- **AI Investigation Upgrades**: RAG over past resolved incidents, runbooks, and internal asset inventory (so the AI knows which services are production-critical), with strict citation of log IDs and zero hallucinated evidence.

### Phase 4 — Scale, Compliance & Enterprise Readiness
- **Multi-Tenancy**: Complete workspace isolation (`org_id`) so one Sentinel deployment can monitor multiple apps, clients, or environments.
- **Retention & Archival Policies**: Hot storage (OpenSearch/Postgres) → cold storage (S3/GCS Parquet) with configurable TTLs.
- **Compliance Reporting**: One-click evidence packs mapping audit trails and incident SLAs (MTTD, MTTR) to **SOC 2**, **ISO 27001**, **HIPAA**, and **GDPR** requirements.
- **Kubernetes Helm Chart & Terraform Module**: Production-ready manifests with HPA autoscaling, secrets management, and NetworkPolicies.

---

## Branching Possibilities

Because Sentinel separates **ingestion**, **detection**, **AI investigation**, **policy**, and **execution**, it can easily branch into specialized products or parallel variants:

| Branch / Variant | Focus | Who It's For | Key Additions |
|------------------|-------|--------------|---------------|
| **1. `sentinel-cloud` (Multi-Tenant SaaS)** | Hosted SOC-as-a-Service | Startups & SMBs | Tenant isolation, billing/quotas, self-serve API keys, hosted connectors |
| **2. `sentinel-fraud` (App Abuse & Fraud Shield)** | Business-logic abuse | FinTech & e-commerce | Promo-code abuse, payment velocity checks, account takeover (ATO), bot-score integration |
| **3. `sentinel-k8s` (Cloud-Native Sensor)** | Runtime & infra security | DevOps / Platform teams | Falco/eBPF syscall ingestion, Kubernetes audit logs, pod quarantine playbooks |
| **4. `sentinel-ai-guard` (LLM / Agent Security)** | AI app protection | Teams shipping LLM apps | Prompt-injection detection, excessive token-burn anomaly alerts, PII leak scanning |
| **5. `sentinel-compliance` (Audit Copilot)** | GRC & evidence automation | Regulated startups | Continuous SOC 2/ISO control checks, SLA tracking, automated PDF/CSV auditor exports |
| **6. `sentinel-purple` (Red/Blue Training Lab)** | Education & tabletop exercises | Students & security teams | Expanded ATT&CK scenarios, scoring rubric, replayable incident timelines |
| **7. `sentinel-edge` (Lightweight Single-Binary / Agent)** | Minimal footprint | Self-hosters & homelabs | Go/Rust collector agent, embedded DuckDB/SQLite, webhook-only alerting |
| **8. `sentinel-sdk` (Embeddable Library)** | In-app security module | Solo devs / monolithic apps | Drop-in FastAPI/Express middleware with zero separate infrastructure |

---

## Git Branching Strategy

For evolving this repository cleanly:

- `main` — Stable, runnable baseline (local zero-config + Docker Compose always verified).
- `feat/<name>` — New capabilities (e.g., `feat/api-key-auth`, `feat/slack-approvals`, `feat/sigma-rules`, `feat/websocket-stream`).
- `fix/<name>` — Bug fixes and rule-tuning corrections.
- `sec/<name>` — Security hardening (e.g., `sec/audit-hash-chain`, `sec/rbac-jwt`).
- `docs/<name>` — Documentation, architecture diagrams, and integration guides.
- `exp/<variant>` — Exploratory product branches (e.g., `exp/ai-guard`, `exp/k8s-sensor`, `exp/multi-tenant`).

```bash
# Example workflow
git checkout -b feat/api-key-auth
# ... implement and verify ...
git commit -m "feat: add X-Sentinel-Key authentication for log ingestion"
git push -u origin feat/api-key-auth
```

---

## License

Add your preferred license (e.g., MIT or Apache 2.0) before public release.
