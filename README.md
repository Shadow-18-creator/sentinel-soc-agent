# Sentinel — Autonomous Security Operations Agent

Sentinel is a full-stack Security Operations Center (SOC) agent that monitors application, server, and authentication telemetry, detects suspicious activity using deterministic rules and statistical anomaly checks, enriches IPs with threat intelligence, correlates multi-stage incidents, generates AI-assisted explanations, and executes **human-approved, policy-gated, reversible** response playbooks.

## Core Safety Invariant

> **An LLM can never independently execute destructive security actions.**
> All response recommendations pass through `backend/app/policy_engine.py`, which enforces:
> - A strict action allowlist
> - Mandatory human admin approval for medium/high-risk actions (`suspend_account`, `block_ip`, `revoke_sessions`, `require_password_reset`)
> - Hard guardrails protecting break-glass/system accounts (`root`, `breakglass-admin`, `sentinel-system`) and loopback IPs
> - Immutable audit logging for every proposal, policy check, approval, rejection, execution, and rollback

## Architecture

- **Backend (`backend/`)**: Python + FastAPI + SQLAlchemy (PostgreSQL in Docker/prod, zero-config SQLite fallback locally)
- **Detection Engine (`backend/app/detection.py`)**: Brute-force login, unusual geography/travel anomaly, statistical API activity anomaly (z-score + error rate), known malicious IP, privilege escalation probes — all mapped to **MITRE ATT&CK** tactics & technique IDs
- **Threat Intelligence (`backend/app/threat_intel.py`)**: Local offline enrichment DB (Tor exits, VPNs, known scanners, GeoIP, RFC1918 detection) + optional live AbuseIPDB API hook
- **Incident Correlation (`backend/app/correlation.py`)**: Connects related alerts by user/IP/time window into unified incidents with deterministic risk scoring (0–100)
- **AI Investigator (`backend/app/ai_investigator.py`)**: Gemini / OpenAI support with an evidence-grounded deterministic fallback analyst so it works out of the box with no API keys
- **Playbooks & Audit (`backend/app/playbooks.py`)**: Reversible enforcement (`suspend_account` / `restore`, `block_ip` / `unblock`, `require_password_reset`) with full audit trail
- **Background Workers & Search (`tasks.py`, `search_index.py`)**: Ready for Celery + Redis and OpenSearch in Docker Compose, with automatic in-process fallbacks locally
- **Attack Simulator (`backend/app/simulator.py`)**: Interactive multi-stage attack scenarios
- **Frontend (`frontend/`)**: React + Vite SOC Command Center dashboard

## Quickstart (Local Zero-Config Mode)

### 1. Start Backend
```powershell
cd sentinel\backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
API docs: `http://127.0.0.1:8000/docs`

### 2. Start Frontend
```powershell
cd sentinel\frontend
npm install
npm run dev
```
SOC Dashboard: `http://localhost:5173`

## Full Stack Deployment (Docker Compose)

Runs PostgreSQL, Redis, OpenSearch, FastAPI backend, Celery worker, and React dashboard:
```bash
cd sentinel
cp .env.example .env
docker compose up --build
```

## Key API Endpoints

- `GET /api/health` — Infrastructure & safety mode status
- `GET /api/dashboard/stats` — KPIs, timeline buckets, MITRE coverage, top incidents
- `POST /api/logs/ingest` & `POST /api/logs/ingest/batch` — Ingest application/auth/server logs
- `GET /api/logs` — Search & filter logs
- `GET /api/incidents` / `GET /api/incidents/{id}` / `POST /api/incidents/{id}/investigate`
- `GET /api/actions` / `POST /api/actions/{id}/approve` / `POST /api/actions/{id}/reject` / `POST /api/actions/{id}/rollback`
- `GET /api/rules` / `PATCH /api/rules/{id}` — Manage MITRE-mapped detection rules
- `GET /api/playbooks` — View deterministic response playbooks
- `GET /api/accounts` / `POST /api/accounts/{username}/restore`
- `GET /api/blocked-ips` / `POST /api/blocked-ips/{ip}/unblock`
- `GET /api/threat-intel/{ip}` — IP reputation & enrichment lookup
- `GET /api/audit` — Immutable audit ledger
- `POST /api/simulate/{scenario}` — Run `brute_force_geo`, `api_abuse`, `priv_esc_probe`, `protected_target_test`, or `baseline_traffic`
