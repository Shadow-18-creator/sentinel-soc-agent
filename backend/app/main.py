from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc
from sqlalchemy.orm import Session

from .ai_investigator import investigate_incident
from .config import settings
from .correlation import correlate_hits
from .database import SessionLocal, get_db, init_db
from .detection import evaluate_event
from .models import (
    ActionRequest,
    AuditEvent,
    BlockedIP,
    DetectionRule,
    Incident,
    LogEvent,
    ManagedAccount,
    Playbook,
    ThreatIntelCache,
)
from .playbooks import approve_and_execute, reject_action, rollback_action
from .schemas import (
    AdminDecisionPayload,
    BatchLogIngestPayload,
    IncidentStatusUpdate,
    LogIngestPayload,
    RuleUpdatePayload,
)
from .search_index import search_adapter
from .simulator import build_scenario_events
from .threat_intel import check_ip_reputation


def _serialize_event(e: LogEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        "source": e.source,
        "event_type": e.event_type,
        "severity": e.severity,
        "source_ip": e.source_ip,
        "username": e.username,
        "endpoint": e.endpoint,
        "http_method": e.http_method,
        "status_code": e.status_code,
        "geo_country": e.geo_country,
        "geo_city": e.geo_city,
        "user_agent": e.user_agent,
        "message": e.message,
        "raw_payload": e.raw_payload or {},
        "indexed_in_opensearch": bool(e.indexed_in_opensearch),
    }


def _serialize_action(a: ActionRequest) -> dict[str, Any]:
    return {
        "id": a.id,
        "incident_id": a.incident_id,
        "playbook_id": a.playbook_id,
        "action_type": a.action_type,
        "target": a.target,
        "target_type": a.target_type,
        "status": a.status,
        "risk_level": a.risk_level,
        "reversible": bool(a.reversible),
        "requested_by": a.requested_by,
        "approved_by": a.approved_by,
        "rejected_by": a.rejected_by,
        "policy_check_passed": bool(a.policy_check_passed),
        "policy_notes": a.policy_notes,
        "reason": a.reason,
        "rollback_note": a.rollback_note,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "decided_at": a.decided_at.isoformat() if a.decided_at else None,
        "executed_at": a.executed_at.isoformat() if a.executed_at else None,
        "rolled_back_at": a.rolled_back_at.isoformat() if a.rolled_back_at else None,
    }


def _serialize_incident(inc: Incident, include_events: bool = False, db: Session | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": inc.id,
        "title": inc.title,
        "summary": inc.summary,
        "severity": inc.severity,
        "risk_score": inc.risk_score,
        "status": inc.status,
        "rule_ids": inc.rule_ids or [],
        "mitre_tactics": inc.mitre_tactics or [],
        "mitre_techniques": inc.mitre_techniques or [],
        "affected_user": inc.affected_user,
        "affected_ips": inc.affected_ips or [],
        "event_count": inc.event_count,
        "first_seen": inc.first_seen.isoformat() if inc.first_seen else None,
        "last_seen": inc.last_seen.isoformat() if inc.last_seen else None,
        "ai_explanation": inc.ai_explanation,
        "ai_remediation": inc.ai_remediation or [],
        "ai_confidence": inc.ai_confidence,
        "ai_provider": inc.ai_provider,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "action_requests": [_serialize_action(a) for a in inc.action_requests],
    }
    if include_events:
        sorted_events = sorted(inc.events, key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc))
        data["events"] = [_serialize_event(e) for e in sorted_events]
        if db is not None:
            data["threat_intel"] = [
                {
                    "ip": rec.ip,
                    "reputation_score": rec.reputation_score,
                    "category": rec.category,
                    "country": rec.country,
                    "city": rec.city,
                    "isp": rec.isp,
                    "is_tor": rec.is_tor,
                    "is_vpn": rec.is_vpn,
                    "is_known_malicious": rec.is_known_malicious,
                    "source": rec.source,
                    "notes": rec.notes,
                }
                for ip in (inc.affected_ips or [])
                if (rec := db.get(ThreatIntelCache, ip)) is not None
            ]
    return data


def _ingest_single(db: Session, payload: LogIngestPayload) -> dict[str, Any]:
    ts = payload.timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    event = LogEvent(
        id=f"evt-{uuid.uuid4().hex[:10]}",
        timestamp=ts,
        source=payload.source,
        event_type=payload.event_type,
        severity=payload.severity,
        source_ip=payload.source_ip,
        username=payload.username,
        endpoint=payload.endpoint,
        http_method=payload.http_method,
        status_code=payload.status_code,
        geo_country=payload.geo_country,
        geo_city=payload.geo_city,
        user_agent=payload.user_agent,
        message=payload.message,
        raw_payload=payload.raw_payload or payload.model_dump(mode="json"),
    )
    event.indexed_in_opensearch = search_adapter.index_event(event)
    db.add(event)
    db.commit()
    db.refresh(event)

    intel = check_ip_reputation(db, event.source_ip)
    hits = evaluate_event(db, event, intel)
    incidents = correlate_hits(db, event, hits, intel)

    return {
        "event_id": event.id,
        "hits": len(hits),
        "incidents_updated": [i.id for i in incidents],
        "intel_score": intel.reputation_score if intel else None,
    }


def _seed_initial_demo_data() -> None:
    """Seed baseline logs + 1 realistic high-severity incident on first empty startup."""
    with SessionLocal() as db:
        if db.query(LogEvent).count() > 0:
            return
        for raw in build_scenario_events("baseline_traffic"):
            _ingest_single(db, LogIngestPayload(**raw))
        for raw in build_scenario_events("brute_force_geo"):
            _ingest_single(db, LogIngestPayload(**raw))


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    _seed_initial_demo_data()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Autonomous Security Operations Agent with deterministic policy enforcement and human-in-the-loop playbooks.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "database": "postgresql" if "postgres" in settings.DATABASE_URL else "sqlite-local",
        "opensearch": "connected" if search_adapter.enabled else "local-fallback",
        "redis_celery": "configured" if settings.REDIS_URL else "in-process-fallback",
        "llm_provider": (
            f"gemini:{settings.GEMINI_MODEL}"
            if settings.GEMINI_API_KEY
            else (f"openai:{settings.OPENAI_MODEL}" if settings.OPENAI_API_KEY else "deterministic-analyst")
        ),
        "human_approval_enforced": True,
        "counts": {
            "logs": db.query(LogEvent).count(),
            "incidents": db.query(Incident).count(),
            "pending_approvals": db.query(ActionRequest).filter(ActionRequest.status == "pending_approval").count(),
        },
    }


@app.get("/api/dashboard/stats")
def dashboard_stats(db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    events = db.query(LogEvent).all()
    incidents = db.query(Incident).all()
    pending_actions = db.query(ActionRequest).filter(ActionRequest.status == "pending_approval").count()
    executed_actions = db.query(ActionRequest).filter(ActionRequest.status == "executed").count()
    blocked_ips = db.query(BlockedIP).filter(BlockedIP.active.is_(True)).count()
    suspended_accounts = db.query(ManagedAccount).filter(ManagedAccount.status == "suspended").count()

    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for inc in incidents:
        severity_breakdown[inc.severity] = severity_breakdown.get(inc.severity, 0) + 1

    # Hourly/minute timeline buckets over last 12 slots (5-min buckets)
    buckets = []
    for i in range(11, -1, -1):
        slot_end = now - timedelta(minutes=i * 2)
        slot_start = slot_end - timedelta(minutes=2)
        count = 0
        suspicious = 0
        for ev in events:
            ets = ev.timestamp
            if ets.tzinfo is None:
                ets = ets.replace(tzinfo=timezone.utc)
            if slot_start <= ets <= slot_end:
                count += 1
                if ev.severity in {"medium", "high", "critical"} or ev.event_type in {"login_failed", "unauthorized_access"}:
                    suspicious += 1
        buckets.append({
            "label": slot_end.strftime("%H:%M"),
            "total": count,
            "suspicious": suspicious,
        })

    source_breakdown: dict[str, int] = {}
    for ev in events:
        source_breakdown[ev.source] = source_breakdown.get(ev.source, 0) + 1

    tactic_counts: dict[str, int] = {}
    for inc in incidents:
        for t in inc.mitre_tactics or []:
            tactic_counts[t] = tactic_counts.get(t, 0) + 1

    open_incidents = [i for i in incidents if i.status in {"open", "investigating"}]
    avg_risk = round(sum(i.risk_score for i in open_incidents) / len(open_incidents)) if open_incidents else 0

    return {
        "kpis": {
            "total_logs": len(events),
            "active_incidents": len(open_incidents),
            "total_incidents": len(incidents),
            "pending_approvals": pending_actions,
            "executed_actions": executed_actions,
            "blocked_ips": blocked_ips,
            "suspended_accounts": suspended_accounts,
            "avg_risk_score": avg_risk,
        },
        "severity_breakdown": severity_breakdown,
        "source_breakdown": source_breakdown,
        "tactic_counts": tactic_counts,
        "timeline": buckets,
        "top_incidents": [
            _serialize_incident(i)
            for i in sorted(incidents, key=lambda x: (x.risk_score, x.last_seen or now), reverse=True)[:5]
        ],
    }


@app.post("/api/logs/ingest")
def ingest_log(payload: LogIngestPayload, db: Session = Depends(get_db)):
    return _ingest_single(db, payload)


@app.post("/api/logs/ingest/batch")
def ingest_batch(payload: BatchLogIngestPayload, db: Session = Depends(get_db)):
    results = [_ingest_single(db, item) for item in payload.events]
    return {"ingested": len(results), "results": results}


@app.get("/api/logs")
def list_logs(
    q: str = Query(default=""),
    source: str = Query(default=""),
    severity: str = Query(default=""),
    limit: int = Query(default=120, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(LogEvent)
    if source:
        query = query.filter(LogEvent.source == source)
    if severity:
        query = query.filter(LogEvent.severity == severity)
    events = query.order_by(desc(LogEvent.timestamp)).limit(limit).all()

    if q.strip():
        needle = q.strip().lower()
        events = [
            e
            for e in events
            if needle in (e.message or "").lower()
            or needle in (e.source_ip or "").lower()
            or needle in (e.username or "").lower()
            or needle in (e.endpoint or "").lower()
            or needle in (e.event_type or "").lower()
        ]
    return {"items": [_serialize_event(e) for e in events], "total": len(events)}


@app.get("/api/incidents")
def list_incidents(
    status: str = Query(default=""),
    severity: str = Query(default=""),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    if severity:
        query = query.filter(Incident.severity == severity)
    items = query.order_by(desc(Incident.risk_score), desc(Incident.last_seen)).all()
    return {"items": [_serialize_incident(i) for i in items], "total": len(items)}


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _serialize_incident(inc, include_events=True, db=db)


@app.patch("/api/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
):
    valid = {"open", "investigating", "contained", "resolved", "false_positive"}
    if payload.status not in valid:
        raise HTTPException(status_code=400, detail=f"Status must be one of {sorted(valid)}")
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    prev = inc.status
    inc.status = payload.status
    db.add(
        AuditEvent(
            id=f"aud-{uuid.uuid4().hex[:10]}",
            actor="soc-admin",
            actor_type="human_admin",
            action="incident_status_updated",
            target=inc.id,
            incident_id=inc.id,
            outcome="success",
            details={"from": prev, "to": payload.status},
        )
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc, include_events=True, db=db)


@app.post("/api/incidents/{incident_id}/investigate")
def rerun_investigation(incident_id: str, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    intel_records = [
        rec for ip in (inc.affected_ips or []) if (rec := db.get(ThreatIntelCache, ip)) is not None
    ]
    result = investigate_incident(inc, inc.events, intel_records)
    inc.ai_explanation = result["explanation"]
    inc.ai_remediation = result["remediation"]
    inc.ai_confidence = result["confidence"]
    inc.ai_provider = result["provider"]
    db.add(
        AuditEvent(
            id=f"aud-{uuid.uuid4().hex[:10]}",
            actor="sentinel-agent",
            actor_type="ai_agent",
            action="ai_investigation_refreshed",
            target=inc.id,
            incident_id=inc.id,
            outcome="success",
            details={"provider": result["provider"], "confidence": result["confidence"]},
        )
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc, include_events=True, db=db)


@app.get("/api/actions")
def list_actions(status: str = Query(default=""), db: Session = Depends(get_db)):
    query = db.query(ActionRequest)
    if status:
        query = query.filter(ActionRequest.status == status)
    items = query.order_by(desc(ActionRequest.created_at)).all()
    return {"items": [_serialize_action(a) for a in items], "total": len(items)}


@app.post("/api/actions/{action_id}/approve")
def approve_action_route(
    action_id: str,
    payload: AdminDecisionPayload,
    db: Session = Depends(get_db),
):
    try:
        req = approve_and_execute(db, action_id, admin_name=payload.admin_name)
        return _serialize_action(req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/actions/{action_id}/reject")
def reject_action_route(
    action_id: str,
    payload: AdminDecisionPayload,
    db: Session = Depends(get_db),
):
    try:
        req = reject_action(db, action_id, admin_name=payload.admin_name, note=payload.note)
        return _serialize_action(req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/actions/{action_id}/rollback")
def rollback_action_route(
    action_id: str,
    payload: AdminDecisionPayload,
    db: Session = Depends(get_db),
):
    try:
        req = rollback_action(db, action_id, admin_name=payload.admin_name, note=payload.note)
        return _serialize_action(req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/rules")
def list_rules(db: Session = Depends(get_db)):
    rules = db.query(DetectionRule).all()
    return {
        "items": [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "rule_type": r.rule_type,
                "mitre_tactic": r.mitre_tactic,
                "mitre_technique": r.mitre_technique,
                "mitre_technique_name": r.mitre_technique_name,
                "threshold": r.threshold,
                "window_minutes": r.window_minutes,
                "severity": r.severity,
                "enabled": r.enabled,
            }
            for r in rules
        ]
    }


@app.patch("/api/rules/{rule_id}")
def update_rule(rule_id: str, payload: RuleUpdatePayload, db: Session = Depends(get_db)):
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    changes = {}
    for field in ("enabled", "threshold", "window_minutes", "severity"):
        val = getattr(payload, field)
        if val is not None:
            setattr(rule, field, val)
            changes[field] = val
    db.add(
        AuditEvent(
            id=f"aud-{uuid.uuid4().hex[:10]}",
            actor="soc-admin",
            actor_type="human_admin",
            action="detection_rule_updated",
            target=rule.id,
            outcome="success",
            details=changes,
        )
    )
    db.commit()
    db.refresh(rule)
    return {
        "id": rule.id,
        "name": rule.name,
        "enabled": rule.enabled,
        "threshold": rule.threshold,
        "window_minutes": rule.window_minutes,
        "severity": rule.severity,
    }


@app.get("/api/playbooks")
def list_playbooks(db: Session = Depends(get_db)):
    playbooks = db.query(Playbook).all()
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "trigger_rule_type": p.trigger_rule_type,
                "action_type": p.action_type,
                "risk_level": p.risk_level,
                "requires_approval": p.requires_approval,
                "reversible": p.reversible,
                "enabled": p.enabled,
            }
            for p in playbooks
        ]
    }


@app.get("/api/threat-intel/{ip}")
def threat_intel_lookup(ip: str, db: Session = Depends(get_db)):
    rec = check_ip_reputation(db, ip)
    if not rec:
        raise HTTPException(status_code=404, detail="No threat intelligence available")
    return {
        "ip": rec.ip,
        "reputation_score": rec.reputation_score,
        "category": rec.category,
        "country": rec.country,
        "city": rec.city,
        "isp": rec.isp,
        "is_tor": rec.is_tor,
        "is_vpn": rec.is_vpn,
        "is_known_malicious": rec.is_known_malicious,
        "source": rec.source,
        "notes": rec.notes,
        "checked_at": rec.checked_at.isoformat() if rec.checked_at else None,
    }


@app.get("/api/accounts")
def list_accounts(db: Session = Depends(get_db)):
    accounts = db.query(ManagedAccount).all()
    return {
        "items": [
            {
                "username": a.username,
                "email": a.email,
                "role": a.role,
                "status": a.status,
                "home_country": a.home_country,
                "home_city": a.home_city,
                "suspended_reason": a.suspended_reason,
                "is_protected": a.username.lower() in settings.PROTECTED_ACCOUNTS,
                "sessions_revoked_at": a.sessions_revoked_at.isoformat() if a.sessions_revoked_at else None,
            }
            for a in accounts
        ]
    }


@app.post("/api/accounts/{username}/restore")
def restore_account(username: str, db: Session = Depends(get_db)):
    acc = db.get(ManagedAccount, username)
    if not acc:
        raise HTTPException(status_code=404, detail="Account not found")
    acc.status = "active"
    acc.suspended_reason = None
    db.add(
        AuditEvent(
            id=f"aud-{uuid.uuid4().hex[:10]}",
            actor="soc-admin",
            actor_type="human_admin",
            action="account_restored",
            target=username,
            outcome="success",
            details={"reason": "Manual admin restoration"},
        )
    )
    db.commit()
    return {"username": username, "status": "active"}


@app.get("/api/blocked-ips")
def list_blocked_ips(db: Session = Depends(get_db)):
    ips = db.query(BlockedIP).order_by(desc(BlockedIP.created_at)).all()
    return {
        "items": [
            {
                "ip": b.ip,
                "reason": b.reason,
                "active": b.active,
                "blocked_by": b.blocked_by,
                "incident_id": b.incident_id,
                "created_at": b.created_at.isoformat() if b.created_at else None,
                "unblocked_at": b.unblocked_at.isoformat() if b.unblocked_at else None,
            }
            for b in ips
        ]
    }


@app.post("/api/blocked-ips/{ip}/unblock")
def unblock_ip(ip: str, db: Session = Depends(get_db)):
    b = db.get(BlockedIP, ip)
    if not b:
        raise HTTPException(status_code=404, detail="Blocked IP not found")
    b.active = False
    b.unblocked_at = datetime.now(timezone.utc)
    db.add(
        AuditEvent(
            id=f"aud-{uuid.uuid4().hex[:10]}",
            actor="soc-admin",
            actor_type="human_admin",
            action="ip_unblocked",
            target=ip,
            outcome="success",
            details={"reason": "Manual admin unblock"},
        )
    )
    db.commit()
    return {"ip": ip, "active": False}


@app.get("/api/audit")
def list_audit(limit: int = Query(default=150, ge=1, le=500), db: Session = Depends(get_db)):
    events = db.query(AuditEvent).order_by(desc(AuditEvent.timestamp)).limit(limit).all()
    return {
        "items": [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "actor": a.actor,
                "actor_type": a.actor_type,
                "action": a.action,
                "target": a.target,
                "incident_id": a.incident_id,
                "action_request_id": a.action_request_id,
                "outcome": a.outcome,
                "details": a.details or {},
            }
            for a in events
        ]
    }


@app.post("/api/simulate/{scenario}")
def run_simulation(scenario: str, db: Session = Depends(get_db)):
    try:
        raw_events = build_scenario_events(scenario)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    results = [_ingest_single(db, LogIngestPayload(**ev)) for ev in raw_events]
    affected_incidents = sorted({iid for r in results for iid in r["incidents_updated"]})
    return {
        "scenario": scenario,
        "events_injected": len(raw_events),
        "incidents_triggered": affected_incidents,
    }


@app.get("/api/mitre/matrix")
def mitre_matrix(db: Session = Depends(get_db)):
    rules = db.query(DetectionRule).all()
    incidents = db.query(Incident).all()
    hit_counts: dict[str, int] = {}
    for inc in incidents:
        for tech in inc.mitre_techniques or []:
            hit_counts[tech] = hit_counts.get(tech, 0) + 1

    return {
        "items": [
            {
                "tactic": r.mitre_tactic,
                "technique": r.mitre_technique,
                "technique_name": r.mitre_technique_name,
                "rule_name": r.name,
                "enabled": r.enabled,
                "detections": hit_counts.get(r.mitre_technique, 0),
            }
            for r in rules
        ]
    }
