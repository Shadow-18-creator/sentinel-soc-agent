from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from .ai_investigator import investigate_incident
from .detection import DetectionHit
from .models import (
    ActionRequest,
    AuditEvent,
    Incident,
    LogEvent,
    Playbook,
    ThreatIntelCache,
)
from .policy_engine import evaluate_action_policy

SEVERITY_SCORE = {"info": 10, "low": 25, "medium": 50, "high": 75, "critical": 92}


def _risk_score(
    severities: list[str],
    tactics: list[str],
    intel_records: list[ThreatIntelCache],
    event_count: int,
) -> tuple[int, str]:
    base = max((SEVERITY_SCORE.get(s, 40) for s in severities), default=40)
    multi_stage_bonus = min(15, max(0, (len(set(tactics)) - 1) * 8))
    intel_bonus = 10 if any(i.reputation_score >= 70 for i in intel_records) else 0
    volume_bonus = min(8, event_count // 3)
    score = min(100, base + multi_stage_bonus + intel_bonus + volume_bonus)
    if score >= 88:
        sev = "critical"
    elif score >= 68:
        sev = "high"
    elif score >= 42:
        sev = "medium"
    else:
        sev = "low"
    return score, sev


def _make_correlation_key(event: LogEvent) -> str:
    if event.username:
        return f"user:{event.username}"
    if event.source_ip:
        return f"ip:{event.source_ip}"
    return f"src:{event.source}"


def _audit(
    db: Session,
    actor: str,
    actor_type: str,
    action: str,
    target: str | None = None,
    incident_id: str | None = None,
    action_request_id: str | None = None,
    outcome: str = "success",
    details: dict | None = None,
) -> None:
    db.add(
        AuditEvent(
            id=f"aud-{uuid.uuid4().hex[:10]}",
            actor=actor,
            actor_type=actor_type,
            action=action,
            target=target,
            incident_id=incident_id,
            action_request_id=action_request_id,
            outcome=outcome,
            details=details or {},
        )
    )


def _queue_playbook_actions(db: Session, incident: Incident, hit: DetectionHit) -> None:
    """Match playbooks to the detection hit and enqueue policy-checked ActionRequests."""
    playbooks = (
        db.query(Playbook)
        .filter(Playbook.trigger_rule_type == hit.rule_type, Playbook.enabled.is_(True))
        .all()
    )

    for pb in playbooks:
        if pb.action_type in {"suspend_account", "revoke_sessions", "require_password_reset"}:
            target = incident.affected_user or hit.target_user
        elif pb.action_type == "block_ip":
            target = hit.target_ip or (incident.affected_ips[0] if incident.affected_ips else None)
        else:
            target = incident.id

        if not target:
            continue

        # Avoid duplicate pending/executed action requests for the same incident + action + target.
        existing = (
            db.query(ActionRequest)
            .filter(
                ActionRequest.incident_id == incident.id,
                ActionRequest.action_type == pb.action_type,
                ActionRequest.target == target,
                ActionRequest.status.in_(["pending_approval", "approved", "executed"]),
            )
            .first()
        )
        if existing:
            continue

        decision = evaluate_action_policy(
            action_type=pb.action_type,
            target=target,
            requested_by="sentinel-agent",
        )

        status = (
            "blocked_by_policy"
            if not decision.allowed
            else ("pending_approval" if decision.requires_approval else "executed")
        )

        req = ActionRequest(
            id=f"act-{uuid.uuid4().hex[:8]}",
            incident_id=incident.id,
            playbook_id=pb.id,
            action_type=pb.action_type,
            target=target,
            target_type=decision.target_type,
            status=status,
            risk_level=decision.risk_level,
            reversible=decision.reversible,
            requested_by="sentinel-agent",
            policy_check_passed=decision.allowed,
            policy_notes=decision.notes,
            reason=f"Recommended due to {hit.rule_name} ({hit.mitre_technique}): {hit.summary}",
            executed_at=datetime.now(timezone.utc) if status == "executed" else None,
        )
        db.add(req)
        db.flush()

        _audit(
            db,
            actor="policy-engine",
            actor_type="policy_engine",
            action=f"action_policy_{'passed' if decision.allowed else 'denied'}",
            target=target,
            incident_id=incident.id,
            action_request_id=req.id,
            outcome="pending" if status == "pending_approval" else ("success" if status == "executed" else "denied"),
            details={
                "action_type": pb.action_type,
                "risk_level": decision.risk_level,
                "requires_approval": decision.requires_approval,
                "notes": decision.notes,
            },
        )


def correlate_hits(
    db: Session,
    event: LogEvent,
    hits: list[DetectionHit],
    intel: ThreatIntelCache | None = None,
) -> list[Incident]:
    if not hits:
        return []

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=60)
    corr_key = _make_correlation_key(event)

    # Try merging into an existing active incident for the same user or IP within 60m.
    incident = (
        db.query(Incident)
        .filter(
            Incident.status.in_(["open", "investigating"]),
            Incident.last_seen >= cutoff,
        )
        .filter(
            (Incident.correlation_key == corr_key)
            | (Incident.affected_user == event.username if event.username else False)
        )
        .order_by(Incident.last_seen.desc())
        .first()
    )

    is_new = False
    if not incident:
        is_new = True
        incident = Incident(
            id=f"INC-{uuid.uuid4().hex[:6].upper()}",
            title=hits[0].rule_name,
            summary=hits[0].summary,
            severity=hits[0].severity,
            risk_score=SEVERITY_SCORE.get(hits[0].severity, 60),
            status="open",
            rule_ids=[],
            mitre_tactics=[],
            mitre_techniques=[],
            affected_user=event.username,
            affected_ips=[event.source_ip] if event.source_ip else [],
            event_count=0,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
            correlation_key=corr_key,
        )
        db.add(incident)
        db.flush()

    # Attach related events to incident.
    existing_event_ids = {e.id for e in incident.events}
    event_ids_to_link = {event.id}
    for h in hits:
        event_ids_to_link.update(h.related_event_ids)
    for eid in event_ids_to_link:
        if eid not in existing_event_ids:
            ev = db.get(LogEvent, eid)
            if ev:
                incident.events.append(ev)
                existing_event_ids.add(eid)

    # Merge metadata cleanly.
    rule_ids = list(dict.fromkeys([*(incident.rule_ids or []), *[h.rule_id for h in hits]]))
    tactics = list(dict.fromkeys([*(incident.mitre_tactics or []), *[h.mitre_tactic for h in hits]]))
    techniques = list(
        dict.fromkeys([*(incident.mitre_techniques or []), *[h.mitre_technique for h in hits]])
    )
    ips = list(dict.fromkeys([*(incident.affected_ips or []), *([event.source_ip] if event.source_ip else [])]))

    incident.rule_ids = rule_ids
    incident.mitre_tactics = tactics
    incident.mitre_techniques = techniques
    incident.affected_ips = ips
    incident.affected_user = incident.affected_user or event.username
    incident.event_count = len(existing_event_ids)
    incident.last_seen = event.timestamp

    # Recompute risk score & title for multi-stage incidents.
    intel_records = [
        rec
        for ip_addr in ips
        if (rec := db.get(ThreatIntelCache, ip_addr)) is not None
    ]
    if intel and intel not in intel_records:
        intel_records.append(intel)

    all_severities = [incident.severity, *[h.severity for h in hits]]
    score, severity = _risk_score(all_severities, tactics, intel_records, incident.event_count)
    incident.risk_score = score
    incident.severity = severity

    if len(rule_ids) > 1 and incident.affected_user:
        incident.title = f"Multi-Stage Attack on {incident.affected_user} ({' + '.join(tactics[:2])})"
    elif len(rule_ids) > 1:
        incident.title = f"Multi-Stage Suspicious Activity from {ips[0] if ips else 'unknown'}"
    incident.summary = hits[-1].summary

    # Generate / refresh AI investigation.
    investigation = investigate_incident(incident, incident.events, intel_records)
    incident.ai_explanation = investigation["explanation"]
    incident.ai_remediation = investigation["remediation"]
    incident.ai_confidence = investigation["confidence"]
    incident.ai_provider = investigation["provider"]

    _audit(
        db,
        actor="sentinel-agent",
        actor_type="ai_agent",
        action="incident_created" if is_new else "incident_correlated",
        target=incident.id,
        incident_id=incident.id,
        outcome="success",
        details={
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "mitre_techniques": techniques,
            "event_count": incident.event_count,
            "ai_provider": incident.ai_provider,
        },
    )

    for hit in hits:
        _queue_playbook_actions(db, incident, hit)

    db.commit()
    db.refresh(incident)
    return [incident]
