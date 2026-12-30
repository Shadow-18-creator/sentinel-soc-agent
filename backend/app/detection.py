from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from math import sqrt
from sqlalchemy.orm import Session

from .models import DetectionRule, LogEvent, ManagedAccount, ThreatIntelCache


@dataclass
class DetectionHit:
    rule_id: str
    rule_type: str
    rule_name: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    mitre_technique_name: str
    summary: str
    confidence: float
    related_event_ids: list[str]
    target_user: str | None = None
    target_ip: str | None = None


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def evaluate_event(
    db: Session,
    event: LogEvent,
    intel: ThreatIntelCache | None = None,
) -> list[DetectionHit]:
    """Run all enabled deterministic detection rules against a newly ingested event."""
    rules = db.query(DetectionRule).filter(DetectionRule.enabled.is_(True)).all()
    hits: list[DetectionHit] = []
    now = _utc(event.timestamp)

    for rule in rules:
        window_start = now - timedelta(minutes=rule.window_minutes)

        if rule.rule_type == "brute_force" and event.event_type == "login_failed":
            q = db.query(LogEvent).filter(
                LogEvent.event_type == "login_failed",
                LogEvent.timestamp >= window_start,
            )
            if event.source_ip:
                ip_events = q.filter(LogEvent.source_ip == event.source_ip).all()
            else:
                ip_events = []
            if event.username:
                user_events = q.filter(LogEvent.username == event.username).all()
            else:
                user_events = []

            best = ip_events if len(ip_events) >= len(user_events) else user_events
            if len(best) >= int(rule.threshold):
                hits.append(
                    DetectionHit(
                        rule_id=rule.id,
                        rule_type=rule.rule_type,
                        rule_name=rule.name,
                        severity=rule.severity,
                        mitre_tactic=rule.mitre_tactic,
                        mitre_technique=rule.mitre_technique,
                        mitre_technique_name=rule.mitre_technique_name,
                        summary=(
                            f"{len(best)} failed login attempts detected in {rule.window_minutes}m "
                            f"(user={event.username or 'unknown'}, ip={event.source_ip or 'unknown'})."
                        ),
                        confidence=min(0.98, 0.7 + 0.04 * len(best)),
                        related_event_ids=[e.id for e in best],
                        target_user=event.username,
                        target_ip=event.source_ip,
                    )
                )

        elif rule.rule_type == "unusual_location" and event.event_type == "login_success" and event.username:
            account = db.get(ManagedAccount, event.username)
            if account and event.geo_country and event.geo_country != "LOCAL":
                if account.home_country and event.geo_country.upper() != account.home_country.upper():
                    hits.append(
                        DetectionHit(
                            rule_id=rule.id,
                            rule_type=rule.rule_type,
                            rule_name=rule.name,
                            severity=rule.severity,
                            mitre_tactic=rule.mitre_tactic,
                            mitre_technique=rule.mitre_technique,
                            mitre_technique_name=rule.mitre_technique_name,
                            summary=(
                                f"Login for '{event.username}' originated from {event.geo_city or 'Unknown'}, "
                                f"{event.geo_country} (baseline home: {account.home_city}, {account.home_country})."
                            ),
                            confidence=0.92,
                            related_event_ids=[event.id],
                            target_user=event.username,
                            target_ip=event.source_ip,
                        )
                    )

        elif rule.rule_type == "api_anomaly" and event.source == "api" and event.source_ip:
            recent = (
                db.query(LogEvent)
                .filter(
                    LogEvent.source == "api",
                    LogEvent.source_ip == event.source_ip,
                    LogEvent.timestamp >= window_start,
                )
                .all()
            )
            # Compute simple statistical baseline across other IPs in last 24h
            baseline_start = now - timedelta(hours=24)
            all_api = (
                db.query(LogEvent.source_ip)
                .filter(LogEvent.source == "api", LogEvent.timestamp >= baseline_start)
                .all()
            )
            counts_by_ip: dict[str, int] = {}
            for (ip_val,) in all_api:
                if ip_val:
                    counts_by_ip[ip_val] = counts_by_ip.get(ip_val, 0) + 1
            other_counts = [c for k, c in counts_by_ip.items() if k != event.source_ip] or [2]
            mean = sum(other_counts) / len(other_counts)
            variance = sum((c - mean) ** 2 for c in other_counts) / len(other_counts)
            std = sqrt(variance) or 1.0
            z_score = (len(recent) - mean) / std

            error_rate = (
                sum(1 for e in recent if (e.status_code or 0) >= 400) / len(recent)
                if recent
                else 0.0
            )
            if len(recent) >= int(rule.threshold) and (z_score >= 2.0 or error_rate >= 0.45):
                hits.append(
                    DetectionHit(
                        rule_id=rule.id,
                        rule_type=rule.rule_type,
                        rule_name=rule.name,
                        severity="critical" if len(recent) >= int(rule.threshold) * 1.5 else rule.severity,
                        mitre_tactic=rule.mitre_tactic,
                        mitre_technique=rule.mitre_technique,
                        mitre_technique_name=rule.mitre_technique_name,
                        summary=(
                            f"Anomalous API burst from {event.source_ip}: {len(recent)} requests in "
                            f"{rule.window_minutes}m (z-score={z_score:.2f}, error_rate={error_rate:.0%})."
                        ),
                        confidence=min(0.97, 0.72 + min(z_score, 5.0) * 0.05),
                        related_event_ids=[e.id for e in recent],
                        target_user=event.username,
                        target_ip=event.source_ip,
                    )
                )

        elif rule.rule_type == "malicious_ip" and intel is not None:
            if intel.reputation_score >= int(rule.threshold) or intel.is_known_malicious:
                hits.append(
                    DetectionHit(
                        rule_id=rule.id,
                        rule_type=rule.rule_type,
                        rule_name=rule.name,
                        severity=rule.severity,
                        mitre_tactic=rule.mitre_tactic,
                        mitre_technique=rule.mitre_technique,
                        mitre_technique_name=rule.mitre_technique_name,
                        summary=(
                            f"Traffic from threat-intel flagged IP {intel.ip} "
                            f"(reputation={intel.reputation_score}/100, category={intel.category})."
                        ),
                        confidence=0.95,
                        related_event_ids=[event.id],
                        target_user=event.username,
                        target_ip=event.source_ip,
                    )
                )

        elif rule.rule_type == "priv_esc" and event.endpoint:
            sensitive_paths = ("/admin", "/iam", "/secrets", "/roles", "/keys", "/internal")
            if any(p in event.endpoint.lower() for p in sensitive_paths) and (event.status_code in (401, 403, 404)):
                probes = (
                    db.query(LogEvent)
                    .filter(
                        LogEvent.timestamp >= window_start,
                        LogEvent.status_code.in_([401, 403, 404]),
                    )
                    .all()
                )
                matched = [
                    p
                    for p in probes
                    if (p.source_ip == event.source_ip or (event.username and p.username == event.username))
                    and p.endpoint
                    and any(sp in p.endpoint.lower() for sp in sensitive_paths)
                ]
                if len(matched) >= int(rule.threshold):
                    hits.append(
                        DetectionHit(
                            rule_id=rule.id,
                            rule_type=rule.rule_type,
                            rule_name=rule.name,
                            severity=rule.severity,
                            mitre_tactic=rule.mitre_tactic,
                            mitre_technique=rule.mitre_technique,
                            mitre_technique_name=rule.mitre_technique_name,
                            summary=(
                                f"{len(matched)} unauthorized probes against sensitive/admin endpoints "
                                f"(latest: {event.endpoint}, status={event.status_code})."
                            ),
                            confidence=0.89,
                            related_event_ids=[e.id for e in matched],
                            target_user=event.username,
                            target_ip=event.source_ip,
                        )
                    )

    return hits
