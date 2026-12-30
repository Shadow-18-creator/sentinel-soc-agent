from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Table,
    Text,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


incident_events = Table(
    "incident_events",
    Base.metadata,
    Column("incident_id", String(64), ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", String(64), ForeignKey("log_events.id", ondelete="CASCADE"), primary_key=True),
)


class LogEvent(Base):
    __tablename__ = "log_events"

    id = Column(String(64), primary_key=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    source = Column(String(64), index=True, nullable=False)  # auth | api | server | firewall
    event_type = Column(String(128), index=True, nullable=False)  # login_failed | login_success | api_request | ...
    severity = Column(String(32), index=True, default="low", nullable=False)  # info | low | medium | high | critical
    source_ip = Column(String(64), index=True, nullable=True)
    username = Column(String(128), index=True, nullable=True)
    endpoint = Column(String(256), nullable=True)
    http_method = Column(String(16), nullable=True)
    status_code = Column(Integer, nullable=True)
    geo_country = Column(String(8), nullable=True)
    geo_city = Column(String(128), nullable=True)
    user_agent = Column(String(512), nullable=True)
    message = Column(Text, nullable=True)
    raw_payload = Column(JSON, default=dict)
    indexed_in_opensearch = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    incidents = relationship("Incident", secondary=incident_events, back_populates="events")


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(String(64), primary_key=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    rule_type = Column(String(64), nullable=False)  # brute_force | unusual_location | api_anomaly | malicious_ip | priv_esc
    mitre_tactic = Column(String(128), nullable=False)
    mitre_technique = Column(String(32), nullable=False)
    mitre_technique_name = Column(String(128), nullable=False)
    threshold = Column(Float, nullable=False, default=5.0)
    window_minutes = Column(Integer, nullable=False, default=15)
    severity = Column(String(32), nullable=False, default="high")
    enabled = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ThreatIntelCache(Base):
    __tablename__ = "threat_intel_cache"

    ip = Column(String(64), primary_key=True)
    reputation_score = Column(Integer, nullable=False, default=0)  # 0 (clean) to 100 (malicious)
    category = Column(String(64), nullable=False, default="clean")
    country = Column(String(8), nullable=True)
    city = Column(String(128), nullable=True)
    isp = Column(String(128), nullable=True)
    is_tor = Column(Boolean, default=False)
    is_vpn = Column(Boolean, default=False)
    is_known_malicious = Column(Boolean, default=False)
    source = Column(String(64), default="sentinel-local-intel")
    notes = Column(Text, nullable=True)
    checked_at = Column(DateTime(timezone=True), default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String(64), primary_key=True)
    title = Column(String(256), nullable=False)
    summary = Column(Text, nullable=False)
    severity = Column(String(32), index=True, nullable=False, default="medium")
    risk_score = Column(Integer, nullable=False, default=50)  # 0-100 deterministic priority score
    status = Column(String(32), index=True, nullable=False, default="open")  # open | investigating | contained | resolved | false_positive
    rule_ids = Column(JSON, default=list)
    mitre_tactics = Column(JSON, default=list)
    mitre_techniques = Column(JSON, default=list)
    affected_user = Column(String(128), index=True, nullable=True)
    affected_ips = Column(JSON, default=list)
    event_count = Column(Integer, default=0)
    first_seen = Column(DateTime(timezone=True), default=utcnow)
    last_seen = Column(DateTime(timezone=True), default=utcnow)
    ai_explanation = Column(Text, nullable=True)
    ai_remediation = Column(JSON, default=list)
    ai_confidence = Column(String(32), default="high")
    ai_provider = Column(String(64), default="deterministic-analyst")
    correlation_key = Column(String(256), index=True, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    events = relationship("LogEvent", secondary=incident_events, back_populates="incidents")
    action_requests = relationship("ActionRequest", back_populates="incident", cascade="all, delete-orphan")


class Playbook(Base):
    __tablename__ = "playbooks"

    id = Column(String(64), primary_key=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False)
    trigger_rule_type = Column(String(64), nullable=False)
    action_type = Column(String(64), nullable=False)  # suspend_account | block_ip | revoke_sessions | require_password_reset | create_alert_ticket
    risk_level = Column(String(32), nullable=False, default="high")  # low | medium | high
    requires_approval = Column(Boolean, nullable=False, default=True)
    reversible = Column(Boolean, nullable=False, default=True)
    enabled = Column(Boolean, nullable=False, default=True)


class ActionRequest(Base):
    __tablename__ = "action_requests"

    id = Column(String(64), primary_key=True)
    incident_id = Column(String(64), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    playbook_id = Column(String(64), ForeignKey("playbooks.id", ondelete="SET NULL"), nullable=True)
    action_type = Column(String(64), nullable=False)
    target = Column(String(256), nullable=False)
    target_type = Column(String(32), nullable=False, default="user")  # user | ip | session | ticket
    status = Column(String(32), index=True, nullable=False, default="pending_approval")
    # pending_approval | approved | rejected | executed | rolled_back | blocked_by_policy | failed
    risk_level = Column(String(32), nullable=False, default="high")
    reversible = Column(Boolean, nullable=False, default=True)
    requested_by = Column(String(128), nullable=False, default="sentinel-agent")
    approved_by = Column(String(128), nullable=True)
    rejected_by = Column(String(128), nullable=True)
    policy_check_passed = Column(Boolean, nullable=False, default=True)
    policy_notes = Column(Text, nullable=True)
    reason = Column(Text, nullable=False)
    rollback_note = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=True)
    rolled_back_at = Column(DateTime(timezone=True), nullable=True)

    incident = relationship("Incident", back_populates="action_requests")


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(String(64), primary_key=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    actor = Column(String(128), nullable=False)
    actor_type = Column(String(32), nullable=False)  # system | policy_engine | ai_agent | human_admin
    action = Column(String(128), index=True, nullable=False)
    target = Column(String(256), nullable=True)
    incident_id = Column(String(64), index=True, nullable=True)
    action_request_id = Column(String(64), index=True, nullable=True)
    outcome = Column(String(32), nullable=False, default="success")  # success | denied | failed | pending
    details = Column(JSON, default=dict)


class ManagedAccount(Base):
    __tablename__ = "managed_accounts"

    username = Column(String(128), primary_key=True)
    email = Column(String(256), nullable=True)
    role = Column(String(64), default="user")
    status = Column(String(32), default="active", index=True)  # active | suspended | password_reset_required
    home_country = Column(String(8), default="US")
    home_city = Column(String(128), default="New York")
    suspended_reason = Column(Text, nullable=True)
    sessions_revoked_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    ip = Column(String(64), primary_key=True)
    reason = Column(Text, nullable=False)
    active = Column(Boolean, default=True, index=True)
    blocked_by = Column(String(128), nullable=False, default="human_admin")
    incident_id = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    unblocked_at = Column(DateTime(timezone=True), nullable=True)
