from __future__ import annotations

from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from .config import settings
from .models import (
    Base,
    DetectionRule,
    Playbook,
    ManagedAccount,
    AuditEvent,
)

connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    future=True,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DEFAULT_RULES = [
    {
        "id": "rule-brute-force",
        "name": "Brute-Force Authentication Attempts",
        "description": "Triggers when an IP or user records 5 or more failed logins within 15 minutes.",
        "rule_type": "brute_force",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "mitre_technique_name": "Brute Force: Password Guessing",
        "threshold": 5.0,
        "window_minutes": 15,
        "severity": "high",
        "enabled": True,
    },
    {
        "id": "rule-unusual-location",
        "name": "Unusual Login Location / Travel Anomaly",
        "description": "Detects successful logins from a country that differs from the user's baseline home geography.",
        "rule_type": "unusual_location",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078",
        "mitre_technique_name": "Valid Accounts",
        "threshold": 1.0,
        "window_minutes": 60,
        "severity": "high",
        "enabled": True,
    },
    {
        "id": "rule-api-anomaly",
        "name": "Statistical API Activity Anomaly",
        "description": "Detects sudden request spikes or scanning patterns exceeding baseline z-score / count thresholds.",
        "rule_type": "api_anomaly",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046",
        "mitre_technique_name": "Network Service Discovery",
        "threshold": 8.0,
        "window_minutes": 10,
        "severity": "high",
        "enabled": True,
    },
    {
        "id": "rule-malicious-ip",
        "name": "Known Malicious IP / Threat Intel Hit",
        "description": "Flags traffic originating from IPs with a threat intelligence reputation score >= 70.",
        "rule_type": "malicious_ip",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "mitre_technique_name": "Exploit Public-Facing Application",
        "threshold": 70.0,
        "window_minutes": 60,
        "severity": "critical",
        "enabled": True,
    },
    {
        "id": "rule-priv-esc",
        "name": "Privilege Escalation / Admin Probe",
        "description": "Detects repeated unauthorized attempts to access admin, IAM, or secret-management endpoints.",
        "rule_type": "priv_esc",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548",
        "mitre_technique_name": "Abuse Elevation Control Mechanism",
        "threshold": 2.0,
        "window_minutes": 20,
        "severity": "high",
        "enabled": True,
    },
]

DEFAULT_PLAYBOOKS = [
    {
        "id": "pb-suspend-account",
        "name": "Temporary Account Suspension",
        "description": "Suspends a compromised user account to block further unauthorized access. Fully reversible.",
        "trigger_rule_type": "unusual_location",
        "action_type": "suspend_account",
        "risk_level": "high",
        "requires_approval": True,
        "reversible": True,
        "enabled": True,
    },
    {
        "id": "pb-block-ip",
        "name": "Edge Firewall IP Block",
        "description": "Adds a malicious source IP to the active deny-list. Reversible from Enforcement State.",
        "trigger_rule_type": "brute_force",
        "action_type": "block_ip",
        "risk_level": "medium",
        "requires_approval": True,
        "reversible": True,
        "enabled": True,
    },
    {
        "id": "pb-revoke-sessions",
        "name": "Revoke Active Sessions & Tokens",
        "description": "Invalidates all active JWT/refresh tokens for a targeted user.",
        "trigger_rule_type": "brute_force",
        "action_type": "revoke_sessions",
        "risk_level": "medium",
        "requires_approval": True,
        "reversible": False,
        "enabled": True,
    },
    {
        "id": "pb-reset-password",
        "name": "Require Password Reset & MFA Re-enroll",
        "description": "Marks account for mandatory credential rotation on next login.",
        "trigger_rule_type": "priv_esc",
        "action_type": "require_password_reset",
        "risk_level": "medium",
        "requires_approval": True,
        "reversible": True,
        "enabled": True,
    },
    {
        "id": "pb-create-ticket",
        "name": "Create SOC Investigation Ticket",
        "description": "Logs a structured investigation ticket for analysts. Non-destructive.",
        "trigger_rule_type": "api_anomaly",
        "action_type": "create_alert_ticket",
        "risk_level": "low",
        "requires_approval": False,
        "reversible": True,
        "enabled": True,
    },
]

DEFAULT_ACCOUNTS = [
    {"username": "alex.chen", "email": "alex.chen@acme.dev", "role": "engineer", "home_country": "US", "home_city": "San Francisco"},
    {"username": "priya.nair", "email": "priya.nair@acme.dev", "role": "finance_analyst", "home_country": "IN", "home_city": "Bengaluru"},
    {"username": "svc-billing", "email": "svc-billing@acme.dev", "role": "service_account", "home_country": "US", "home_city": "us-east-1"},
    {"username": "maria.silva", "email": "maria.silva@acme.dev", "role": "product_manager", "home_country": "BR", "home_city": "Sao Paulo"},
    {"username": "breakglass-admin", "email": "breakglass@acme.dev", "role": "super_admin", "home_country": "US", "home_city": "New York"},
]


def seed_defaults(db: Session) -> None:
    for r in DEFAULT_RULES:
        if not db.get(DetectionRule, r["id"]):
            db.add(DetectionRule(**r))
    for p in DEFAULT_PLAYBOOKS:
        if not db.get(Playbook, p["id"]):
            db.add(Playbook(**p))
    for a in DEFAULT_ACCOUNTS:
        if not db.get(ManagedAccount, a["username"]):
            db.add(ManagedAccount(**a))

    if db.query(AuditEvent).count() == 0:
        now = datetime.now(timezone.utc) - timedelta(minutes=25)
        db.add(
            AuditEvent(
                id="aud-bootstrap-001",
                timestamp=now,
                actor="sentinel-system",
                actor_type="system",
                action="system_initialized",
                target="sentinel-platform",
                outcome="success",
                details={
                    "rules_loaded": len(DEFAULT_RULES),
                    "playbooks_loaded": len(DEFAULT_PLAYBOOKS),
                    "llm_autonomy_mode": "human_approval_required",
                },
            )
        )
    db.commit()


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_defaults(db)
