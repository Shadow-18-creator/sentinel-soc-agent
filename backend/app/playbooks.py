from __future__ import annotations

import uuid
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from .models import ActionRequest, AuditEvent, BlockedIP, Incident, ManagedAccount


def _audit(
    db: Session,
    actor: str,
    actor_type: str,
    action: str,
    target: str,
    incident_id: str | None,
    action_request_id: str | None,
    outcome: str,
    details: dict,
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
            details=details,
        )
    )


def approve_and_execute(db: Session, action_id: str, admin_name: str = "soc-admin") -> ActionRequest:
    req = db.get(ActionRequest, action_id)
    if not req:
        raise ValueError("Action request not found.")
    if not req.policy_check_passed:
        raise ValueError("Cannot approve an action that was blocked by deterministic policy.")
    if req.status != "pending_approval":
        raise ValueError(f"Action request cannot be approved in status '{req.status}'.")

    now = datetime.now(timezone.utc)
    req.approved_by = admin_name
    req.decided_at = now
    req.status = "approved"

    _audit(
        db,
        actor=admin_name,
        actor_type="human_admin",
        action="action_approved",
        target=req.target,
        incident_id=req.incident_id,
        action_request_id=req.id,
        outcome="success",
        details={"action_type": req.action_type},
    )

    # Execute deterministically according to action_type.
    if req.action_type == "suspend_account":
        account = db.get(ManagedAccount, req.target)
        if not account:
            account = ManagedAccount(username=req.target, email=f"{req.target}@acme.dev", role="user")
            db.add(account)
        account.status = "suspended"
        account.suspended_reason = f"Incident {req.incident_id}: {req.reason}"

    elif req.action_type == "block_ip":
        existing = db.get(BlockedIP, req.target)
        if existing:
            existing.active = True
            existing.reason = req.reason
            existing.blocked_by = admin_name
            existing.incident_id = req.incident_id
            existing.unblocked_at = None
        else:
            db.add(
                BlockedIP(
                    ip=req.target,
                    reason=req.reason,
                    active=True,
                    blocked_by=admin_name,
                    incident_id=req.incident_id,
                )
            )

    elif req.action_type == "revoke_sessions":
        account = db.get(ManagedAccount, req.target)
        if account:
            account.sessions_revoked_at = now

    elif req.action_type == "require_password_reset":
        account = db.get(ManagedAccount, req.target)
        if account:
            account.status = "password_reset_required"
            account.suspended_reason = f"Password reset required ({req.incident_id})"

    req.status = "executed"
    req.executed_at = now

    incident = db.get(Incident, req.incident_id)
    if incident and incident.status in {"open", "investigating"}:
        incident.status = "contained"

    _audit(
        db,
        actor="playbook-executor",
        actor_type="system",
        action=f"playbook_executed:{req.action_type}",
        target=req.target,
        incident_id=req.incident_id,
        action_request_id=req.id,
        outcome="success",
        details={"approved_by": admin_name, "reversible": req.reversible},
    )

    db.commit()
    db.refresh(req)
    return req


def reject_action(db: Session, action_id: str, admin_name: str = "soc-admin", note: str = "") -> ActionRequest:
    req = db.get(ActionRequest, action_id)
    if not req:
        raise ValueError("Action request not found.")
    if req.status != "pending_approval":
        raise ValueError(f"Action request cannot be rejected in status '{req.status}'.")

    req.status = "rejected"
    req.rejected_by = admin_name
    req.decided_at = datetime.now(timezone.utc)
    if note:
        req.rollback_note = note

    _audit(
        db,
        actor=admin_name,
        actor_type="human_admin",
        action="action_rejected",
        target=req.target,
        incident_id=req.incident_id,
        action_request_id=req.id,
        outcome="success",
        details={"action_type": req.action_type, "note": note},
    )

    db.commit()
    db.refresh(req)
    return req


def rollback_action(db: Session, action_id: str, admin_name: str = "soc-admin", note: str = "") -> ActionRequest:
    req = db.get(ActionRequest, action_id)
    if not req:
        raise ValueError("Action request not found.")
    if req.status != "executed":
        raise ValueError("Only executed actions can be rolled back.")
    if not req.reversible:
        raise ValueError(f"Action '{req.action_type}' is marked non-reversible.")

    now = datetime.now(timezone.utc)

    if req.action_type in {"suspend_account", "require_password_reset"}:
        account = db.get(ManagedAccount, req.target)
        if account:
            account.status = "active"
            account.suspended_reason = None

    elif req.action_type == "block_ip":
        blocked = db.get(BlockedIP, req.target)
        if blocked:
            blocked.active = False
            blocked.unblocked_at = now

    req.status = "rolled_back"
    req.rolled_back_at = now
    req.rollback_note = note or f"Rolled back by {admin_name}."

    _audit(
        db,
        actor=admin_name,
        actor_type="human_admin",
        action=f"playbook_rolled_back:{req.action_type}",
        target=req.target,
        incident_id=req.incident_id,
        action_request_id=req.id,
        outcome="success",
        details={"note": req.rollback_note},
    )

    db.commit()
    db.refresh(req)
    return req
