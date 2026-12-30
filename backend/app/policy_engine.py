from __future__ import annotations

from dataclasses import dataclass
from .config import settings

# Deterministic allowlist of supported response actions.
ALLOWED_ACTIONS: dict[str, dict[str, object]] = {
    "suspend_account": {
        "risk_level": "high",
        "requires_approval": True,
        "reversible": True,
        "target_type": "user",
    },
    "block_ip": {
        "risk_level": "medium",
        "requires_approval": True,
        "reversible": True,
        "target_type": "ip",
    },
    "revoke_sessions": {
        "risk_level": "medium",
        "requires_approval": True,
        "reversible": False,
        "target_type": "user",
    },
    "require_password_reset": {
        "risk_level": "medium",
        "requires_approval": True,
        "reversible": True,
        "target_type": "user",
    },
    "create_alert_ticket": {
        "risk_level": "low",
        "requires_approval": False,
        "reversible": True,
        "target_type": "ticket",
    },
}


@dataclass
class PolicyDecision:
    allowed: bool
    requires_approval: bool
    risk_level: str
    reversible: bool
    target_type: str
    notes: str


def evaluate_action_policy(
    action_type: str,
    target: str,
    requested_by: str,
) -> PolicyDecision:
    """
    Deterministic policy engine.
    Enforces strict safety invariant:
    An LLM or automated agent may NEVER execute destructive security actions directly.
    """
    spec = ALLOWED_ACTIONS.get(action_type)
    if not spec:
        return PolicyDecision(
            allowed=False,
            requires_approval=True,
            risk_level="high",
            reversible=False,
            target_type="unknown",
            notes=f"Denied: action '{action_type}' is not in the deterministic allowlist.",
        )

    risk_level = str(spec["risk_level"])
    requires_approval = bool(spec["requires_approval"])
    reversible = bool(spec["reversible"])
    target_type = str(spec["target_type"])

    # Protect break-glass and system accounts from automated suspension or reset.
    if target_type == "user" and target.strip().lower() in settings.PROTECTED_ACCOUNTS:
        if action_type in {"suspend_account", "revoke_sessions", "require_password_reset"}:
            return PolicyDecision(
                allowed=False,
                requires_approval=True,
                risk_level="high",
                reversible=reversible,
                target_type=target_type,
                notes=(
                    f"Blocked by guardrail: '{target}' is a protected break-glass/system account "
                    "and cannot be modified by automated playbooks."
                ),
            )

    # Protect internal loopback addresses from accidental firewall lockout.
    if target_type == "ip" and target.strip() in {"127.0.0.1", "::1", "localhost"}:
        return PolicyDecision(
            allowed=False,
            requires_approval=True,
            risk_level="high",
            reversible=reversible,
            target_type=target_type,
            notes=f"Blocked by guardrail: loopback IP '{target}' cannot be blocked.",
        )

    # Guarantee human approval for medium/high risk actions regardless of requester.
    if risk_level in {"medium", "high"}:
        requires_approval = True

    return PolicyDecision(
        allowed=True,
        requires_approval=requires_approval,
        risk_level=risk_level,
        reversible=reversible,
        target_type=target_type,
        notes=(
            f"Policy passed (requested_by={requested_by}). "
            + (
                "Human admin approval REQUIRED before execution."
                if requires_approval
                else "Low-risk non-destructive action eligible for automated logging."
            )
        ),
    )
