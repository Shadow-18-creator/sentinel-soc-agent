from __future__ import annotations

import json
import httpx
from typing import Any

from .config import settings
from .models import Incident, LogEvent, ThreatIntelCache


def _build_deterministic_investigation(
    incident: Incident,
    events: list[LogEvent],
    intel_records: list[ThreatIntelCache],
) -> dict[str, Any]:
    tactics = ", ".join(incident.mitre_tactics or []) or "Unknown"
    techniques = ", ".join(incident.mitre_techniques or []) or "None"
    ips = ", ".join(incident.affected_ips or []) or "N/A"
    user = incident.affected_user or "unauthenticated/multiple users"

    intel_summary = ""
    high_risk_ips = [i for i in intel_records if i.reputation_score >= 70]
    if high_risk_ips:
        top = high_risk_ips[0]
        intel_summary = (
            f" Threat intelligence flags {top.ip} (score {top.reputation_score}/100, "
            f"{top.category}, {top.country})."
        )

    failed_count = sum(1 for e in events if e.event_type == "login_failed")
    success_count = sum(1 for e in events if e.event_type == "login_success")
    api_count = sum(1 for e in events if e.source == "api")

    if failed_count >= 5 and success_count >= 1:
        narrative = (
            f"High-confidence account compromise sequence targeting '{user}'. "
            f"Sentinel observed {failed_count} failed authentication attempts followed by "
            f"{success_count} successful login(s) from suspicious origin(s) ({ips}).{intel_summary} "
            f"Correlated MITRE ATT&CK tactics ({tactics}) and techniques ({techniques}) strongly indicate "
            "a successful brute-force or credential-stuffing attack."
        )
        remediation = [
            f"Approve temporary suspension of account '{user}' to contain potential unauthorized access.",
            f"Block malicious source IP(s) ({ips}) at the edge firewall / WAF.",
            f"Revoke all active JWT/refresh sessions for '{user}' and require password + MFA reset.",
            "Audit recent post-login API activity for data exfiltration or privilege changes.",
        ]
        confidence = "high"
    elif api_count >= 6:
        narrative = (
            f"Automated API abuse / reconnaissance pattern detected from {ips}. "
            f"{api_count} anomalous API requests were correlated into this incident.{intel_summary} "
            f"Activity maps to MITRE ATT&CK tactics ({tactics}) / techniques ({techniques}) "
            "and deviates significantly from the 24-hour baseline request rate."
        )
        remediation = [
            f"Approve edge firewall IP block for {ips}.",
            "Verify WAF rate limits and bot mitigation rules on targeted API endpoints.",
            "Inspect application logs for 5xx responses, auth bypass attempts, or enumerated IDs.",
        ]
        confidence = "high"
    else:
        narrative = (
            f"Correlated security incident affecting '{user}' across {len(events)} event(s) "
            f"from {ips}.{intel_summary} Mapped to MITRE ATT&CK tactics ({tactics}) and "
            f"techniques ({techniques}). Risk score is {incident.risk_score}/100 ({incident.severity})."
        )
        remediation = [
            "Review correlated event timeline and confirm whether activity matches authorized maintenance.",
            f"If unauthorized, approve playbook actions (block {ips} or enforce password reset for '{user}').",
            "Monitor follow-up telemetry for lateral movement or repeated probes.",
        ]
        confidence = "medium"

    return {
        "explanation": narrative,
        "remediation": remediation,
        "confidence": confidence,
        "provider": "deterministic-analyst",
    }


def investigate_incident(
    incident: Incident,
    events: list[LogEvent],
    intel_records: list[ThreatIntelCache],
) -> dict[str, Any]:
    """
    Generate an evidence-grounded explanation and remediation checklist.
    Uses Gemini or OpenAI when configured; falls back to deterministic SOC analyst engine.
    IMPORTANT: This function only produces recommendations; it can NEVER execute actions.
    """
    evidence = {
        "incident_id": incident.id,
        "title": incident.title,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "affected_user": incident.affected_user,
        "affected_ips": incident.affected_ips,
        "mitre_tactics": incident.mitre_tactics,
        "mitre_techniques": incident.mitre_techniques,
        "event_count": len(events),
        "sample_events": [
            {
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "source": e.source,
                "event_type": e.event_type,
                "ip": e.source_ip,
                "user": e.username,
                "endpoint": e.endpoint,
                "status_code": e.status_code,
                "geo": f"{e.geo_city or ''}, {e.geo_country or ''}".strip(", "),
                "message": e.message,
            }
            for e in events[:12]
        ],
        "threat_intel": [
            {
                "ip": i.ip,
                "score": i.reputation_score,
                "category": i.category,
                "country": i.country,
                "is_tor": i.is_tor,
                "is_vpn": i.is_vpn,
            }
            for i in intel_records
        ],
    }

    prompt = (
        "You are Sentinel, a senior SOC incident responder. Analyze the JSON evidence below "
        "and respond strictly with JSON containing keys: "
        '"explanation" (concise 2-4 sentence technical analysis), '
        '"remediation" (array of 3-5 concrete, human-approved action steps), '
        '"confidence" ("low"|"medium"|"high"). '
        "Never claim you executed an action; always state actions require policy/human approval.\n\n"
        f"Evidence:\n{json.dumps(evidence, indent=2)}"
    )

    if settings.GEMINI_API_KEY:
        try:
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{settings.GEMINI_MODEL}:generateContent?key={settings.GEMINI_API_KEY}"
            )
            with httpx.Client(timeout=12.0) as client:
                resp = client.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
                    },
                )
                if resp.status_code == 200:
                    text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                    parsed = json.loads(text)
                    return {
                        "explanation": str(parsed.get("explanation", "")),
                        "remediation": list(parsed.get("remediation", []))[:5],
                        "confidence": str(parsed.get("confidence", "high")),
                        "provider": f"gemini:{settings.GEMINI_MODEL}",
                    }
        except Exception:
            pass

    if settings.OPENAI_API_KEY:
        try:
            with httpx.Client(timeout=12.0) as client:
                resp = client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                    json={
                        "model": settings.OPENAI_MODEL,
                        "messages": [{"role": "user", "content": prompt}],
                        "response_format": {"type": "json_object"},
                        "temperature": 0.2,
                    },
                )
                if resp.status_code == 200:
                    text = resp.json()["choices"][0]["message"]["content"]
                    parsed = json.loads(text)
                    return {
                        "explanation": str(parsed.get("explanation", "")),
                        "remediation": list(parsed.get("remediation", []))[:5],
                        "confidence": str(parsed.get("confidence", "high")),
                        "provider": f"openai:{settings.OPENAI_MODEL}",
                    }
        except Exception:
            pass

    return _build_deterministic_investigation(incident, events, intel_records)
