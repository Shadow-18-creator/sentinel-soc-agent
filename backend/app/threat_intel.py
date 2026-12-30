from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any
import httpx
from sqlalchemy.orm import Session

from .config import settings
from .models import ThreatIntelCache

# Offline threat intelligence dataset for realistic demos and air-gapped testing.
KNOWN_INTEL: dict[str, dict[str, Any]] = {
    "185.220.101.42": {
        "reputation_score": 94,
        "category": "tor_exit_node",
        "country": "DE",
        "city": "Frankfurt",
        "isp": "Zwiebelfreunde e.V.",
        "is_tor": True,
        "is_vpn": False,
        "is_known_malicious": True,
        "notes": "Observed in credential stuffing and brute-force campaigns across EU/US SaaS targets.",
    },
    "45.142.212.91": {
        "reputation_score": 88,
        "category": "credential_stuffer",
        "country": "NL",
        "city": "Amsterdam",
        "isp": "Bulletproof Host BV",
        "is_tor": False,
        "is_vpn": True,
        "is_known_malicious": True,
        "notes": "High-volume automated API scanning and password-spraying source.",
    },
    "194.26.135.77": {
        "reputation_score": 82,
        "category": "botnet_scanner",
        "country": "RU",
        "city": "Moscow",
        "isp": "Selectel Ltd",
        "is_tor": False,
        "is_vpn": True,
        "is_known_malicious": True,
        "notes": "Associated with automated reconnaissance against /admin and /api/v1/auth endpoints.",
    },
    "91.214.124.18": {
        "reputation_score": 76,
        "category": "anonymizing_vpn",
        "country": "RO",
        "city": "Bucharest",
        "isp": "M247 Europe SRL",
        "is_tor": False,
        "is_vpn": True,
        "is_known_malicious": True,
        "notes": "Commercial VPN exit frequently abused for suspicious post-compromise logins.",
    },
    "104.244.76.13": {
        "reputation_score": 12,
        "category": "corporate_egress",
        "country": "US",
        "city": "San Francisco",
        "isp": "FastNet Corp",
        "is_tor": False,
        "is_vpn": False,
        "is_known_malicious": False,
        "notes": "Verified office egress IP with clean reputation.",
    },
    "49.207.211.55": {
        "reputation_score": 8,
        "category": "residential_isp",
        "country": "IN",
        "city": "Bengaluru",
        "isp": "Airtel Broadband",
        "is_tor": False,
        "is_vpn": False,
        "is_known_malicious": False,
        "notes": "Clean residential ISP range matching user baseline.",
    },
    "177.71.128.14": {
        "reputation_score": 10,
        "category": "residential_isp",
        "country": "BR",
        "city": "Sao Paulo",
        "isp": "Vivo Fibra",
        "is_tor": False,
        "is_vpn": False,
        "is_known_malicious": False,
        "notes": "Clean residential ISP range.",
    },
}


def _heuristic_intel(ip: str) -> dict[str, Any]:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return {
                "reputation_score": 0,
                "category": "internal_network",
                "country": "LOCAL",
                "city": "Internal VPC",
                "isp": "Private Network",
                "is_tor": False,
                "is_vpn": False,
                "is_known_malicious": False,
                "source": "sentinel-local-intel",
                "notes": "RFC1918 / loopback internal address.",
            }
    except ValueError:
        pass

    if ip in KNOWN_INTEL:
        return {**KNOWN_INTEL[ip], "source": "sentinel-local-intel"}

    return {
        "reputation_score": 18,
        "category": "unknown_external",
        "country": "US",
        "city": "Unknown",
        "isp": "External Autonomous System",
        "is_tor": False,
        "is_vpn": False,
        "is_known_malicious": False,
        "source": "sentinel-local-intel",
        "notes": "No high-confidence abuse reports found in local threat feeds.",
    }


def check_ip_reputation(db: Session, ip: str | None) -> ThreatIntelCache | None:
    if not ip:
        return None

    cached = db.get(ThreatIntelCache, ip)
    if cached:
        return cached

    data = _heuristic_intel(ip)

    # Optional live AbuseIPDB lookup when API key is configured.
    if settings.ABUSEIPDB_API_KEY and data["category"] != "internal_network":
        try:
            with httpx.Client(timeout=4.0) as client:
                resp = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                )
                if resp.status_code == 200:
                    payload = resp.json().get("data", {})
                    score = int(payload.get("abuseConfidenceScore", 0))
                    data = {
                        "reputation_score": score,
                        "category": "abuseipdb_flagged" if score >= 50 else "clean",
                        "country": payload.get("countryCode") or data["country"],
                        "city": data["city"],
                        "isp": payload.get("isp") or data["isp"],
                        "is_tor": bool(payload.get("isTor", False)),
                        "is_vpn": data["is_vpn"],
                        "is_known_malicious": score >= 70,
                        "source": "abuseipdb",
                        "notes": f"Live AbuseIPDB check: {payload.get('totalReports', 0)} reports in last 90 days.",
                    }
        except Exception:
            pass

    entry = ThreatIntelCache(
        ip=ip,
        reputation_score=data["reputation_score"],
        category=data["category"],
        country=data["country"],
        city=data["city"],
        isp=data["isp"],
        is_tor=data["is_tor"],
        is_vpn=data["is_vpn"],
        is_known_malicious=data["is_known_malicious"],
        source=data["source"],
        notes=data["notes"],
        checked_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
