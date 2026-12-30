from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


def build_scenario_events(scenario: str) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)

    if scenario == "brute_force_geo":
        # Exact signature example: brute force followed by unusual location login.
        events = []
        for i in range(6):
            events.append(
                {
                    "timestamp": (now - timedelta(minutes=6 - i)).isoformat(),
                    "source": "auth",
                    "event_type": "login_failed",
                    "severity": "medium",
                    "source_ip": "185.220.101.42",
                    "username": "alex.chen",
                    "endpoint": "/api/v1/auth/login",
                    "http_method": "POST",
                    "status_code": 401,
                    "geo_country": "DE",
                    "geo_city": "Frankfurt",
                    "user_agent": "python-requests/2.31.0",
                    "message": f"Invalid password attempt #{i + 1} for user alex.chen from Tor exit node.",
                }
            )
        events.append(
            {
                "timestamp": now.isoformat(),
                "source": "auth",
                "event_type": "login_success",
                "severity": "high",
                "source_ip": "185.220.101.42",
                "username": "alex.chen",
                "endpoint": "/api/v1/auth/login",
                "http_method": "POST",
                "status_code": 200,
                "geo_country": "DE",
                "geo_city": "Frankfurt",
                "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
                "message": "Successful login for alex.chen from unusual geography (DE vs baseline US).",
            }
        )
        return events

    if scenario == "api_abuse":
        endpoints = [
            "/api/v1/users/export",
            "/api/v1/admin/config",
            "/api/v1/auth/token",
            "/api/v1/invoices/99102",
            "/api/v1/users/search",
            "/api/v1/keys/list",
            "/api/v1/admin/audit",
            "/api/v1/users/export",
            "/api/v1/auth/token",
            "/api/v1/secrets/env",
        ]
        return [
            {
                "timestamp": (now - timedelta(seconds=(10 - idx) * 18)).isoformat(),
                "source": "api",
                "event_type": "api_request",
                "severity": "medium" if idx < 6 else "high",
                "source_ip": "45.142.212.91",
                "username": None,
                "endpoint": ep,
                "http_method": "GET",
                "status_code": 403 if "admin" in ep or "secrets" in ep or "keys" in ep else 429,
                "geo_country": "NL",
                "geo_city": "Amsterdam",
                "user_agent": "curl/8.4.0 (automated-scanner)",
                "message": f"High-rate automated request to {ep} flagged by API anomaly detector.",
            }
            for idx, ep in enumerate(endpoints)
        ]

    if scenario == "priv_esc_probe":
        paths = [
            ("/api/v1/iam/roles", 403),
            ("/api/v1/admin/users", 403),
            ("/api/v1/secrets/rotate", 401),
            ("/api/v1/internal/flags", 403),
        ]
        return [
            {
                "timestamp": (now - timedelta(minutes=3 - i)).isoformat(),
                "source": "api",
                "event_type": "unauthorized_access",
                "severity": "high",
                "source_ip": "194.26.135.77",
                "username": "priya.nair",
                "endpoint": path,
                "http_method": "POST",
                "status_code": code,
                "geo_country": "RU",
                "geo_city": "Moscow",
                "user_agent": "Go-http-client/1.1",
                "message": f"Unauthorized privilege escalation probe on {path} (HTTP {code}).",
            }
            for i, (path, code) in enumerate(paths)
        ]

    if scenario == "baseline_traffic":
        return [
            {
                "timestamp": (now - timedelta(minutes=8)).isoformat(),
                "source": "auth",
                "event_type": "login_success",
                "severity": "info",
                "source_ip": "104.244.76.13",
                "username": "alex.chen",
                "endpoint": "/api/v1/auth/login",
                "http_method": "POST",
                "status_code": 200,
                "geo_country": "US",
                "geo_city": "San Francisco",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)",
                "message": "Normal corporate login from verified egress IP.",
            },
            {
                "timestamp": (now - timedelta(minutes=5)).isoformat(),
                "source": "api",
                "event_type": "api_request",
                "severity": "info",
                "source_ip": "49.207.211.55",
                "username": "priya.nair",
                "endpoint": "/api/v1/reports/monthly",
                "http_method": "GET",
                "status_code": 200,
                "geo_country": "IN",
                "geo_city": "Bengaluru",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "message": "Routine dashboard report fetch.",
            },
            {
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "source": "server",
                "event_type": "health_check",
                "severity": "info",
                "source_ip": "10.0.1.24",
                "username": "svc-billing",
                "endpoint": "/healthz",
                "http_method": "GET",
                "status_code": 200,
                "geo_country": "LOCAL",
                "geo_city": "Internal VPC",
                "user_agent": "kube-probe/1.30",
                "message": "Internal Kubernetes readiness check succeeded.",
            },
        ]

    if scenario == "protected_target_test":
        # Demonstrates the deterministic guardrail blocking automated suspension of breakglass-admin.
        return [
            {
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "source": "auth",
                "event_type": "login_success",
                "severity": "high",
                "source_ip": "91.214.124.18",
                "username": "breakglass-admin",
                "endpoint": "/api/v1/auth/login",
                "http_method": "POST",
                "status_code": 200,
                "geo_country": "RO",
                "geo_city": "Bucharest",
                "user_agent": "Mozilla/5.0",
                "message": "Unusual login on protected breakglass-admin account to verify safety guardrail.",
            }
        ]

    raise ValueError(f"Unknown simulation scenario: {scenario}")
