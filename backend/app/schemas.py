from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


class LogIngestPayload(BaseModel):
    timestamp: Optional[datetime] = None
    source: str = Field(default="api", description="auth | api | server | firewall")
    event_type: str = Field(default="api_request")
    severity: str = Field(default="low")
    source_ip: Optional[str] = None
    username: Optional[str] = None
    endpoint: Optional[str] = None
    http_method: Optional[str] = None
    status_code: Optional[int] = None
    geo_country: Optional[str] = None
    geo_city: Optional[str] = None
    user_agent: Optional[str] = None
    message: Optional[str] = None
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class BatchLogIngestPayload(BaseModel):
    events: list[LogIngestPayload]


class IncidentStatusUpdate(BaseModel):
    status: str  # open | investigating | contained | resolved | false_positive


class RuleUpdatePayload(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[float] = None
    window_minutes: Optional[int] = None
    severity: Optional[str] = None


class AdminDecisionPayload(BaseModel):
    admin_name: str = Field(default="soc-admin")
    note: str = Field(default="")
