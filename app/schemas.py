from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


# --------------------------------------------------------------------------- auth
class SignupRequest(BaseModel):
    org_name: str = Field(min_length=2, max_length=120)
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    prefix: str
    created_at: Any
    last_used_at: Any = None
    revoked_at: Any = None


# --------------------------------------------------------------------------- ingest
class JsonIngestRequest(BaseModel):
    logs: list[dict[str, Any]] = Field(default_factory=list)
    source_name: str = Field(default="api", max_length=120)
    format: Optional[str] = None
    client_id: Optional[str] = None


# --------------------------------------------------------------------------- clients
class ClientCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    contact_email: Optional[str] = Field(default=None, max_length=255)
    notes: Optional[str] = Field(default=None, max_length=1000)


class ClientUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    contact_email: Optional[str] = Field(default=None, max_length=255)
    notes: Optional[str] = Field(default=None, max_length=1000)
    is_active: Optional[bool] = None


# --------------------------------------------------------------------------- sharing / notifications / tuning
class ShareCreateRequest(BaseModel):
    expires_in_days: int = Field(default=7, ge=1, le=30)


class NotificationCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(min_length=2, max_length=16)  # slack | teams | webhook | email
    target: str = Field(min_length=5, max_length=500)
    min_severity: str = Field(default="High")


class SuppressionCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    rule_id: Optional[str] = Field(default=None, max_length=24)
    field: str = Field(min_length=2, max_length=24)  # source_ip | path | command | raw
    match_type: str = Field(default="exact")
    value: str = Field(min_length=1, max_length=600)
    note: Optional[str] = Field(default=None, max_length=500)
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=365)


class CustomRuleCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    yaml_text: str = Field(min_length=1, max_length=20000)


class LeadCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=255)
    company: Optional[str] = Field(default=None, max_length=160)
    role: Optional[str] = Field(default=None, max_length=120)
    message: Optional[str] = Field(default=None, max_length=2000)
    source: Optional[str] = Field(default="website", max_length=48)


# --------------------------------------------------------------------------- incidents
class ApproveRequest(BaseModel):
    approved: bool = True
    notes: str = Field(default="", max_length=2000)


class IncidentSummary(BaseModel):
    id: str
    title: str
    client_id: Optional[str] = None
    client_name: Optional[str] = None
    threat_type: str
    severity: str
    status: str
    risk_score: int
    confidence: float
    source_ips: list[str] = Field(default_factory=list)
    mitre: list[dict[str, Any]] = Field(default_factory=list)
    event_count: int
    created_at: Any
    updated_at: Any
    approved_by: Optional[str] = None
    approved_at: Any = None
    analyst_notes: Optional[str] = None


class IncidentEventOut(BaseModel):
    ts: Any = None
    source: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    event_type: str
    raw: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class ThreatIntelOut(BaseModel):
    indicator: str
    indicator_type: str
    source: str
    verdict: str
    score: Optional[int] = None
    country: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentDetail(IncidentSummary):
    report_markdown: str = ""
    executive_summary: str = ""
    ai_summary: Optional[str] = None
    recommended_actions: list[str] = Field(default_factory=list)
    source_name: Optional[str] = None
    events: list[IncidentEventOut] = Field(default_factory=list)
    intel: list[ThreatIntelOut] = Field(default_factory=list)


class IngestStats(BaseModel):
    files_processed: int
    formats: list[str]
    events_parsed: int
    rules_evaluated: int
    incidents_created: int
    llm_used: bool


class IngestResponse(BaseModel):
    stats: IngestStats
    incidents: list[IncidentSummary]
    message: str
