from typing import TypedDict, List, Dict, Any, Optional, Annotated
import operator
from pydantic import BaseModel, Field

class LogEntryModel(BaseModel):
    timestamp: str
    ip: str
    event: str
    kwargs: Dict[str, Any] = Field(default_factory=dict)

class ThreatModel(BaseModel):
    threat: str
    confidence: float
    reasons: List[str]
    details: str

class IncidentReportModel(BaseModel):
    threat_summary: str
    severity: str
    affected_assets: str
    mitre_attack: str
    recommended_actions: List[str]
    confidence: float

class EnrichedThreatModel(BaseModel):
    threat: str
    confidence: float
    reasons: List[str]
    details: str
    cve: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    ip_reputation: Optional[str] = None
    abuse_confidence_score: Optional[int] = None
    country: Optional[str] = None
    playbook_recommendation: Optional[str] = None

# Pure TypedDicts for LangGraph State to avoid MSGPACK warnings
class LogEntry(TypedDict):
    timestamp: str
    ip: str
    event: str
    kwargs: Dict[str, Any]

class Threat(TypedDict):
    threat: str
    confidence: float
    reasons: List[str]
    details: str

class EnrichedThreat(TypedDict):
    threat: str
    confidence: float
    reasons: List[str]
    details: str
    cve: Optional[str]
    mitre_tactic: Optional[str]
    mitre_technique_id: Optional[str]
    ip_reputation: Optional[str]
    abuse_confidence_score: Optional[int]
    country: Optional[str]
    playbook_recommendation: Optional[str]

class State(TypedDict):
    incident_id: str
    raw_logs: List[Dict[str, Any]]
    clean_logs: List[LogEntry]
    threats: List[Threat]
    enriched_threats: List[EnrichedThreat]
    risk_score: int
    severity: str
    report_markdown: str
    historical_incidents: Annotated[List[Dict[str, str]], operator.add]
    approved: bool
    response_actions: List[str]
    analyst_notes: str
