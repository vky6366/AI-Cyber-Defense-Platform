from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Dict, Any, List

@dataclass
class SecurityEvent:
    timestamp: datetime
    event_type: str
    severity: str
    raw_log: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class Incident:
    incident_id: str
    source_ip: str
    host: str
    events: List[SecurityEvent] = field(default_factory=list)
