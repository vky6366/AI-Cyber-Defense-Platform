from typing import List, Dict, Any
from ingestion.models import Incident, SecurityEvent

class Serializer:
    """
    Handles JSON serialization for our models to ensure clean API payloads.
    """
    def serialize_incident(self, incident: Incident) -> Dict[str, Any]:
        return {
            "incident_id": incident.incident_id,
            "source_ip": incident.source_ip,
            "host": incident.host,
            "events": [self._serialize_event(e, incident.source_ip) for e in incident.events]
        }
        
    def _serialize_event(self, event: SecurityEvent, incident_ip: str) -> Dict[str, Any]:
        return {
            "timestamp": event.timestamp.isoformat() + "Z",
            "ip": event.source_ip or incident_ip,
            "event": event.event_type,
            "severity": event.severity,
            "metadata": event.metadata,
            "raw_log": event.raw_log
        }
