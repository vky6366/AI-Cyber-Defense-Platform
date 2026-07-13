from typing import List, Dict
import uuid
from datetime import datetime
from ingestion.models import SecurityEvent, Incident

class Correlator:
    """
    Groups individual SecurityEvents into logical Incidents based on source IP.
    """
    def correlate(self, events: List[SecurityEvent]) -> List[Incident]:
        grouped_by_ip: Dict[str, List[SecurityEvent]] = {}
        
        for event in events:
            # For local commands without an IP, we might group by 'localhost'
            # But we'll try to find a primary attacker IP if possible.
            ip = event.source_ip or "localhost"
            if ip not in grouped_by_ip:
                grouped_by_ip[ip] = []
            grouped_by_ip[ip].append(event)
            
        incidents = []
        for ip, evt_list in grouped_by_ip.items():
            # Generate a unique incident ID
            inc_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:4].upper()}"
            
            # Find the most common hostname
            hostnames = [e.hostname for e in evt_list if e.hostname]
            host = hostnames[0] if hostnames else "unknown-host"
            
            incident = Incident(
                incident_id=inc_id,
                source_ip=ip,
                host=host,
                events=evt_list
            )
            incidents.append(incident)
            
        return incidents
