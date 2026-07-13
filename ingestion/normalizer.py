from typing import List
from ingestion.models import SecurityEvent

class Normalizer:
    """
    Ensures all SecurityEvents are structurally sound before correlation.
    """
    def normalize(self, events: List[SecurityEvent]) -> List[SecurityEvent]:
        normalized = []
        for event in events:
            # Basic cleanup / standardizations can happen here.
            if event.source_ip:
                event.source_ip = event.source_ip.strip()
            if event.username:
                event.username = event.username.lower()
                
            normalized.append(event)
        return normalized
