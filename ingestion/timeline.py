from typing import List
from ingestion.models import Incident

class TimelineBuilder:
    """
    Sorts all events within an incident chronologically to build a narrative.
    """
    def build(self, incidents: List[Incident]) -> List[Incident]:
        for incident in incidents:
            # Sort events by timestamp
            incident.events.sort(key=lambda e: e.timestamp)
        return incidents
