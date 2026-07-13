import json
import requests
from ingestion.parsers.ssh import SSHParser
from ingestion.parsers.apache import ApacheParser
from ingestion.parsers.bash import BashParser
from ingestion.normalizer import Normalizer
from ingestion.correlator import Correlator
from ingestion.timeline import TimelineBuilder
from ingestion.serializer import Serializer

FASTAPI_URL = "http://localhost:8000/analyze"

def main():
    print("Starting Enterprise SIEM Ingestion Pipeline...")
    
    # 1. Initialize Parsers
    ssh_parser = SSHParser()
    apache_parser = ApacheParser()
    bash_parser = BashParser()
    
    events = []
    
    print("Parsing /var/log/auth.log (SSH)...")
    events.extend(list(ssh_parser.parse("SOC-Labs/investigation/ssh.log")))
    
    print("Parsing /var/log/apache2/access.log...")
    events.extend(list(apache_parser.parse("SOC-Labs/investigation/access.log")))
    
    print("Parsing .bash_history...")
    events.extend(list(bash_parser.parse("SOC-Labs/investigation/.bash_history")))
    
    print(f"Parsed {len(events)} total SecurityEvents.")
    
    # 2. Normalize
    print("Normalizing events...")
    normalizer = Normalizer()
    events = normalizer.normalize(events)
    
    # 3. Correlate into Incidents
    print("Correlating events into Incidents...")
    correlator = Correlator()
    incidents = correlator.correlate(events)
    print(f"Generated {len(incidents)} Incidents.")
    
    # 4. Build Timeline
    print("Building chronological timelines...")
    timeline_builder = TimelineBuilder()
    incidents = timeline_builder.build(incidents)
    
    # 5. Serialize and Send
    print("Serializing and forwarding to AI Backend...")
    serializer = Serializer()
    
    for incident in incidents:
        # We only care about incidents with actual attacker activity, not just local commands
        # For this demo, let's look for incidents with multiple events or specific IPs
        if len(incident.events) < 2 and incident.source_ip == "localhost":
            continue
            
        payload = serializer.serialize_incident(incident)
        
        # Note: The LangGraph API currently expects a list of events/logs.
        # So we pass the timeline of events as the payload.
        # If the API accepts a full Incident object, we would pass `payload` instead.
        # We will pass the events list to match the platform's current JSON schema,
        # but the events are now fully normalized and chronological!
        
        print(f"--> Sending Incident {incident.incident_id} (IP: {incident.source_ip}) to LangGraph...")
        try:
            # We send the events array so it matches the expected schema of the `/analyze` endpoint
            response = requests.post(FASTAPI_URL, json=payload["events"], timeout=10)
            if response.status_code == 200:
                print(f"    Successfully queued Incident {incident.incident_id}!")
            else:
                print(f"    Failed to queue. Status Code: {response.status_code}")
        except Exception as e:
            print(f"    Connection Error: {e}. Is FastAPI running?")

    print("Ingestion Complete.")

if __name__ == "__main__":
    main()
