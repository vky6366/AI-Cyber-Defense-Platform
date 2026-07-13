import os
import json
from dotenv import load_dotenv
from src.graph import build_graph

# Load environment variables (e.g., OPENAI_API_KEY)
load_dotenv()

import asyncio
import sys
import io

# Force UTF-8 encoding for Windows console to handle ASCII arrows
if sys.stdout.encoding.lower() != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

async def run():
    print("Initializing AI-Powered SOC Analyst Platform (Phase 2 - MCP Integrated)...")
    
    # Check for API key
    if not os.getenv("OPENAI_API_KEY"):
        print("\n[WARNING]: OPENAI_API_KEY is not set in the environment or .env file.")
        print("The agents will use heuristic fallback logic instead of LLMs.\n")
    else:
        print("\n[INFO]: OPENAI_API_KEY detected. Agents will use LLMs.\n")
    
    # Build graph
    from langgraph.checkpoint.memory import MemorySaver
    memory = MemorySaver()
    app = build_graph().compile(checkpointer=memory)
    
    # 1. Ingest SOC Logs
    print("\n" + "=" * 50)
    print("INGESTING REAL SOC LAB LOGS")
    print("=" * 50)
    
    from ingestion.parsers.ssh import SSHParser
    from ingestion.parsers.apache import ApacheParser
    from ingestion.parsers.bash import BashParser
    from ingestion.normalizer import Normalizer
    from ingestion.correlator import Correlator
    from ingestion.timeline import TimelineBuilder
    from ingestion.serializer import Serializer
    
    events = []
    events.extend(list(SSHParser().parse("SOC-Labs/investigation/ssh.log")))
    events.extend(list(ApacheParser().parse("SOC-Labs/investigation/access.log")))
    events.extend(list(BashParser().parse("SOC-Labs/investigation/.bash_history")))
    
    events = Normalizer().normalize(events)
    incidents = Correlator().correlate(events)
    incidents = TimelineBuilder().build(incidents)
    serializer = Serializer()
    
    config = {"configurable": {"thread_id": "security_monitor_real"}}
    
    for i, incident in enumerate(incidents, 1):
        if len(incident.events) < 2 and incident.source_ip == "localhost":
            continue
            
        print("\n" + "*" * 50)
        print(f"RUN {i}: Analyzing Incident {incident.incident_id} (IP: {incident.source_ip})")
        print("*" * 50)
        
        payload = serializer.serialize_incident(incident)
        initial_state = {"raw_logs": payload["events"]}
        final_state_update = {}
        
        async for output in app.astream(initial_state, config=config):
            for node_name, state_update in output.items():
                print(f"--- Completed Node: {node_name} ---")
                if "enriched_threats" in state_update:
                    print(f"  Enriched {len(state_update['enriched_threats'])} threats.")
                    for t in state_update["enriched_threats"]:
                        print(f"    - {t.get('threat', '')} | {t.get('details', '').splitlines()[-1] if 'MEMORY' in t.get('details', '') else ''}")
                final_state_update.update(state_update)
                    
        final_report = final_state_update.get("report_markdown", "No report generated.")
        
        print("\n" + "=" * 50)
        print(f"FINAL INCIDENT REPORT - {incident.incident_id}")
        print("=" * 50 + "\n")
        print(final_report)

if __name__ == "__main__":
    asyncio.run(run())
