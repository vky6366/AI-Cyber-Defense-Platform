from dotenv import load_dotenv
load_dotenv()
import os
import uuid
import warnings
import logging
import traceback
from typing import List, Dict, Any, Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)
from fastapi import FastAPI, HTTPException, Depends, File, UploadFile
from sqlalchemy.orm import Session
from pydantic import BaseModel
import tempfile
import shutil

from ingestion.parsers.ssh import SSHParser
from ingestion.parsers.apache import ApacheParser
from ingestion.parsers.bash import BashParser
from ingestion.normalizer import Normalizer
from ingestion.correlator import Correlator
from ingestion.timeline import TimelineBuilder
from ingestion.serializer import Serializer

from src.database import get_db, Base, engine
from src.models import Incident, AuditLog, ThreatIntelligence, IncidentArtifact
from src.graph import build_graph

# Try to use LangGraph's Postgres checkpointer, fallback to memory if error
try:
    from langgraph.checkpoint.postgres import PostgresSaver
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    from psycopg_pool import ConnectionPool, AsyncConnectionPool
    
    # Suppress async pool deprecation warning since we use it at module level
    warnings.filterwarnings("ignore", category=RuntimeWarning, module="psycopg_pool")
    logging.getLogger("psycopg.pool").setLevel(logging.ERROR)
    
    import psycopg
    DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://postgres:Kalyan@localhost:5432/cyberdefense")
    
    # Run setup synchronously with autocommit=True to avoid transaction errors
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        PostgresSaver(conn).setup()
        
    # We defer creating the async pool until the lifespan event
    USING_POSTGRES_CHECKPOINTER = True
    pool = None
except Exception as e:
    logger.warning(f"Failed to run PostgresSaver setup ({e}). Falling back to MemorySaver.")
    USING_POSTGRES_CHECKPOINTER = False
    pool = None

# Initialize Database
Base.metadata.create_all(bind=engine)

from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from contextlib import asynccontextmanager

workflow = build_graph()
graph_app = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global pool, graph_app
    if USING_POSTGRES_CHECKPOINTER:
        try:
            from psycopg_pool import AsyncConnectionPool
            from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
            pool = AsyncConnectionPool(conninfo=DATABASE_URL)
            checkpointer = AsyncPostgresSaver(pool)
            graph_app = workflow.compile(checkpointer=checkpointer, interrupt_before=["approval"])
        except Exception as e:
            logger.warning(f"Failed to initialize AsyncPostgresSaver in lifespan ({e}). Falling back to MemorySaver.")
            from langgraph.checkpoint.memory import MemorySaver
            graph_app = workflow.compile(checkpointer=MemorySaver(), interrupt_before=["approval"])
    else:
        from langgraph.checkpoint.memory import MemorySaver
        graph_app = workflow.compile(checkpointer=MemorySaver(), interrupt_before=["approval"])
        
    yield
    if pool:
        await pool.close()

app = FastAPI(title="AI-Powered SOC Analyst Platform API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# workflow is already built and graph_app is compiled in lifespan

class AnalyzeRequest(BaseModel):
    logs: List[Dict[str, Any]]

class ApproveRequest(BaseModel):
    approved: bool
    notes: Optional[str] = ""

@app.get("/health", summary="Health Check", description="Returns the health status of the API")
def health_check():
    return {"status": "healthy"}

@app.post(
    "/ingest",
    summary="Ingest and parse log files",
    description="Upload log files (SSH, Apache, Bash) to parse, normalize, correlate, and serialize them for analysis."
)
async def ingest_logs(files: List[UploadFile] = File(...)):
    events = []
    
    with tempfile.TemporaryDirectory() as temp_dir:
        for file in files:
            file_path = os.path.join(temp_dir, file.filename)
            with open(file_path, "wb") as buffer:
                shutil.copyfileobj(file.file, buffer)
                
            # Determine parser based on filename
            filename_lower = file.filename.lower()
            try:
                if "ssh" in filename_lower or "auth" in filename_lower:
                    events.extend(list(SSHParser().parse(file_path)))
                elif "access" in filename_lower or "apache" in filename_lower:
                    events.extend(list(ApacheParser().parse(file_path)))
                elif "bash" in filename_lower:
                    events.extend(list(BashParser().parse(file_path)))
                else:
                    logger.warning(f"Unknown log type for file: {file.filename}")
            except Exception as e:
                logger.error(f"Error parsing file {file.filename}: {e}")
                
    if not events:
        return {"message": "No events parsed from uploaded files.", "logs": []}
        
    events = Normalizer().normalize(events)
    incidents = Correlator().correlate(events)
    incidents = TimelineBuilder().build(incidents)
    serializer = Serializer()
    
    serialized_payloads = []
    for incident in incidents:
        if len(incident.events) < 2 and incident.source_ip == "localhost":
            continue
        serialized_payloads.append(serializer.serialize_incident(incident))
        
    return {
        "message": f"Successfully parsed and correlated events into {len(serialized_payloads)} incidents.",
        "incidents": serialized_payloads
    }

@app.post(
    "/analyze",
    summary="Analyze security logs",
    description="Accepts a list of raw security logs, processes them using the AI LangGraph agents, and creates a new incident if a threat is detected."
)
async def analyze_logs(request: AnalyzeRequest, db: Session = Depends(get_db)):
    incident_id = str(uuid.uuid4())
    
    # Start graph execution
    config = {"configurable": {"thread_id": incident_id}}
    initial_state = {
        "incident_id": incident_id,
        "raw_logs": request.logs
    }
    
    # Run the graph asynchronously
    try:
        final_state = await graph_app.ainvoke(initial_state, config=config)
    except Exception as e:
        error_trace = traceback.format_exc()
        logger.error(f"Graph execution failed: {error_trace}")
        raise HTTPException(status_code=500, detail=f"Graph execution failed: {e}\n{error_trace}")
        
    # Check if incident was created in DB
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        severity = final_state.get("severity", "Unknown")
        return {"incident_id": incident_id, "severity": severity, "status": "completed", "message": "No incident recorded or auto-resolved."}
        
    return {
        "incident_id": incident.incident_id,
        "severity": incident.severity,
        "status": incident.status
    }

@app.post(
    "/upload-and-analyze",
    summary="Upload logs and run full AI analysis",
    description="Upload raw log files. This route parses them, correlates incidents, and automatically triggers the LangGraph AI analysis for each detected incident."
)
async def upload_and_analyze(files: List[UploadFile] = File(...), db: Session = Depends(get_db)):
    events = []
    
    with tempfile.TemporaryDirectory() as temp_dir:
        for file in files:
            file_path = os.path.join(temp_dir, file.filename)
            with open(file_path, "wb") as buffer:
                shutil.copyfileobj(file.file, buffer)
                
            # Determine parser based on filename
            filename_lower = file.filename.lower()
            try:
                if "ssh" in filename_lower or "auth" in filename_lower:
                    events.extend(list(SSHParser().parse(file_path)))
                elif "access" in filename_lower or "apache" in filename_lower:
                    events.extend(list(ApacheParser().parse(file_path)))
                elif "bash" in filename_lower:
                    events.extend(list(BashParser().parse(file_path)))
                else:
                    logger.warning(f"Unknown log type for file: {file.filename}")
            except Exception as e:
                logger.error(f"Error parsing file {file.filename}: {e}")
                
    if not events:
        return {"message": "No events parsed from uploaded files.", "results": []}
        
    events = Normalizer().normalize(events)
    incidents = Correlator().correlate(events)
    incidents = TimelineBuilder().build(incidents)
    serializer = Serializer()
    
    results = []
    for incident_obj in incidents:
        if len(incident_obj.events) < 2 and incident_obj.source_ip == "localhost":
            continue
            
        payload = serializer.serialize_incident(incident_obj)
        incident_id = str(uuid.uuid4())
        
        config = {"configurable": {"thread_id": incident_id}}
        initial_state = {
            "incident_id": incident_id,
            "raw_logs": payload["events"]
        }
        
        try:
            final_state = await graph_app.ainvoke(initial_state, config=config)
            
            db_incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
            if db_incident:
                results.append({
                    "incident_id": db_incident.incident_id,
                    "severity": db_incident.severity,
                    "status": db_incident.status
                })
            else:
                severity = final_state.get("severity", "Unknown")
                results.append({
                    "incident_id": incident_id,
                    "severity": severity,
                    "status": "completed",
                    "message": "No incident recorded or auto-resolved."
                })
        except Exception as e:
            logger.error(f"Graph execution failed for {incident_id}: {e}")
            results.append({
                "incident_id": incident_id,
                "status": "failed",
                "error": str(e)
            })
            
    return {
        "message": f"Processed {len(results)} incidents.",
        "results": results
    }

@app.get(
    "/incidents",
    summary="Get all incidents",
    description="Retrieve a list of all security incidents recorded in the database."
)
def get_incidents(db: Session = Depends(get_db)):
    incidents = db.query(Incident).all()
    return incidents

@app.get(
    "/incidents/{incident_id}",
    summary="Get incident details",
    description="Retrieve detailed information about a specific incident by its ID."
)
async def get_incident(incident_id: str, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
        
    incident_dict = {
        "incident_id": incident.incident_id,
        "timestamp": incident.timestamp,
        "severity": incident.severity,
        "threat_type": incident.threat_type,
        "status": incident.status,
        "approved": incident.approved,
        "analyst_notes": incident.analyst_notes
    }
    
    # Try to fetch report from LangGraph state
    try:
        config = {"configurable": {"thread_id": incident_id}}
        # If checkpointer is async, use aget_state. If sync, use get_state.
        # graph_app exposes both, we can try async since we use async endpoints
        state = await graph_app.aget_state(config)
        if state and hasattr(state, "values"):
            incident_dict["report"] = state.values.get("report_markdown")
    except Exception as e:
        logger.error(f"Failed to fetch state for report: {e}")
        
    return incident_dict

@app.post(
    "/incidents/{incident_id}/approve",
    summary="Approve or Reject an incident",
    description="Human-in-the-loop approval gate. Determines if an incident response should be executed or rejected."
)
async def approve_incident(incident_id: str, request: ApproveRequest, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
        
    if incident.status != "pending_approval":
        raise HTTPException(status_code=400, detail=f"Incident is in {incident.status} state, cannot approve.")
        
    # Update DB
    incident.approved = request.approved
    incident.analyst_notes = request.notes
    incident.status = "approved" if request.approved else "rejected"
    
    # Audit log
    audit = AuditLog(
        action=f"Incident {incident.status}",
        notes=request.notes
    )
    db.add(audit)
    db.commit()
    
    # Resume Graph
    config = {"configurable": {"thread_id": incident_id}}
    state_update = {"approved": request.approved, "analyst_notes": request.notes}
    try:
        # Update the state to inject the manual input as the approval node
        await graph_app.aupdate_state(config, state_update, as_node="approval")
        # Continue execution
        final_state = await graph_app.ainvoke(None, config=config)
    except Exception as e:
        logging.error(f"Error resuming graph: {e}")
        raise HTTPException(status_code=500, detail=f"Graph resume failed: {e}")
        
    return {"status": incident.status, "message": "Incident updated and report generated."}
    
@app.post("/incidents/{incident_id}/reject")
async def reject_incident(incident_id: str, request: ApproveRequest, db: Session = Depends(get_db)):
    request.approved = False
    return await approve_incident(incident_id, request, db)

from sqlalchemy import func

@app.get(
    "/intel/{incident_id}",
    summary="Get threat intelligence for incident",
    description="Retrieve any gathered threat intelligence data associated with a specific incident."
)
def get_intel(incident_id: str, db: Session = Depends(get_db)):
    intel = db.query(ThreatIntelligence).filter(ThreatIntelligence.incident_id == incident_id).all()
    return intel

@app.get(
    "/intel/top-threats",
    summary="Get top threat IPs",
    description="Aggregate threat intelligence to list the top malicious IP addresses seen across incidents."
)
def get_top_threats(db: Session = Depends(get_db)):
    # Group by IP and count
    top_ips = db.query(
        ThreatIntelligence.ip_address,
        func.count(ThreatIntelligence.id).label('count')
    ).group_by(ThreatIntelligence.ip_address).order_by(func.count(ThreatIntelligence.id).desc()).limit(10).all()
    
    return [{"ip": ip, "count": count} for ip, count in top_ips]

class IPRequest(BaseModel):
    ip: str

@app.post(
    "/intel/ip",
    summary="Check IP reputation",
    description="Check the reputation of a specific IP address using AbuseIPDB."
)
def check_ip(request: IPRequest):
    import requests
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return {"error": "ABUSEIPDB_API_KEY not configured"}
        
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": request.ip, "maxAgeInDays": 90}
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        return response.json()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get(
    "/artifacts/{artifact_value}/incidents",
    summary="Get incidents by artifact",
    description="Returns all incidents correlated with a specific artifact value (e.g., an IP address, username, or domain)."
)
def get_incidents_by_artifact(artifact_value: str, db: Session = Depends(get_db)):
    artifacts = db.query(IncidentArtifact).filter(IncidentArtifact.artifact_value == artifact_value).all()
    if not artifacts:
        return {"artifact": artifact_value, "incidents": []}
        
    incident_ids = list(set([a.incident_id for a in artifacts]))
    
    # Fetch incident details for these IDs
    incidents = db.query(Incident).filter(Incident.incident_id.in_(incident_ids)).all()
    return {"artifact": artifact_value, "incidents": incidents}

import os
if os.path.exists('frontend'):
    app.mount('/', StaticFiles(directory='frontend', html=True), name='frontend')

