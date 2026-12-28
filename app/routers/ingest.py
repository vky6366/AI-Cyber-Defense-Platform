from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import Client, Organization
from app.parsers import (
    ParsedEvent,
    parse_content,
    parse_elastic_payload,
    parse_json_items,
    parse_mixed_lines,
    parse_wazuh_payload,
)
from app.pipeline import QuotaExceeded, TooManyEvents, run_pipeline
from app.presenters import incident_summary
from app.routers.clients import resolve_client
from app.schemas import IngestResponse, IngestStats, JsonIngestRequest
from app.security import Principal, get_principal

router = APIRouter(prefix="/api/v1", tags=["ingest"])

MAX_RAW_BODY_BYTES = 20 * 1024 * 1024


def _quota_response():
    return HTTPException(
        status_code=402,
        detail="Monthly incident quota reached for your plan. Contact sales to upgrade.",
    )


async def _finalize(
    db: Session,
    *,
    org: Organization,
    principal: Principal,
    events: list[ParsedEvent],
    source_name: str,
    formats: list[str],
    client: Optional[Client],
    files_processed: int = 1,
) -> IngestResponse:
    try:
        result = await run_pipeline(
            db,
            org=org,
            principal=principal,
            events=events,
            source_name=source_name,
            formats=sorted(set(f for f in formats if f)),
            client=client,
        )
    except QuotaExceeded:
        raise _quota_response() from None
    except TooManyEvents:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.") from None

    stats = IngestStats(
        files_processed=files_processed,
        formats=result.stats.formats,
        events_parsed=result.stats.events_parsed,
        rules_evaluated=result.stats.rules_evaluated,
        incidents_created=result.stats.incidents_created,
        llm_used=result.stats.llm_used,
    )
    if stats.incidents_created == 0:
        message = f"Parsed {stats.events_parsed} events. No threats matched the detection rules."
    else:
        message = f"Parsed {stats.events_parsed} events and created {stats.incidents_created} incident(s) for analyst review."
    return IngestResponse(stats=stats, incidents=[incident_summary(inc) for inc in result.incidents], message=message)


def _org_or_404(db: Session, principal: Principal) -> Organization:
    org = db.get(Organization, principal.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organisation not found.")
    return org


async def _read_body(request: Request, limit: int = MAX_RAW_BODY_BYTES) -> bytes:
    data = await request.body()
    if len(data) > limit:
        raise HTTPException(status_code=413, detail="Request body exceeds the maximum allowed size.")
    return data


def _parse_json_body(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        raise HTTPException(status_code=422, detail="Request body is not valid JSON.") from None


@router.post("/ingest", response_model=IngestResponse)
async def ingest_files(
    files: list[UploadFile] = File(...),
    client_id: Optional[str] = Form(default=None),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    if not files:
        raise HTTPException(status_code=422, detail="Upload at least one log file.")
    if len(files) > 20:
        raise HTTPException(status_code=422, detail="A maximum of 20 files can be uploaded at once.")

    org = _org_or_404(db, principal)
    client = resolve_client(db, org.id, client_id)

    events: list[ParsedEvent] = []
    formats: list[str] = []
    total_bytes = 0
    for upload in files:
        data = await upload.read(settings.max_upload_bytes + 1)
        total_bytes += len(data)
        if len(data) > settings.max_upload_bytes:
            raise HTTPException(status_code=413, detail="A file exceeds the maximum allowed upload size.")
        if total_bytes > settings.max_upload_bytes * 4:
            raise HTTPException(status_code=413, detail="Total upload size exceeds the limit.")
        text = data.decode("utf-8", errors="replace")
        fmt, parsed = parse_content(upload.filename or "upload.log", text)
        if parsed:
            formats.append(fmt)
            events.extend(parsed)
        if len(events) > settings.max_events_per_ingest:
            raise HTTPException(status_code=413, detail="Too many log events in one ingest request.")

    if not events:
        raise HTTPException(
            status_code=422,
            detail="No recognised log events were found. Supported formats: SSH auth.log, Apache/Nginx access log, bash history, JSON logs.",
        )

    source_name = ", ".join((f.filename or "upload") for f in files)[:160]
    return await _finalize(
        db, org=org, principal=principal, events=events, source_name=source_name,
        formats=formats, client=client, files_processed=len(files),
    )


@router.post("/ingest/json", response_model=IngestResponse)
async def ingest_json(
    payload: JsonIngestRequest,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    if not payload.logs:
        raise HTTPException(status_code=422, detail="Provide at least one log entry.")
    org = _org_or_404(db, principal)
    client = resolve_client(db, org.id, payload.client_id)
    events = parse_json_items([item for item in payload.logs if isinstance(item, dict)], source="json")
    if not events:
        raise HTTPException(status_code=422, detail="No valid log entries could be parsed.")
    if len(events) > settings.max_events_per_ingest:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.")
    return await _finalize(
        db, org=org, principal=principal, events=events,
        source_name=payload.source_name or "api", formats=["json"], client=client,
    )


@router.post("/ingest/syslog", response_model=IngestResponse)
async def ingest_syslog(
    request: Request,
    client_id: Optional[str] = Query(default=None),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Generic connector for newline-delimited SSH/web/JSON syslog lines (text/plain or JSON)."""
    data = await _read_body(request)
    content_type = (request.headers.get("content-type") or "").lower()
    text = ""
    if "json" in content_type or data.lstrip().startswith((b"{", b"[")):
        payload = _parse_json_body(data)
        if isinstance(payload, dict):
            lines = payload.get("lines") or payload.get("logs") or []
            if isinstance(lines, list):
                text = "\n".join(str(x) for x in lines)
            elif isinstance(payload.get("text"), str):
                text = payload["text"]
        elif isinstance(payload, list):
            text = "\n".join(str(x) for x in payload)
    else:
        text = data.decode("utf-8", errors="replace")

    org = _org_or_404(db, principal)
    client = resolve_client(db, org.id, client_id)
    events = parse_mixed_lines(text)
    if not events:
        raise HTTPException(status_code=422, detail="No recognised SSH, web or JSON log lines were found.")
    if len(events) > settings.max_events_per_ingest:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.")
    return await _finalize(
        db, org=org, principal=principal, events=events, source_name="syslog",
        formats=["syslog"], client=client,
    )


@router.post("/ingest/wazuh", response_model=IngestResponse)
async def ingest_wazuh(
    request: Request,
    client_id: Optional[str] = Query(default=None),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Ingest Wazuh alerts (single alert, list of alerts, or {'alerts': [...]})."""
    payload = _parse_json_body(await _read_body(request))
    org = _org_or_404(db, principal)
    client = resolve_client(db, org.id, client_id)
    events = parse_wazuh_payload(payload)
    if not events:
        raise HTTPException(status_code=422, detail="No Wazuh alerts could be parsed.")
    if len(events) > settings.max_events_per_ingest:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.")
    return await _finalize(
        db, org=org, principal=principal, events=events, source_name="wazuh",
        formats=["wazuh"], client=client,
    )


@router.post("/ingest/elastic", response_model=IngestResponse)
async def ingest_elastic(
    request: Request,
    client_id: Optional[str] = Query(default=None),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Ingest Elasticsearch / OpenSearch style documents (ECS fields supported)."""
    payload = _parse_json_body(await _read_body(request))
    org = _org_or_404(db, principal)
    client = resolve_client(db, org.id, client_id)
    events = parse_elastic_payload(payload)
    if not events:
        raise HTTPException(status_code=422, detail="No Elastic/ECS documents could be parsed.")
    if len(events) > settings.max_events_per_ingest:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.")
    return await _finalize(
        db, org=org, principal=principal, events=events, source_name="elastic",
        formats=["elastic"], client=client,
    )


@router.post("/demo/sample", response_model=IngestResponse)
async def run_sample_attack(
    client_id: Optional[str] = Query(default=None),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Run the bundled sample attack logs — used for onboarding and demos."""
    sample_dir = settings.samples_dir / "attack"
    if not sample_dir.exists():
        raise HTTPException(status_code=404, detail="Sample logs are not available on this deployment.")
    org = _org_or_404(db, principal)
    client = resolve_client(db, org.id, client_id)

    events: list[ParsedEvent] = []
    formats: list[str] = []
    fallback = datetime.now(timezone.utc)
    for filename in ("ssh.log", "access.log", "bash_history"):
        path = sample_dir / filename
        if not path.exists():
            continue
        fmt, parsed = parse_content(filename, path.read_text(encoding="utf-8"), fallback_ts=fallback)
        if parsed:
            formats.append(fmt)
            events.extend(parsed)
    if not events:
        raise HTTPException(status_code=404, detail="Sample logs are empty.")

    response = await _finalize(
        db, org=org, principal=principal, events=events, source_name="sample:attack",
        formats=formats, client=client, files_processed=len(formats),
    )
    response.message = f"Sample attack analysed: {response.stats.events_parsed} events, {response.stats.incidents_created} incident(s) created."
    return response
