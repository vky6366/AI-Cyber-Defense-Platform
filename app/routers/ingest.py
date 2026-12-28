from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import Organization
from app.parsers import ParsedEvent, parse_content, parse_json_items
from app.pipeline import QuotaExceeded, TooManyEvents, run_pipeline
from app.presenters import incident_summary
from app.schemas import IngestResponse, IngestStats, JsonIngestRequest
from app.security import Principal, get_principal

router = APIRouter(prefix="/api/v1", tags=["ingest"])


def _quota_response():
    return HTTPException(
        status_code=402,
        detail="Monthly incident quota reached for your plan. Contact sales to upgrade.",
    )


async def _responses_from_result(result) -> dict:
    return {
        "stats": IngestStats(
            files_processed=0,  # filled by caller
            formats=result.stats.formats,
            events_parsed=result.stats.events_parsed,
            rules_evaluated=result.stats.rules_evaluated,
            incidents_created=result.stats.incidents_created,
            llm_used=result.stats.llm_used,
        ),
        "incidents": [incident_summary(inc) for inc in result.incidents],
    }


@router.post("/ingest", response_model=IngestResponse)
async def ingest_files(
    files: list[UploadFile] = File(...),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    if not files:
        raise HTTPException(status_code=422, detail="Upload at least one log file.")
    if len(files) > 20:
        raise HTTPException(status_code=422, detail="A maximum of 20 files can be uploaded at once.")

    org = db.get(Organization, principal.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organisation not found.")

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
    try:
        result = await run_pipeline(
            db,
            org=org,
            principal=principal,
            events=events,
            source_name=source_name,
            formats=sorted(set(formats)),
        )
    except QuotaExceeded:
        raise _quota_response() from None
    except TooManyEvents:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.") from None

    stats = IngestStats(
        files_processed=len(files),
        formats=result.stats.formats,
        events_parsed=result.stats.events_parsed,
        rules_evaluated=result.stats.rules_evaluated,
        incidents_created=result.stats.incidents_created,
        llm_used=result.stats.llm_used,
    )
    if stats.incidents_created == 0:
        message = f"Parsed {stats.events_parsed} events across {len(files)} file(s). No threats matched the detection rules."
    else:
        message = f"Parsed {stats.events_parsed} events and created {stats.incidents_created} incident(s) for analyst review."
    return IngestResponse(stats=stats, incidents=[incident_summary(inc) for inc in result.incidents], message=message)


@router.post("/ingest/json", response_model=IngestResponse)
async def ingest_json(
    payload: JsonIngestRequest,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    if not payload.logs:
        raise HTTPException(status_code=422, detail="Provide at least one log entry.")
    org = db.get(Organization, principal.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organisation not found.")
    events = parse_json_items([item for item in payload.logs if isinstance(item, dict)], source="json")
    if not events:
        raise HTTPException(status_code=422, detail="No valid log entries could be parsed.")
    if len(events) > settings.max_events_per_ingest:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.")
    try:
        result = await run_pipeline(
            db,
            org=org,
            principal=principal,
            events=events,
            source_name=payload.source_name or "api",
            formats=["json"],
        )
    except QuotaExceeded:
        raise _quota_response() from None
    except TooManyEvents:
        raise HTTPException(status_code=413, detail="Too many log events in one ingest request.") from None

    stats = IngestStats(
        files_processed=1,
        formats=result.stats.formats,
        events_parsed=result.stats.events_parsed,
        rules_evaluated=result.stats.rules_evaluated,
        incidents_created=result.stats.incidents_created,
        llm_used=result.stats.llm_used,
    )
    message = (
        f"Parsed {stats.events_parsed} events and created {stats.incidents_created} incident(s) for analyst review."
        if stats.incidents_created
        else f"Parsed {stats.events_parsed} events. No threats matched the detection rules."
    )
    return IngestResponse(stats=stats, incidents=[incident_summary(inc) for inc in result.incidents], message=message)


@router.post("/demo/sample", response_model=IngestResponse)
async def run_sample_attack(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Run the bundled sample attack logs — used for onboarding and demos."""
    sample_dir = settings.samples_dir / "attack"
    names = [("ssh.log", None), ("access.log", None), ("bash_history", None)]
    if not sample_dir.exists():
        raise HTTPException(status_code=404, detail="Sample logs are not available on this deployment.")
    org = db.get(Organization, principal.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organisation not found.")

    events: list[ParsedEvent] = []
    formats: list[str] = []
    fallback = datetime.now(timezone.utc)
    for filename, forced in names:
        path = sample_dir / filename
        if not path.exists():
            continue
        fmt, parsed = parse_content(filename, path.read_text(encoding="utf-8"), forced_format=forced, fallback_ts=fallback)
        if parsed:
            formats.append(fmt)
            events.extend(parsed)
    if not events:
        raise HTTPException(status_code=404, detail="Sample logs are empty.")

    try:
        result = await run_pipeline(
            db,
            org=org,
            principal=principal,
            events=events,
            source_name="sample:attack",
            formats=sorted(set(formats)),
        )
    except QuotaExceeded:
        raise _quota_response() from None

    stats = IngestStats(
        files_processed=len(formats),
        formats=result.stats.formats,
        events_parsed=result.stats.events_parsed,
        rules_evaluated=result.stats.rules_evaluated,
        incidents_created=result.stats.incidents_created,
        llm_used=result.stats.llm_used,
    )
    message = f"Sample attack analysed: {stats.events_parsed} events, {stats.incidents_created} incident(s) created."
    return IngestResponse(stats=stats, incidents=[incident_summary(inc) for inc in result.incidents], message=message)
