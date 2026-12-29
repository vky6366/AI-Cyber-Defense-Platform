from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.config import PLANS
from app.db import get_db
from app.models import AuditLog, Incident, Organization, Usage, utcnow
from app.pdf import build_incident_pdf
from app.pipeline import current_month
from app.presenters import incident_detail, incident_summary
from app.schemas import ApproveRequest
from app.security import Principal, get_principal, require_role
from app.utils import audit, iso_utc

router = APIRouter(prefix="/api/v1", tags=["incidents"])

VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}
VALID_STATUSES = {"open", "pending_approval", "approved", "rejected", "closed"}


def _org_incident(db: Session, principal: Principal, incident_id: str) -> Incident:
    inc = db.scalar(
        select(Incident)
        .options(selectinload(Incident.events), selectinload(Incident.intel))
        .where(Incident.id == incident_id, Incident.org_id == principal.org_id)
    )
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return inc


@router.get("/incidents")
def list_incidents(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    client_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    query = select(Incident).where(Incident.org_id == principal.org_id)
    count_query = select(func.count(Incident.id)).where(Incident.org_id == principal.org_id)
    if client_id:
        query = query.where(Incident.client_id == client_id)
        count_query = count_query.where(Incident.client_id == client_id)
    if severity:
        if severity not in VALID_SEVERITIES:
            raise HTTPException(status_code=422, detail="Invalid severity filter.")
        query = query.where(Incident.severity == severity)
        count_query = count_query.where(Incident.severity == severity)
    if status:
        if status not in VALID_STATUSES:
            raise HTTPException(status_code=422, detail="Invalid status filter.")
        query = query.where(Incident.status == status)
        count_query = count_query.where(Incident.status == status)
    total = db.scalar(count_query) or 0
    rows = db.scalars(query.order_by(Incident.created_at.desc()).limit(limit).offset(offset)).all()
    return {"items": [incident_summary(i) for i in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    inc = _org_incident(db, principal, incident_id)
    return incident_detail(inc)


@router.get("/incidents/{incident_id}/report.pdf")
def get_incident_pdf(
    incident_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    inc = _org_incident(db, principal, incident_id)
    org = db.get(Organization, principal.org_id)
    client_name = inc.client.name if inc.client is not None else None
    pdf_bytes = build_incident_pdf(
        org_name=org.name if org else "Kavach AI",
        incident=inc,
        client_name=client_name,
        events=[
            {"ts": ev.ts, "source": ev.source, "event_type": ev.event_type, "source_ip": ev.source_ip,
             "username": ev.username, "host": ev.host, "raw": ev.raw, "meta": ev.meta or {}}
            for ev in inc.events
        ],
        intel=[
            {"indicator": row.indicator, "indicator_type": row.indicator_type, "source": row.source,
             "verdict": row.verdict, "score": row.score, "country": row.country}
            for row in inc.intel
        ],
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="kavach-incident-{inc.id[:8]}.pdf"'},
    )


@router.post("/incidents/{incident_id}/approve")
def approve_incident(
    incident_id: str,
    payload: ApproveRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    return _decide(db, principal, incident_id, approved=True, notes=payload.notes)


@router.post("/incidents/{incident_id}/reject")
def reject_incident(
    incident_id: str,
    payload: ApproveRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    return _decide(db, principal, incident_id, approved=False, notes=payload.notes)


def _decide(db: Session, principal: Principal, incident_id: str, *, approved: bool, notes: str) -> dict:
    inc = _org_incident(db, principal, incident_id)
    if inc.status != "pending_approval":
        raise HTTPException(
            status_code=409,
            detail=f"Incident is in '{inc.status}' state and no longer awaits approval.",
        )
    actor_label = principal.email or (f"API key ({principal.name})" if principal.name else principal.actor_key)
    notes_clean = (notes or "").strip()[:2000]
    inc.approved_by = actor_label
    inc.approved_at = utcnow()
    inc.status = "approved" if approved else "rejected"
    inc.analyst_notes = notes_clean
    inc.updated_at = utcnow()
    decision = "Approved" if approved else "Rejected"
    inc.report_markdown = (inc.report_markdown or "") + (
        f"\n\n## Human Approval\n"
        f"- **Decision:** {decision}\n"
        f"- **Analyst:** {actor_label}\n"
        f"- **Time (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}\n"
        f"- **Notes:** {notes_clean or 'None'}\n"
    )
    audit(
        db,
        org_id=principal.org_id,
        actor_id=principal.actor_key,
        actor_type=principal.actor_type,
        action="incident.approved" if approved else "incident.rejected",
        target=inc.id,
        detail={"notes": notes_clean},
    )
    db.commit()
    return {"id": inc.id, "status": inc.status, "approved_by": inc.approved_by, "approved_at": iso_utc(inc.approved_at)}


@router.get("/stats")
def stats(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    org_id = principal.org_id
    total = db.scalar(select(func.count(Incident.id)).where(Incident.org_id == org_id)) or 0
    pending = db.scalar(
        select(func.count(Incident.id)).where(Incident.org_id == org_id, Incident.status == "pending_approval")
    ) or 0
    month_start = datetime.now(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    this_month = db.scalar(
        select(func.count(Incident.id)).where(Incident.org_id == org_id, Incident.created_at >= month_start)
    ) or 0
    open_high = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.org_id == org_id,
            Incident.status.in_(["open", "pending_approval"]),
            Incident.severity.in_(["High", "Critical"]),
        )
    ) or 0
    by_severity = {
        sev: db.scalar(select(func.count(Incident.id)).where(Incident.org_id == org_id, Incident.severity == sev)) or 0
        for sev in ["Critical", "High", "Medium", "Low"]
    }
    recent = db.scalars(
        select(Incident).where(Incident.org_id == org_id).order_by(Incident.created_at.desc()).limit(5)
    ).all()
    return {
        "total_incidents": total,
        "pending_approval": pending,
        "open_high_severity": open_high,
        "incidents_this_month": this_month,
        "by_severity": by_severity,
        "recent": [incident_summary(i) for i in recent],
    }


@router.get("/usage")
def usage(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    org = db.get(Organization, principal.org_id)
    row = db.scalar(select(Usage).where(Usage.org_id == org.id, Usage.month == current_month()))
    used = row.incidents_analyzed if row else 0
    plan = PLANS.get(org.plan, {"label": org.plan})
    return {
        "plan": org.plan,
        "plan_label": plan.get("label", org.plan),
        "month": current_month(),
        "incident_limit": org.monthly_incident_limit,
        "incidents_used": used,
        "incidents_remaining": max(org.monthly_incident_limit - used, 0),
        "events_ingested": row.events_ingested if row else 0,
        "llm_tokens_in": row.llm_tokens_in if row else 0,
        "llm_tokens_out": row.llm_tokens_out if row else 0,
        "seat_limit": org.seat_limit,
    }


@router.get("/audit-logs")
def audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(require_role("owner")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(AuditLog).where(AuditLog.org_id == principal.org_id).order_by(AuditLog.created_at.desc()).limit(limit)
    ).all()
    return {
        "items": [
            {
                "id": r.id,
                "actor_id": r.actor_id,
                "actor_type": r.actor_type,
                "action": r.action,
                "target": r.target,
                "detail": r.detail or {},
                "created_at": iso_utc(r.created_at),
            }
            for r in rows
        ]
    }
