from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import Lead
from app.schemas import LeadCreateRequest
from app.security import Principal, require_role, validate_email
from app.utils import clean_text, iso_utc

router = APIRouter(prefix="/api/v1", tags=["leads"])


@router.post("/leads", status_code=status.HTTP_201_CREATED)
def create_lead(payload: LeadCreateRequest, db: Session = Depends(get_db)):
    """Public website demo / contact form. Rate-limited by the app middleware."""
    email = validate_email(payload.email)
    name = clean_text(" ".join(payload.name.split()), 120)
    if not name:
        raise HTTPException(status_code=422, detail="Name is required.")
    lead = Lead(
        name=name,
        email=email,
        company=clean_text(payload.company, 160) or None,
        role=clean_text(payload.role, 120) or None,
        message=clean_text(payload.message, 2000) or None,
        source=clean_text(payload.source or "website", 48),
    )
    db.add(lead)
    db.commit()
    return {"ok": True, "message": "Thanks! We will get back to you within one business day."}


@router.get("/leads")
def list_leads(
    limit: int = 200,
    principal: Principal = Depends(require_role("owner")),
    db: Session = Depends(get_db),
):
    # Leads are platform-level data: only operators listed in PLATFORM_ADMIN_EMAILS can view them.
    if not principal.email or principal.email.lower() not in settings.admin_emails:
        raise HTTPException(status_code=403, detail="Lead access is restricted to platform operators.")
    rows = db.scalars(select(Lead).order_by(Lead.created_at.desc()).limit(max(1, min(limit, 500)))).all()
    return {
        "items": [
            {
                "id": r.id,
                "name": r.name,
                "email": r.email,
                "company": r.company,
                "role": r.role,
                "message": r.message,
                "source": r.source,
                "created_at": iso_utc(r.created_at),
            }
            for r in rows
        ]
    }
