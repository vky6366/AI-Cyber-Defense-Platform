from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import settings
from app.db import get_db, SessionLocal
from app.models import Incident, Organization, ShareLink, utcnow
from app.pdf import build_incident_pdf
from app.schemas import ShareCreateRequest
from app.security import Principal, get_principal, hash_api_key, require_role
from app.share_page import render_error_page, render_share_page
from app.utils import audit, iso_utc

router = APIRouter(prefix="/api/v1", tags=["sharing"])
public_router = APIRouter(tags=["public-share"])

_PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'self'; form-action 'none'; frame-ancestors 'none'",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def _share_out(link: ShareLink) -> dict:
    return {
        "id": link.id,
        "incident_id": link.incident_id,
        "created_at": iso_utc(link.created_at),
        "expires_at": iso_utc(link.expires_at),
        "revoked_at": iso_utc(link.revoked_at),
        "view_count": link.view_count,
        "last_viewed_at": iso_utc(link.last_viewed_at),
    }


@router.post("/incidents/{incident_id}/share", status_code=status.HTTP_201_CREATED)
def create_share_link(
    incident_id: str,
    payload: ShareCreateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    incident = db.scalar(select(Incident).where(Incident.id == incident_id, Incident.org_id == principal.org_id))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    import secrets

    token = secrets.token_urlsafe(32)
    link = ShareLink(
        org_id=principal.org_id,
        incident_id=incident.id,
        token_hash=hash_api_key(token),
        created_by=principal.actor_key,
        expires_at=datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days),
    )
    db.add(link)
    db.flush()
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="incident.shared", target=incident.id, detail={"share_id": link.id, "expires_in_days": payload.expires_in_days})
    db.commit()
    db.refresh(link)
    data = _share_out(link)
    data["url"] = f"/share/{token}"
    data["note"] = "Share this read-only link. It expires automatically and can be revoked at any time."
    return data


@router.get("/incidents/{incident_id}/shares")
def list_share_links(
    incident_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    incident = db.scalar(select(Incident).where(Incident.id == incident_id, Incident.org_id == principal.org_id))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    links = db.scalars(
        select(ShareLink).where(ShareLink.incident_id == incident.id, ShareLink.org_id == principal.org_id)
        .order_by(ShareLink.created_at.desc())
    ).all()
    return {"items": [_share_out(l) for l in links]}


@router.delete("/shares/{share_id}")
def revoke_share_link(
    share_id: str,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    link = db.scalar(select(ShareLink).where(ShareLink.id == share_id, ShareLink.org_id == principal.org_id))
    if link is None:
        raise HTTPException(status_code=404, detail="Share link not found.")
    if link.revoked_at is None:
        link.revoked_at = utcnow()
        audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
              action="incident.share_revoked", target=link.incident_id, detail={"share_id": link.id})
        db.commit()
    return {"id": link.id, "revoked": True}


# --------------------------------------------------------------------------- public (tokenised) endpoints
def _load_shared(db: Session, token: str):
    link = db.scalar(select(ShareLink).where(ShareLink.token_hash == hash_api_key(token)))
    if link is None or link.revoked_at is not None:
        return None, None, None
    expires = link.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        return None, None, None
    incident = db.scalar(
        select(Incident)
        .options(selectinload(Incident.events), selectinload(Incident.intel))
        .where(Incident.id == link.incident_id, Incident.org_id == link.org_id)
    )
    if incident is None:
        return None, None, None
    org = db.get(Organization, link.org_id)
    return link, incident, org


@public_router.get("/share/{token}", response_class=HTMLResponse)
def view_shared_report(token: str, db: Session = Depends(get_db)):
    link, incident, org = _load_shared(db, token)
    if link is None:
        html = render_error_page("Link unavailable", "This report link is invalid, expired or has been revoked.")
        return HTMLResponse(html, status_code=404, headers=_PAGE_HEADERS)
    link.view_count += 1
    link.last_viewed_at = utcnow()
    db.commit()
    client_name = incident.client.name if incident.client is not None else None
    html = render_share_page(
        org_name=org.name if org else "Kavach AI",
        client_name=client_name,
        incident=incident,
        report_markdown=incident.report_markdown or "",
        token=token,
        base_url=settings.public_base_url,
    )
    return HTMLResponse(html, headers=_PAGE_HEADERS)


@public_router.get("/share/{token}/pdf")
def download_shared_pdf(token: str, db: Session = Depends(get_db)):
    link, incident, org = _load_shared(db, token)
    if link is None:
        html = render_error_page("Link unavailable", "This report link is invalid, expired or has been revoked.")
        return HTMLResponse(html, status_code=404, headers=_PAGE_HEADERS)
    client_name = incident.client.name if incident.client is not None else None
    pdf_bytes = build_incident_pdf(
        org_name=org.name if org else "Kavach AI",
        incident=incident,
        client_name=client_name,
        events=[
            {"ts": ev.ts, "source": ev.source, "event_type": ev.event_type, "source_ip": ev.source_ip,
             "username": ev.username, "host": ev.host, "raw": ev.raw, "meta": ev.meta or {}}
            for ev in incident.events
        ],
        intel=[
            {"indicator": row.indicator, "indicator_type": row.indicator_type, "source": row.source,
             "verdict": row.verdict, "score": row.score, "country": row.country}
            for row in incident.intel
        ],
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="kavach-incident-{incident.id[:8]}.pdf"'},
    )
