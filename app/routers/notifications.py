from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import NotificationChannel, Organization
from app.notify import CHANNEL_KINDS, MIN_SEVERITIES, send_test, validate_target_shape
from app.schemas import NotificationCreateRequest
from app.security import Principal, get_principal, require_role
from app.utils import audit, iso_utc

router = APIRouter(prefix="/api/v1", tags=["notifications"])


def _channel_out(c: NotificationChannel) -> dict:
    return {
        "id": c.id,
        "name": c.name,
        "kind": c.kind,
        "target": c.target,
        "min_severity": c.min_severity,
        "enabled": c.enabled,
        "created_at": iso_utc(c.created_at),
        "last_status": c.last_status,
        "last_notified_at": iso_utc(c.last_notified_at),
    }


@router.get("/notifications")
def list_channels(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(NotificationChannel).where(NotificationChannel.org_id == principal.org_id).order_by(NotificationChannel.created_at.desc())
    ).all()
    return {"items": [_channel_out(c) for c in rows]}


@router.post("/notifications", status_code=status.HTTP_201_CREATED)
async def create_channel(
    payload: NotificationCreateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    kind = payload.kind.strip().lower()
    target = payload.target.strip()
    try:
        validate_target_shape(kind, target)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if payload.min_severity not in MIN_SEVERITIES:
        raise HTTPException(status_code=422, detail="min_severity must be Low, Medium, High or Critical.")
    channel = NotificationChannel(
        org_id=principal.org_id,
        name=" ".join(payload.name.split())[:120],
        kind=kind,
        target=target,
        min_severity=payload.min_severity,
    )
    db.add(channel)
    db.flush()
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="notification.created", target=channel.id, detail={"kind": kind, "min_severity": channel.min_severity})
    db.commit()
    db.refresh(channel)
    return _channel_out(channel)


@router.delete("/notifications/{channel_id}")
def delete_channel(
    channel_id: str,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    channel = db.scalar(
        select(NotificationChannel).where(NotificationChannel.id == channel_id, NotificationChannel.org_id == principal.org_id)
    )
    if channel is None:
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    db.delete(channel)
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="notification.deleted", target=channel_id, detail={"kind": channel.kind})
    db.commit()
    return {"id": channel_id, "deleted": True}


@router.post("/notifications/{channel_id}/test")
async def test_channel(
    channel_id: str,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    channel = db.scalar(
        select(NotificationChannel).where(NotificationChannel.id == channel_id, NotificationChannel.org_id == principal.org_id)
    )
    if channel is None:
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    org = db.get(Organization, principal.org_id)
    result = await send_test(channel, org)
    channel.last_status = result.status
    db.commit()
    return {"id": channel.id, "ok": result.ok, "status": result.status}
