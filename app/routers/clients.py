from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Client, Incident
from app.schemas import ClientCreateRequest, ClientUpdateRequest
from app.security import Principal, get_principal, require_role, validate_email
from app.utils import audit, iso_utc

router = APIRouter(prefix="/api/v1", tags=["clients"])


def _client_out(client: Client, incident_count: int = 0) -> dict:
    return {
        "id": client.id,
        "name": client.name,
        "contact_email": client.contact_email,
        "notes": client.notes,
        "is_active": client.is_active,
        "incident_count": incident_count,
        "created_at": iso_utc(client.created_at),
    }


def resolve_client(db: Session, org_id: str, client_id: str | None) -> Client | None:
    """Resolve an optional client_id for ingestion, enforcing tenant ownership."""
    if not client_id:
        return None
    client = db.scalar(select(Client).where(Client.id == client_id, Client.org_id == org_id))
    if client is None:
        raise HTTPException(status_code=404, detail="Client not found.")
    if not client.is_active:
        raise HTTPException(status_code=422, detail="This client is archived and cannot receive new logs.")
    return client


@router.get("/clients")
def list_clients(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.scalars(select(Client).where(Client.org_id == principal.org_id).order_by(Client.name)).all()
    counts = dict(
        db.execute(
            select(Incident.client_id, func.count(Incident.id))
            .where(Incident.org_id == principal.org_id, Incident.client_id.is_not(None))
            .group_by(Incident.client_id)
        ).all()
    )
    return {"items": [_client_out(c, counts.get(c.id, 0)) for c in rows]}


@router.post("/clients", status_code=status.HTTP_201_CREATED)
def create_client(
    payload: ClientCreateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    name = " ".join(payload.name.split())
    if not name:
        raise HTTPException(status_code=422, detail="Client name is required.")
    contact = validate_email(payload.contact_email) if payload.contact_email else None
    client = Client(org_id=principal.org_id, name=name, contact_email=contact, notes=(payload.notes or "").strip() or None)
    db.add(client)
    db.flush()
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="client.created", target=client.id, detail={"name": name})
    db.commit()
    db.refresh(client)
    return _client_out(client)


@router.patch("/clients/{client_id}")
def update_client(
    client_id: str,
    payload: ClientUpdateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    client = db.scalar(select(Client).where(Client.id == client_id, Client.org_id == principal.org_id))
    if client is None:
        raise HTTPException(status_code=404, detail="Client not found.")
    if payload.name is not None:
        name = " ".join(payload.name.split())
        if not name:
            raise HTTPException(status_code=422, detail="Client name is required.")
        client.name = name
    if payload.contact_email is not None:
        client.contact_email = validate_email(payload.contact_email) if payload.contact_email else None
    if payload.notes is not None:
        client.notes = payload.notes.strip() or None
    if payload.is_active is not None:
        client.is_active = payload.is_active
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="client.updated", target=client.id, detail={"name": client.name, "is_active": client.is_active})
    db.commit()
    db.refresh(client)
    count = db.scalar(
        select(func.count(Incident.id)).where(Incident.org_id == principal.org_id, Incident.client_id == client.id)
    ) or 0
    return _client_out(client, count)
