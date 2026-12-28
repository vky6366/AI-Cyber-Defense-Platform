from __future__ import annotations

import secrets
import re
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import PLANS
from app.db import get_db
from app.models import ApiKey, Organization, User, utcnow
from app.presenters import org_out, user_out
from app.schemas import ApiKeyCreateRequest, ApiKeyOut, LoginRequest, SignupRequest
from app.security import (
    Principal,
    create_access_token,
    generate_api_key,
    get_principal,
    hash_password,
    require_role,
    validate_email,
    validate_password,
    verify_password,
)
from app.utils import audit, iso_utc

router = APIRouter(prefix="/api/v1", tags=["auth"])

MAX_ACTIVE_USERS = 3 if False else None  # documented constraint is stored on Organization.seat_limit


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


@router.post("/auth/signup", status_code=status.HTTP_201_CREATED)
def signup(request: Request, payload: SignupRequest, db: Session = Depends(get_db)):
    email = validate_email(payload.email)
    validate_password(payload.password)
    org_name = re.sub(r"\s+", " ", payload.org_name).strip()
    if len(org_name) < 2:
        raise HTTPException(status_code=422, detail="Organisation name is too short.")

    if db.scalar(select(User).where(User.email == email)) is not None:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    plan = PLANS["pilot"]
    org = Organization(
        name=org_name[:160],
        slug=_slugify(org_name),
        plan="pilot",
        monthly_incident_limit=plan["incident_limit"],
        seat_limit=plan["seats"],
    )
    db.add(org)
    db.flush()

    user = User(
        org_id=org.id,
        email=email,
        name=re.sub(r"\s+", " ", payload.name).strip()[:120] or email.split("@")[0],
        password_hash=hash_password(payload.password),
        role="owner",
        last_login_at=utcnow(),
    )
    db.add(user)
    db.flush()

    plaintext, prefix, key_hash = generate_api_key()
    api_key = ApiKey(
        org_id=org.id,
        name="Default API key",
        prefix=prefix,
        key_hash=key_hash,
        created_by=user.id,
    )
    db.add(api_key)
    audit(
        db,
        org_id=org.id,
        actor_id=user.id,
        action="auth.signup",
        target=user.id,
        detail={"org": org.slug, "ip": request.client.host if request.client else None},
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with this email already exists.") from None

    db.refresh(org)
    db.refresh(user)
    return {
        "token": create_access_token(user),
        "token_type": "bearer",
        "user": user_out(user),
        "org": org_out(org),
        "api_key": plaintext,
        "api_key_note": "Store this API key now — it will not be shown again.",
    }


@router.post("/auth/login")
def login(request: Request, payload: LoginRequest, db: Session = Depends(get_db)):
    email = (payload.email or "").strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="This account has been deactivated.")

    user.last_login_at = utcnow()
    audit(db, org_id=user.org_id, actor_id=user.id, action="auth.login",
          detail={"ip": request.client.host if request.client else None})
    db.commit()
    org = db.get(Organization, user.org_id)
    return {
        "token": create_access_token(user),
        "token_type": "bearer",
        "user": user_out(user),
        "org": org_out(org),
    }


@router.get("/auth/me")
def me(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    org = db.get(Organization, principal.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organisation not found.")
    data = {
        "org": org_out(org),
        "principal": {
            "actor_type": principal.actor_type,
            "role": principal.role,
            "user_id": principal.user_id,
            "email": principal.email,
            "name": principal.name,
            "key_id": principal.key_id,
        },
    }
    if principal.user_id:
        user = db.get(User, principal.user_id)
        data["user"] = user_out(user) if user else None
    return data


# --------------------------------------------------------------------------- API keys
@router.get("/api-keys", response_model=list[ApiKeyOut])
def list_api_keys(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    keys = db.scalars(
        select(ApiKey).where(ApiKey.org_id == principal.org_id).order_by(ApiKey.created_at.desc())
    ).all()
    return [
        ApiKeyOut(
            id=k.id,
            name=k.name,
            prefix=k.prefix,
            created_at=iso_utc(k.created_at),
            last_used_at=iso_utc(k.last_used_at),
            revoked_at=iso_utc(k.revoked_at),
        )
        for k in keys
    ]


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    name = re.sub(r"\s+", " ", payload.name).strip()
    if not name:
        raise HTTPException(status_code=422, detail="Key name is required.")
    plaintext, prefix, key_hash = generate_api_key()
    key = ApiKey(org_id=principal.org_id, name=name, prefix=prefix, key_hash=key_hash, created_by=principal.user_id)
    db.add(key)
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="api_key.created", target=prefix, detail={"name": name})
    db.commit()
    db.refresh(key)
    return {
        "id": key.id,
        "name": key.name,
        "prefix": key.prefix,
        "created_at": iso_utc(key.created_at),
        "api_key": plaintext,
        "note": "Store this key now — it will not be shown again.",
    }


@router.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: str,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    key = db.scalar(select(ApiKey).where(ApiKey.id == key_id, ApiKey.org_id == principal.org_id))
    if key is None:
        raise HTTPException(status_code=404, detail="API key not found.")
    if key.revoked_at is None:
        key.revoked_at = utcnow()
        audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
              action="api_key.revoked", target=key.prefix, detail={"name": key.name})
        db.commit()
    return {"id": key.id, "revoked": True}


# --------------------------------------------------------------------------- team
@router.get("/team")
def list_team(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    users = db.scalars(select(User).where(User.org_id == principal.org_id).order_by(User.created_at)).all()
    return {"members": [user_out(u) for u in users], "seat_limit": db.get(Organization, principal.org_id).seat_limit}


@router.post("/team", status_code=status.HTTP_201_CREATED)
def add_team_member(
    payload: dict,
    principal: Principal = Depends(require_role("owner")),
    db: Session = Depends(get_db),
):
    email = validate_email(payload.get("email", ""))
    role = payload.get("role", "analyst")
    if role not in {"analyst", "viewer"}:
        raise HTTPException(status_code=422, detail="Role must be 'analyst' or 'viewer'.")
    name = re.sub(r"\s+", " ", str(payload.get("name", "")).strip())[:120] or email.split("@")[0]
    org = db.get(Organization, principal.org_id)
    active = db.scalar(select(func.count(User.id)).where(User.org_id == org.id, User.is_active.is_(True))) or 0
    if active >= org.seat_limit:
        raise HTTPException(status_code=402, detail="Seat limit reached for your plan. Upgrade to add more members.")
    if db.scalar(select(User).where(User.email == email)) is not None:
        raise HTTPException(status_code=409, detail="A user with this email already exists.")

    temp_password = secrets.token_urlsafe(9) + "A1"
    user = User(org_id=org.id, email=email, name=name, role=role, password_hash=hash_password(temp_password))
    db.add(user)
    audit(db, org_id=org.id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="team.member_created", target=email, detail={"role": role})
    db.commit()
    db.refresh(user)
    return {
        "user": user_out(user),
        "temporary_password": temp_password,
        "note": "Share this password securely. The member should change it after first login.",
    }
