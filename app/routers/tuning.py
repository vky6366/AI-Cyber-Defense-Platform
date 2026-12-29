from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import CustomRule, Suppression, utcnow
from app.rules import RuleValidationError, parse_custom_rules_yaml
from app.schemas import CustomRuleCreateRequest, SuppressionCreateRequest
from app.security import Principal, get_principal, require_role
from app.utils import audit, iso_utc

router = APIRouter(prefix="/api/v1", tags=["tuning"])

SUPPRESSION_FIELDS = {"source_ip", "path", "command", "raw"}
SUPPRESSION_MATCH_TYPES = {"exact", "regex"}


# --------------------------------------------------------------------------- suppressions
def _suppression_out(s: Suppression) -> dict:
    return {
        "id": s.id,
        "name": s.name,
        "rule_id": s.rule_id,
        "field": s.field,
        "match_type": s.match_type,
        "value": s.value,
        "note": s.note,
        "enabled": s.enabled,
        "created_at": iso_utc(s.created_at),
        "expires_at": iso_utc(s.expires_at),
    }


@router.get("/suppressions")
def list_suppressions(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(Suppression).where(Suppression.org_id == principal.org_id).order_by(Suppression.created_at.desc())
    ).all()
    return {"items": [_suppression_out(s) for s in rows]}


@router.post("/suppressions", status_code=status.HTTP_201_CREATED)
def create_suppression(
    payload: SuppressionCreateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    field = payload.field.strip().lower()
    match_type = payload.match_type.strip().lower()
    if field not in SUPPRESSION_FIELDS:
        raise HTTPException(status_code=422, detail=f"field must be one of {sorted(SUPPRESSION_FIELDS)}")
    if match_type not in SUPPRESSION_MATCH_TYPES:
        raise HTTPException(status_code=422, detail="match_type must be 'exact' or 'regex'")
    value = payload.value.strip()
    if not value:
        raise HTTPException(status_code=422, detail="value is required")
    if match_type == "regex":
        try:
            re.compile(value)
        except re.error as exc:
            raise HTTPException(status_code=422, detail=f"Invalid regex: {exc}") from None
    rule_id = (payload.rule_id or "").strip() or None
    if rule_id and not re.fullmatch(r"[A-Z]{2,8}-[A-Za-z0-9._-]{1,16}", rule_id):
        raise HTTPException(status_code=422, detail="rule_id looks invalid (example: KVC-001).")
    expires_at = None
    if payload.expires_in_days:
        expires_at = datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
    row = Suppression(
        org_id=principal.org_id,
        name=" ".join(payload.name.split())[:160],
        rule_id=rule_id,
        field=field,
        match_type=match_type,
        value=value[:600],
        note=(payload.note or "").strip()[:500] or None,
        created_by=principal.actor_key,
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="suppression.created", target=row.id, detail={"rule_id": rule_id, "field": field, "value": value[:120]})
    db.commit()
    db.refresh(row)
    return _suppression_out(row)


@router.delete("/suppressions/{suppression_id}")
def delete_suppression(
    suppression_id: str,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    row = db.scalar(select(Suppression).where(Suppression.id == suppression_id, Suppression.org_id == principal.org_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Suppression not found.")
    db.delete(row)
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="suppression.deleted", target=suppression_id, detail={"name": row.name})
    db.commit()
    return {"id": suppression_id, "deleted": True}


# --------------------------------------------------------------------------- custom rules
def _custom_rule_out(r: CustomRule, summaries: list[dict] | None = None) -> dict:
    return {
        "id": r.id,
        "name": r.name,
        "yaml_text": r.yaml_text,
        "enabled": r.enabled,
        "rules": summaries or [],
        "created_at": iso_utc(r.created_at),
        "updated_at": iso_utc(r.updated_at),
    }


@router.get("/custom-rules")
def list_custom_rules(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(CustomRule).where(CustomRule.org_id == principal.org_id).order_by(CustomRule.created_at.desc())
    ).all()
    items = []
    for row in rows:
        try:
            parsed = parse_custom_rules_yaml(row.yaml_text)
            summaries = [{"id": p.id, "title": p.title, "severity": p.severity, "technique": p.technique} for p in parsed]
        except RuleValidationError:
            summaries = []
        items.append(_custom_rule_out(row, summaries))
    return {"items": items}


@router.post("/custom-rules", status_code=status.HTTP_201_CREATED)
def create_custom_rule(
    payload: CustomRuleCreateRequest,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    try:
        parsed = parse_custom_rules_yaml(payload.yaml_text)
    except RuleValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    existing_ids = {
        p.id
        for row in db.scalars(select(CustomRule).where(CustomRule.org_id == principal.org_id)).all()
        for p in _safe_parse(row.yaml_text)
    }
    collision = [p.id for p in parsed if p.id in existing_ids]
    if collision:
        raise HTTPException(status_code=409, detail=f"Rule id already exists in your workspace: {', '.join(collision)}")

    row = CustomRule(
        org_id=principal.org_id,
        name=" ".join(payload.name.split())[:120],
        yaml_text=payload.yaml_text,
        created_by=principal.actor_key,
    )
    db.add(row)
    db.flush()
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="custom_rule.created", target=row.id, detail={"rules": [p.id for p in parsed]})
    db.commit()
    db.refresh(row)
    return _custom_rule_out(row, [{"id": p.id, "title": p.title, "severity": p.severity, "technique": p.technique} for p in parsed])


def _safe_parse(text: str):
    try:
        return parse_custom_rules_yaml(text)
    except RuleValidationError:
        return []


@router.delete("/custom-rules/{rule_id}")
def delete_custom_rule(
    rule_id: str,
    principal: Principal = Depends(require_role("owner", "analyst")),
    db: Session = Depends(get_db),
):
    row = db.scalar(select(CustomRule).where(CustomRule.id == rule_id, CustomRule.org_id == principal.org_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Custom rule pack not found.")
    db.delete(row)
    audit(db, org_id=principal.org_id, actor_id=principal.actor_key, actor_type=principal.actor_type,
          action="custom_rule.deleted", target=rule_id, detail={"name": row.name})
    db.commit()
    return {"id": rule_id, "deleted": True}
