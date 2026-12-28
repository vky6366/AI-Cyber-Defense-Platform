"""Small helpers that serialise ORM objects into API-friendly dicts."""
from __future__ import annotations

from typing import Any

from app.models import Incident, User, Organization
from app.utils import iso_utc


def user_out(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": iso_utc(user.created_at),
        "last_login_at": iso_utc(user.last_login_at),
    }


def org_out(org: Organization) -> dict[str, Any]:
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan": org.plan,
        "monthly_incident_limit": org.monthly_incident_limit,
        "seat_limit": org.seat_limit,
        "created_at": iso_utc(org.created_at),
    }


def incident_summary(inc: Incident) -> dict[str, Any]:
    return {
        "id": inc.id,
        "title": inc.title,
        "client_id": inc.client_id,
        "client_name": inc.client.name if inc.client is not None else None,
        "threat_type": inc.threat_type,
        "severity": inc.severity,
        "status": inc.status,
        "risk_score": inc.risk_score,
        "confidence": inc.confidence,
        "source_ips": inc.source_ips or [],
        "mitre": inc.mitre or [],
        "event_count": inc.event_count,
        "created_at": iso_utc(inc.created_at),
        "updated_at": iso_utc(inc.updated_at),
        "approved_by": inc.approved_by,
        "approved_at": iso_utc(inc.approved_at),
        "analyst_notes": inc.analyst_notes,
    }


def incident_detail(inc: Incident) -> dict[str, Any]:
    data = incident_summary(inc)
    data.update(
        {
            "report_markdown": inc.report_markdown or "",
            "executive_summary": inc.executive_summary or "",
            "ai_summary": inc.ai_summary,
            "recommended_actions": inc.recommended_actions or [],
            "source_name": inc.source_name,
            "events": [
                {
                    "ts": iso_utc(ev.ts),
                    "source": ev.source,
                    "source_ip": ev.source_ip,
                    "username": ev.username,
                    "host": ev.host,
                    "event_type": ev.event_type,
                    "raw": ev.raw,
                    "meta": ev.meta or {},
                }
                for ev in inc.events
            ],
            "intel": [
                {
                    "indicator": row.indicator,
                    "indicator_type": row.indicator_type,
                    "source": row.source,
                    "verdict": row.verdict,
                    "score": row.score,
                    "country": row.country,
                    "details": row.details or {},
                }
                for row in inc.intel
            ],
        }
    )
    return data
