from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models import AuditLog


def iso_utc(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for candidate in (text, text.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value: Any, limit: int = 2000) -> str:
    """Strip control characters and cap length. Used on all untrusted input."""
    if value is None:
        return ""
    text = _CONTROL_RE.sub("", str(value))
    return text[:limit]


def md_cell(value: Any, limit: int = 160) -> str:
    text = clean_text(value, limit).replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return text


def audit(
    db: Session,
    *,
    org_id: str,
    action: str,
    actor_id: Optional[str],
    actor_type: str = "user",
    target: Optional[str] = None,
    detail: Optional[dict] = None,
) -> None:
    db.add(
        AuditLog(
            org_id=org_id,
            actor_id=actor_id,
            actor_type=actor_type,
            action=action,
            target=target,
            detail=detail or {},
        )
    )
