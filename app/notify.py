"""Outbound incident notifications: Slack, Microsoft Teams, generic webhooks and email.

Security notes:
  * Webhook targets must be HTTPS and must resolve only to public IP addresses
    (blocks SSRF against internal services). Redirects are not followed.
  * Delivery failures never fail ingestion; the channel's last_status is updated.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import smtplib
import socket
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Optional
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Incident, NotificationChannel, Organization, utcnow
from app.rules import SEVERITY_ORDER
from app.utils import clean_text

logger = logging.getLogger("kavach.notify")

MIN_SEVERITIES = ("Low", "Medium", "High", "Critical")
CHANNEL_KINDS = ("slack", "teams", "webhook", "email")


@dataclass
class DeliveryResult:
    ok: bool
    status: str


class UnsafeTargetError(ValueError):
    pass


# --------------------------------------------------------------------------- validation
_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal", "host.docker.internal"}


def validate_target_shape(kind: str, target: str) -> None:
    """Format-only validation (no network calls). Used when creating a channel."""
    kind = (kind or "").lower()
    target = (target or "").strip()
    if kind not in CHANNEL_KINDS:
        raise ValueError(f"kind must be one of {', '.join(CHANNEL_KINDS)}")
    if not target or len(target) > 500:
        raise ValueError("target is required")
    if kind == "email":
        if "@" not in target or "." not in target.split("@")[-1] or " " in target:
            raise ValueError("Enter a valid email address")
        return
    parsed = urlparse(target)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Webhook target must be an https:// URL")
    host = parsed.hostname.lower()
    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Webhook host is not allowed")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and (not literal.is_global or literal.is_private or literal.is_loopback):
        raise ValueError("Webhook host resolves to a non-public address, which is not allowed")


async def ensure_safe_resolution(url: str) -> None:
    """Resolve the host and refuse private/loopback/link-local targets (SSRF guard)."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host or host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise UnsafeTargetError("Target host is not allowed")
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeTargetError(f"Could not resolve webhook host: {exc}") from exc
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise UnsafeTargetError("Webhook host resolves to a non-public address")


# --------------------------------------------------------------------------- message building
def _base_url() -> str:
    return settings.public_base_url or "http://localhost:8000"


def build_message(org: Organization, incident: Incident) -> str:
    client = getattr(getattr(incident, "client", None), "name", None)
    client_part = f" | Client: {client}" if client else ""
    return (
        f"[{incident.severity}] {incident.title} — risk {incident.risk_score}/100, "
        f"{incident.event_count} events{client_part}. "
        f"Review: {_base_url()}/app/ (incident {incident.id})"
    )


def build_webhook_payload(channel: NotificationChannel, org: Organization, incident: Incident) -> dict:
    message = build_message(org, incident)
    if channel.kind == "slack":
        return {"text": message}
    if channel.kind == "teams":
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": clean_text(incident.title, 120),
            "themeColor": "FF4D6D" if incident.severity == "Critical" else "FF8C42",
            "title": f"Kavach AI · {incident.severity} incident",
            "text": message,
            "sections": [
                {
                    "facts": [
                        {"name": "Severity", "value": incident.severity},
                        {"name": "Risk score", "value": f"{incident.risk_score}/100"},
                        {"name": "Host", "value": incident.host or "unknown"},
                        {"name": "Client", "value": clean_text(getattr(getattr(incident, "client", None), "name", "") or "—", 80)},
                    ]
                }
            ],
        }
    return {
        "event": "incident.created",
        "organisation": {"id": org.id, "name": org.name},
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "risk_score": incident.risk_score,
            "confidence": incident.confidence,
            "host": incident.host,
            "source_ips": incident.source_ips or [],
            "mitre": incident.mitre or [],
            "event_count": incident.event_count,
            "client_id": incident.client_id,
            "client_name": getattr(getattr(incident, "client", None), "name", None),
            "url": f"{_base_url()}/app/",
        },
    }


# --------------------------------------------------------------------------- transports (monkeypatch-friendly)
async def _post_json(url: str, payload: dict) -> DeliveryResult:
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            response = await client.post(url, json=payload)
        return DeliveryResult(ok=200 <= response.status_code < 300, status=f"http_{response.status_code}")
    except httpx.HTTPError as exc:
        logger.warning("Webhook delivery failed: %s", exc)
        return DeliveryResult(ok=False, status="network_error")


def _send_email_sync(target: str, subject: str, body: str) -> DeliveryResult:
    if not settings.email_enabled:
        return DeliveryResult(ok=False, status="smtp_not_configured")
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = target
    message["Subject"] = subject
    message.set_content(body)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=8) as server:
            if settings.smtp_tls:
                server.starttls()
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(message)
        return DeliveryResult(ok=True, status="sent")
    except (smtplib.SMTPException, OSError) as exc:
        logger.warning("Email delivery failed: %s", exc)
        return DeliveryResult(ok=False, status="smtp_error")


async def deliver(channel: NotificationChannel, org: Organization, incident: Incident) -> DeliveryResult:
    if channel.kind == "email":
        subject = f"[Kavach AI · {incident.severity}] {incident.title}"[:180]
        body = (
            f"{build_message(org, incident)}\n\n"
            f"Summary: {incident.executive_summary}\n\n"
            f"Open the incident in Kavach AI to review evidence and approve or reject the response."
        )
        return await asyncio.to_thread(_send_email_sync, channel.target, subject, body)
    try:
        await ensure_safe_resolution(channel.target)
    except UnsafeTargetError as exc:
        logger.warning("Blocked webhook target for channel %s: %s", channel.id, exc)
        return DeliveryResult(ok=False, status="blocked_target")
    payload = build_webhook_payload(channel, org, incident)
    return await _post_json(channel.target, payload)


async def dispatch_notifications(db: Session, *, org: Organization, incidents: list[Incident]) -> int:
    if not incidents:
        return 0
    channels = db.scalars(
        select(NotificationChannel).where(
            NotificationChannel.org_id == org.id, NotificationChannel.enabled.is_(True)
        )
    ).all()
    if not channels:
        return 0
    delivered = 0
    for incident in incidents:
        for channel in channels:
            if SEVERITY_ORDER.get(incident.severity, 0) < SEVERITY_ORDER.get(channel.min_severity, 0):
                continue
            try:
                result = await deliver(channel, org, incident)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("Notification error for channel %s: %s", channel.id, exc)
                result = DeliveryResult(ok=False, status="error")
            channel.last_status = result.status
            channel.last_notified_at = utcnow()
            if result.ok:
                delivered += 1
    return delivered


async def send_test(channel: NotificationChannel, org: Organization) -> DeliveryResult:
    if channel.kind == "email":
        subject = "Kavach AI test notification"
        body = f"This is a test notification for {org.name} from Kavach AI."
        return await asyncio.to_thread(_send_email_sync, channel.target, subject, body)
    payload = {
        "text": f"Kavach AI test notification for {org.name}: webhook delivery is working."
        if channel.kind == "slack"
        else {"event": "test", "organisation": org.name, "message": "Kavach AI webhook test"}
    }
    if channel.kind == "teams":
        payload = {"@type": "MessageCard", "@context": "http://schema.org/extensions",
                   "summary": "Kavach AI test", "title": "Kavach AI test notification",
                   "text": f"Webhook delivery for {org.name} is working."}
    try:
        await ensure_safe_resolution(channel.target)
    except UnsafeTargetError:
        return DeliveryResult(ok=False, status="blocked_target")
    return await _post_json(channel.target, payload)
