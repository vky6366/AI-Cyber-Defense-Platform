"""Threat intelligence enrichment with graceful degradation.

External lookups (AbuseIPDB) are optional and cached in-process for 12 hours.
Private / reserved IPs are never sent to third parties. Without an API key the
incident still completes with verdict "not_checked".
"""
from __future__ import annotations

import ipaddress
import time
from typing import Any, Optional

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models import ThreatIntel

CACHE_TTL_SECONDS = 12 * 3600
_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved)


def _verdict_from_score(score: Optional[int]) -> str:
    if score is None:
        return "unknown"
    if score >= 75:
        return "malicious"
    if score >= 25:
        return "suspicious"
    return "clean"


async def _check_abuseipdb(ip: str, client: httpx.AsyncClient) -> dict[str, Any]:
    cached = _cache.get(ip)
    if cached and time.time() - cached[0] < CACHE_TTL_SECONDS:
        return cached[1]
    if not settings.abuseipdb_api_key:
        return {"source": "none", "verdict": "not_checked", "score": None, "country": None,
                "details": {"note": "Threat intelligence lookups are not configured."}}

    try:
        response = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Accept": "application/json", "Key": settings.abuseipdb_api_key},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=5.0,
        )
        if response.status_code == 200:
            data = response.json().get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            result = {
                "source": "abuseipdb",
                "verdict": _verdict_from_score(score),
                "score": score,
                "country": data.get("countryCode") or None,
                "details": {
                    "total_reports": data.get("totalReports"),
                    "usage_type": data.get("usageType"),
                    "isp": data.get("isp"),
                    "domain": data.get("domain"),
                    "last_reported_at": data.get("lastReportedAt"),
                },
            }
        elif response.status_code == 429:
            result = {"source": "abuseipdb", "verdict": "unknown", "score": None, "country": None,
                      "details": {"error": "rate_limited"}}
        else:
            result = {"source": "abuseipdb", "verdict": "unknown", "score": None, "country": None,
                      "details": {"error": f"http_{response.status_code}"}}
    except (httpx.HTTPError, ValueError):
        result = {"source": "abuseipdb", "verdict": "unknown", "score": None, "country": None,
                  "details": {"error": "lookup_failed"}}

    _cache[ip] = (time.time(), result)
    return result


async def enrich_ips(
    db: Session,
    *,
    org_id: str,
    incident_id: str,
    ips: list[str],
    client: Optional[httpx.AsyncClient] = None,
) -> list[ThreatIntel]:
    """Look up each public IP once and persist ThreatIntel rows."""
    rows: list[ThreatIntel] = []
    own_client = client is None
    http = client or httpx.AsyncClient()
    try:
        seen: set[str] = set()
        for ip in ips:
            if not ip or ip in seen:
                continue
            seen.add(ip)
            if not is_public_ip(ip):
                result = {"source": "internal", "verdict": "private", "score": None, "country": None,
                          "details": {"note": "Private or reserved address; not sent to external services."}}
            else:
                result = await _check_abuseipdb(ip, http)
            row = ThreatIntel(
                org_id=org_id,
                incident_id=incident_id,
                indicator=ip,
                indicator_type="ip",
                source=result["source"],
                verdict=result["verdict"],
                score=result.get("score"),
                country=result.get("country"),
                details=result.get("details") or {},
            )
            db.add(row)
            rows.append(row)
    finally:
        if own_client:
            await http.aclose()
    return rows


def clear_cache() -> None:
    _cache.clear()
