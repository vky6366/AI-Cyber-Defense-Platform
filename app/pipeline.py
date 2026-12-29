"""Detection + correlation + enrichment + reporting pipeline."""
from __future__ import annotations

import logging
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.enrich import enrich_ips
from app.llm import draft_analyst_summary
from app.models import (
    Client,
    CustomRule,
    Incident,
    IncidentEvent,
    Organization,
    Suppression,
    Usage,
)
from app.notify import dispatch_notifications
from app.parsers import ParsedEvent
from app.playbooks import actions_for_techniques
from app.report import event_detail, render_report
from app.rules import (
    Finding,
    SEVERITY_ORDER,
    apply_suppressions,
    evaluate_rules,
    get_rules,
    parse_custom_rules_yaml,
)
from app.security import Principal
from app.utils import audit, iso_utc

logger = logging.getLogger("kavach.pipeline")

BASE_RISK = {"Low": 25, "Medium": 50, "High": 80, "Critical": 95}


class QuotaExceeded(Exception):
    pass


class TooManyEvents(Exception):
    pass


@dataclass
class PipelineStats:
    events_parsed: int = 0
    rules_evaluated: int = 0
    incidents_created: int = 0
    llm_used: bool = False
    formats: list[str] = field(default_factory=list)


@dataclass
class PipelineResult:
    stats: PipelineStats
    incidents: list[Incident]


def current_month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _incident_key(finding: Finding) -> str:
    for ev in finding.events:
        if ev.source_ip and ev.source_ip not in {"-", "localhost"}:
            return f"ip:{ev.source_ip}"
    for ev in finding.events:
        if ev.host:
            return f"host:{ev.host}"
    return "host:unknown"


def correlate(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings into incidents by attacker IP, falling back to host.

    Host-only evidence (e.g. bash history without an IP) is attributed to the
    dominant host seen in the same batch, so a single-host upload becomes one
    coherent incident rather than several disconnected ones.
    """
    from collections import Counter

    host_counts = Counter(ev.host for f in findings for ev in f.events if ev.host)
    default_host = host_counts.most_common(1)[0][0] if host_counts else None

    host_to_ip_groups: dict[str, set[str]] = {}
    for finding in findings:
        if any(ev.source_ip for ev in finding.events):
            key = _incident_key(finding)
            for ev in finding.events:
                if ev.host:
                    host_to_ip_groups.setdefault(ev.host, set()).add(key)

    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        key = _incident_key(finding)
        if key.startswith("host:"):
            host = default_host if key == "host:unknown" else key[5:]
            candidates = host_to_ip_groups.get(host, set()) if host else set()
            if len(candidates) == 1:
                key = next(iter(candidates))
            elif key == "host:unknown" and host:
                key = f"host:{host}"
        groups.setdefault(key, []).append(finding)
    return groups


def _dedupe_events(findings: list[Finding]) -> list[ParsedEvent]:
    seen: "OrderedDict[tuple, ParsedEvent]" = OrderedDict()
    for finding in findings:
        for ev in finding.events:
            key = (iso_utc(ev.ts), ev.source, ev.event_type, ev.raw[:300])
            if key not in seen:
                seen[key] = ev
    events = list(seen.values())
    events.sort(key=lambda e: (e.ts is None, e.ts.timestamp() if e.ts else 0.0))
    return events


def _get_usage(db: Session, org_id: str) -> Usage:
    month = current_month()
    usage = db.scalar(select(Usage).where(Usage.org_id == org_id, Usage.month == month))
    if usage is None:
        usage = Usage(org_id=org_id, month=month)
        db.add(usage)
        db.flush()
    return usage


def _load_org_rules(db: Session, org_id: str) -> list:
    """Built-in rules plus the organisation's enabled custom rule packs."""
    rules = list(get_rules())
    custom_rows = db.scalars(
        select(CustomRule).where(CustomRule.org_id == org_id, CustomRule.enabled.is_(True))
    ).all()
    for row in custom_rows:
        try:
            rules.extend(parse_custom_rules_yaml(row.yaml_text))
        except Exception as exc:  # pragma: no cover - already validated on save
            logger.warning("Skipping invalid custom rule pack %s: %s", row.id, exc)
    return rules


def _load_org_suppressions(db: Session, org_id: str) -> list[Suppression]:
    return list(
        db.scalars(
            select(Suppression).where(Suppression.org_id == org_id, Suppression.enabled.is_(True))
        ).all()
    )


async def run_pipeline(
    db: Session,
    *,
    org: Organization,
    principal: Principal,
    events: list[ParsedEvent],
    source_name: str,
    formats: Optional[list[str]] = None,
    client: Optional[Client] = None,
) -> PipelineResult:
    stats = PipelineStats(events_parsed=len(events), formats=formats or [])
    if len(events) > settings.max_events_per_ingest:
        raise TooManyEvents()

    rules = _load_org_rules(db, org.id)
    stats.rules_evaluated = len(rules)
    findings = evaluate_rules(events, rules)
    findings = apply_suppressions(findings, _load_org_suppressions(db, org.id))
    grouped = correlate(findings)

    usage = _get_usage(db, org.id)
    if grouped and usage.incidents_analyzed + len(grouped) > org.monthly_incident_limit:
        raise QuotaExceeded()

    created: list[Incident] = []
    for key, group_findings in grouped.items():
        incident = await _build_incident(
            db,
            org=org,
            principal=principal,
            group_findings=group_findings,
            source_name=source_name,
            usage=usage,
            client=client,
        )
        created.append(incident)
        stats.llm_used = stats.llm_used or bool(incident.ai_summary)

    stats.incidents_created = len(created)
    if events:
        usage.events_ingested += len(events)
    usage.updated_at = datetime.now(timezone.utc)

    try:
        await dispatch_notifications(db, org=org, incidents=created)
    except Exception as exc:  # pragma: no cover - notifications must never break ingest
        logger.warning("Notification dispatch failed: %s", exc)

    audit(
        db,
        org_id=org.id,
        actor_id=principal.actor_key,
        actor_type=principal.actor_type,
        action="ingest.completed",
        target=source_name,
        detail={
            "events_parsed": len(events),
            "incidents_created": len(created),
            "rules_evaluated": len(rules),
        },
    )
    db.commit()
    for incident in created:
        db.refresh(incident)
    return PipelineResult(stats=stats, incidents=created)


async def _build_incident(
    db: Session,
    *,
    org: Organization,
    principal: Principal,
    group_findings: list[Finding],
    source_name: str,
    usage: Usage,
    client: Optional[Client] = None,
) -> Incident:
    group_findings = sorted(
        group_findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.confidence, f.rule_id)
    )
    events = _dedupe_events(group_findings)
    severity = max((f.severity for f in group_findings), key=lambda s: SEVERITY_ORDER.get(s, 0))
    confidence = max(f.confidence for f in group_findings)

    source_ips: list[str] = []
    hosts: list[str] = []
    for ev in events:
        if ev.source_ip and ev.source_ip not in source_ips:
            source_ips.append(ev.source_ip)
        if ev.host and ev.host not in hosts:
            hosts.append(ev.host)
    host = hosts[0] if hosts else None

    top = group_findings[0]
    title = f"{top.title} (+{len(group_findings) - 1} more detections)" if len(group_findings) > 1 else top.title
    if source_ips:
        title = f"{title} from {source_ips[0]}"
    elif host:
        title = f"{title} on {host}"

    mitre_map: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
    for f in group_findings:
        if f.technique not in mitre_map:
            mitre_map[f.technique] = {
                "technique": f.technique,
                "name": f.technique_name,
                "tactic": f.tactic,
            }
    techniques = list(mitre_map.keys())
    recommended_actions = actions_for_techniques(techniques)

    risk_score = BASE_RISK.get(severity, 50)
    if len(techniques) >= 3:
        risk_score = min(risk_score + 5, 100)
    if any(f.technique == "T1078" for f in group_findings):
        risk_score = 100
    status = "pending_approval" if severity in {"Medium", "High", "Critical"} else "open"

    incident = Incident(
        org_id=org.id,
        client_id=client.id if client is not None else None,
        title=title[:255],
        threat_type=top.title[:160],
        severity=severity,
        status=status,
        risk_score=risk_score,
        confidence=confidence,
        host=host,
        source_ips=source_ips,
        mitre=list(mitre_map.values()),
        recommended_actions=recommended_actions,
        event_count=len(events),
        source_name=source_name,
        executive_summary="",
        report_markdown="",
    )
    if client is not None:
        incident.client = client
    db.add(incident)
    db.flush()

    for ev in events:
        db.add(
            IncidentEvent(
                incident_id=incident.id,
                org_id=org.id,
                ts=ev.ts,
                source=ev.source,
                source_ip=ev.source_ip,
                username=ev.username,
                host=ev.host,
                event_type=ev.event_type,
                raw=ev.raw,
                meta=ev.meta or {},
            )
        )
    db.flush()

    # External enrichment (graceful: private IPs and missing keys are recorded, never fatal).
    intel_rows = []
    try:
        intel_rows = await enrich_ips(
            db, org_id=org.id, incident_id=incident.id, ips=source_ips
        )
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Enrichment failed for incident %s: %s", incident.id, exc)
    intel_dicts = [
        {
            "indicator": row.indicator,
            "indicator_type": row.indicator_type,
            "source": row.source,
            "verdict": row.verdict,
            "score": row.score,
            "country": row.country,
        }
        for row in intel_rows
    ]
    if any(row["verdict"] == "malicious" for row in intel_dicts):
        risk_score = min(risk_score + 5, 100)

    finding_summaries = [
        {
            "rule_id": f.rule_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "confidence": f.confidence,
            "tactic": f.tactic,
            "technique": f.technique,
            "technique_name": f.technique_name,
            "evidence_count": len(f.events),
        }
        for f in group_findings
    ]
    event_dicts = [
        {
            "ts": ev.ts,
            "source": ev.source,
            "event_type": ev.event_type,
            "source_ip": ev.source_ip,
            "username": ev.username,
            "host": ev.host,
            "meta": ev.meta or {},
            "raw": ev.raw,
        }
        for ev in events
    ]

    # Optional AI draft (never required; falls back silently).
    ai_summary: Optional[str] = None
    llm_payload = {
        "title": title,
        "severity": severity,
        "risk_score": risk_score,
        "confidence": confidence,
        "host": host,
        "source_ips": source_ips,
        "detections": finding_summaries,
        "threat_intel": intel_dicts,
        "events": [
            {
                "ts": iso_utc(ev["ts"]),
                "source": ev["source"],
                "event_type": ev["event_type"],
                "source_ip": ev["source_ip"],
                "username": ev["username"],
                "host": ev["host"],
                "detail": event_detail(ev),
            }
            for ev in event_dicts
        ],
    }
    try:
        llm_result = await draft_analyst_summary(llm_payload)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("LLM draft failed for incident %s: %s", incident.id, exc)
        llm_result = None
    if llm_result is not None:
        usage.llm_tokens_in += llm_result.tokens_in
        usage.llm_tokens_out += llm_result.tokens_out
        parts = [llm_result.summary]
        if llm_result.recommendations:
            parts.append("")
            parts.append("**Suggested next steps (AI draft):**")
            parts.extend(f"- {rec}" for rec in llm_result.recommendations)
        ai_summary = "\n".join(parts)

    report_markdown, executive_summary = render_report(
        title=title,
        severity=severity,
        status=status,
        risk_score=risk_score,
        confidence=confidence,
        host=host,
        source_ips=source_ips,
        findings=finding_summaries,
        events=event_dicts,
        intel=intel_dicts,
        recommended_actions=recommended_actions,
        ai_summary=ai_summary,
        source_name=source_name,
        client_name=client.name if client is not None else None,
    )

    incident.risk_score = risk_score
    incident.report_markdown = report_markdown
    incident.executive_summary = executive_summary
    incident.ai_summary = ai_summary
    usage.incidents_analyzed += 1

    audit(
        db,
        org_id=org.id,
        actor_id=principal.actor_key,
        actor_type=principal.actor_type,
        action="incident.created",
        target=incident.id,
        detail={"severity": severity, "risk_score": risk_score, "rules": [f.rule_id for f in group_findings]},
    )
    db.flush()
    return incident
