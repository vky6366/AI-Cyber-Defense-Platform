"""Deterministic Markdown incident report renderer.

The report is always generated from structured findings, evidence, intel and
playbooks. The optional AI summary is appended as a clearly labelled draft.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from app import __version__
from app.utils import clean_text, iso_utc, md_cell

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def event_detail(event: dict[str, Any]) -> str:
    meta = event.get("meta") or {}
    if meta.get("command"):
        return clean_text(meta["command"], 160)
    if meta.get("path"):
        status = meta.get("status")
        method = meta.get("method", "")
        suffix = f" -> {status}" if status is not None else ""
        return clean_text(f"{method} {meta['path']}{suffix}".strip(), 160)
    return clean_text(event.get("raw", ""), 160)


def _fmt_ts(dt: Any) -> str:
    if isinstance(dt, str):
        return dt
    value = iso_utc(dt) if isinstance(dt, datetime) else None
    if not value:
        return "unknown"
    return value.replace("T", " ").replace("Z", " UTC")


def render_report(
    *,
    title: str,
    severity: str,
    status: str,
    risk_score: int,
    confidence: float,
    host: Optional[str],
    source_ips: list[str],
    findings: list[dict[str, Any]],
    events: list[dict[str, Any]],
    intel: list[dict[str, Any]],
    recommended_actions: list[str],
    ai_summary: Optional[str] = None,
    source_name: Optional[str] = None,
    client_name: Optional[str] = None,
) -> tuple[str, str]:
    """Return (report_markdown, executive_summary)."""
    technique_ids = sorted({f["technique"] for f in findings if f.get("technique")})
    detection_titles = "; ".join(f["title"] for f in findings[:3])
    if not source_ips:
        source_desc = "an unidentified source"
    elif len(source_ips) == 1:
        source_desc = source_ips[0]
    else:
        source_desc = f"{len(source_ips)} source IPs ({', '.join(source_ips[:3])})"

    executive_summary = (
        f"{title} was detected on {host or 'an unknown host'} from {source_desc}. "
        f"Kavach correlated {len(events)} event(s) into {len(findings)} detection(s) "
        f"({detection_titles or 'no rule titles'}), mapping to {len(technique_ids)} MITRE ATT&CK technique(s). "
        f"Severity is {severity} with a risk score of {risk_score}/100 and {round(confidence * 100)}% detection confidence. "
        f"Recommended first step: {recommended_actions[0] if recommended_actions else 'Review the evidence timeline.'}"
    )

    lines: list[str] = []
    lines.append(f"# Incident Report: {clean_text(title, 200)}")
    lines.append("")
    lines.append(f"**Severity:** {severity}  |  **Risk score:** {risk_score}/100  |  **Confidence:** {round(confidence * 100)}%  |  **Status:** {status.replace('_', ' ')}")
    lines.append("")
    client_part = f"**Client:** {clean_text(client_name, 120)}  |  " if client_name else ""
    lines.append(f"{client_part}**Host:** {clean_text(host or 'unknown', 120)}  |  **Source IPs:** {', '.join(source_ips) if source_ips else 'unknown'}  |  **Log source:** {clean_text(source_name or 'upload', 120)}")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(executive_summary)
    lines.append("")

    lines.append("## Detections")
    lines.append("")
    for idx, finding in enumerate(findings, 1):
        lines.append(
            f"### {idx}. {finding['title']} ({finding['rule_id']}) — {finding['severity']}"
        )
        lines.append("")
        lines.append(
            f"- **MITRE ATT&CK:** {finding.get('tactic', 'Unknown')} — {finding.get('technique', '')} {finding.get('technique_name', '')}".rstrip()
        )
        lines.append(f"- **Confidence:** {round(float(finding.get('confidence', 0)) * 100)}%")
        lines.append(f"- **Evidence:** {finding.get('evidence_count', 0)} matching event(s)")
        if finding.get("description"):
            lines.append(f"- **What it means:** {finding['description']}")
        lines.append("")

    lines.append("## Attack Timeline")
    lines.append("")
    if events:
        lines.append("| Time (UTC) | Source | Event | Source IP | User | Detail |")
        lines.append("|---|---|---|---|---|---|")
        for event in events[:80]:
            lines.append(
                "| {ts} | {source} | {event_type} | {ip} | {user} | {detail} |".format(
                    ts=md_cell(_fmt_ts(event.get("ts")), 40),
                    source=md_cell(event.get("source"), 16),
                    event_type=md_cell(event.get("event_type"), 48),
                    ip=md_cell(event.get("source_ip") or "-", 64),
                    user=md_cell(event.get("username") or "-", 60),
                    detail=md_cell(event_detail(event), 180),
                )
            )
        if len(events) > 80:
            lines.append("")
            lines.append(f"_Timeline truncated: showing 80 of {len(events)} events._")
    else:
        lines.append("_No events recorded._")
    lines.append("")

    lines.append("## Threat Intelligence")
    lines.append("")
    if intel:
        lines.append("| Indicator | Type | Verdict | Score | Country | Source |")
        lines.append("|---|---|---|---|---|---|")
        for row in intel:
            lines.append(
                "| {ind} | {typ} | {verdict} | {score} | {country} | {source} |".format(
                    ind=md_cell(row.get("indicator"), 64),
                    typ=md_cell(row.get("indicator_type", "ip"), 16),
                    verdict=md_cell(row.get("verdict", "unknown"), 24),
                    score="-" if row.get("score") is None else row.get("score"),
                    country=md_cell(row.get("country") or "-", 8),
                    source=md_cell(row.get("source", "internal"), 32),
                )
            )
    else:
        lines.append("_No threat intelligence was gathered for this incident._")
    lines.append("")

    lines.append("## MITRE ATT&CK Mapping")
    lines.append("")
    lines.append("| Technique | Name | Tactic | Detected By |")
    lines.append("|---|---|---|---|")
    seen: set[str] = set()
    for finding in findings:
        tech = finding.get("technique", "")
        if tech in seen:
            continue
        seen.add(tech)
        lines.append(
            "| {t} | {n} | {tactic} | {rule} |".format(
                t=md_cell(tech, 20),
                n=md_cell(finding.get("technique_name", ""), 120),
                tactic=md_cell(finding.get("tactic", ""), 80),
                rule=md_cell(finding.get("rule_id", ""), 20),
            )
        )
    lines.append("")

    lines.append("## Recommended Actions")
    lines.append("")
    for idx, action in enumerate(recommended_actions, 1):
        lines.append(f"{idx}. {clean_text(action, 300)}")
    lines.append("")

    if ai_summary:
        lines.append("## AI Analyst Summary (draft — verify against evidence)")
        lines.append("")
        lines.append(ai_summary.strip())
        lines.append("")

    lines.append("---")
    lines.append(
        f"_Generated deterministically by Kavach AI v{__version__} rules engine. Raw evidence is preserved in the incident timeline. "
        f"Report time: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}._"
    )
    lines.append("")
    return "\n".join(lines), executive_summary
