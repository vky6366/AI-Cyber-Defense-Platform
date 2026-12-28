"""Deterministic rule engine. Loads YAML rules and evaluates parsed events.

Kinds:
  - match:     every event satisfying `where` produces evidence (grouped per rule + group key)
  - threshold: at least `threshold` matching events per group inside `window_minutes`
  - sequence:  at least `first_threshold` events matching `first`, then one matching `then`
"""
from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import yaml

from app.config import settings
from app.parsers import ParsedEvent

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

_GROUP_FIELDS = ("source_ip", "host", "username")


@dataclass
class Rule:
    id: str
    title: str
    description: str
    severity: str
    confidence: float
    tactic: str
    technique: str
    technique_name: str
    kind: str
    where: dict[str, Any] = field(default_factory=dict)
    group_by: list[str] = field(default_factory=lambda: ["source_ip"])
    threshold: int = 1
    window_minutes: int = 10
    first: dict[str, Any] = field(default_factory=dict)
    first_threshold: int = 1
    then: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: float
    tactic: str
    technique: str
    technique_name: str
    group_key: str
    events: list[ParsedEvent] = field(default_factory=list)


def load_rules(path: Optional[Path] = None) -> list[Rule]:
    path = path or settings.rules_file
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    rules: list[Rule] = []
    for raw in data.get("rules", []):
        rules.append(
            Rule(
                id=str(raw["id"]),
                title=str(raw["title"]),
                description=str(raw.get("description", "")),
                severity=str(raw.get("severity", "Medium")),
                confidence=float(raw.get("confidence", 0.5)),
                tactic=str(raw.get("tactic", "Unknown")),
                technique=str(raw.get("technique", "")),
                technique_name=str(raw.get("technique_name", "")),
                kind=str(raw["kind"]),
                where=raw.get("where") or {},
                group_by=list(raw.get("group_by") or ["source_ip"]),
                threshold=int(raw.get("threshold", 1)),
                window_minutes=int(raw.get("window_minutes", 10)),
                first=raw.get("first") or {},
                first_threshold=int(raw.get("first_threshold", 1)),
                then=raw.get("then") or {},
            )
        )
    return rules


@lru_cache(maxsize=4)
def _compiled_rules(path_str: str) -> tuple[Rule, ...]:
    return tuple(load_rules(Path(path_str)))


def get_rules() -> tuple[Rule, ...]:
    return _compiled_rules(str(settings.rules_file))


# --------------------------------------------------------------------------- matching
def _single_match(ev: ParsedEvent, cond: dict[str, Any]) -> bool:
    if not cond:
        return True
    event_type = cond.get("event_type")
    if event_type:
        allowed = event_type if isinstance(event_type, list) else [event_type]
        if ev.event_type not in allowed:
            return False
    source = cond.get("source")
    if source:
        allowed = source if isinstance(source, list) else [source]
        if ev.source not in allowed:
            return False
    if "status_in" in cond:
        if ev.meta.get("status") not in set(cond["status_in"]):
            return False
    if "path_regex" in cond:
        path = urllib.parse.unquote(str(ev.meta.get("path", "")))
        if not re.search(cond["path_regex"], path):
            return False
    if "command_regex" in cond:
        command = str(ev.meta.get("command", ""))
        if not re.search(cond["command_regex"], command):
            return False
    if "raw_regex" in cond:
        if not re.search(cond["raw_regex"], ev.raw or ""):
            return False
    return True


def _matches(ev: ParsedEvent, cond: dict[str, Any]) -> bool:
    any_of = cond.get("any")
    if any_of and not any(_single_match(ev, sub) for sub in any_of):
        return False
    base = {k: v for k, v in cond.items() if k != "any"}
    return _single_match(ev, base)


def _group_value(ev: ParsedEvent, group_by: list[str]) -> str:
    parts = []
    for field_name in group_by:
        value = getattr(ev, field_name, None) if field_name in _GROUP_FIELDS else ev.meta.get(field_name)
        parts.append(str(value) if value not in (None, "") else "-")
    return "|".join(parts)


def _within(earlier: Optional[Any], later: Optional[Any], window: timedelta) -> bool:
    """Missing timestamps cannot be windowed; treat them as inside the window."""
    if earlier is None or later is None:
        return True
    return (later - earlier) <= window and later >= earlier - window


# --------------------------------------------------------------------------- evaluation
def _eval_match(rule: Rule, events: list[ParsedEvent], idx: list[int]) -> list[Finding]:
    groups: dict[str, list[ParsedEvent]] = defaultdict(list)
    for i in idx:
        ev = events[i]
        if _matches(ev, rule.where):
            groups[_group_value(ev, rule.group_by)].append(ev)
    return [
        Finding(
            rule_id=rule.id,
            title=rule.title,
            description=rule.description,
            severity=rule.severity,
            confidence=rule.confidence,
            tactic=rule.tactic,
            technique=rule.technique,
            technique_name=rule.technique_name,
            group_key=key,
            events=evts,
        )
        for key, evts in groups.items()
    ]


def _eval_threshold(rule: Rule, events: list[ParsedEvent], idx: list[int]) -> list[Finding]:
    groups: dict[str, list[ParsedEvent]] = defaultdict(list)
    for i in idx:
        ev = events[i]
        if _matches(ev, rule.where):
            groups[_group_value(ev, rule.group_by)].append(ev)

    findings: list[Finding] = []
    window = timedelta(minutes=rule.window_minutes)
    for key, evts in groups.items():
        evts_sorted = sorted(evts, key=lambda e: (e.ts is None, e.ts.timestamp() if e.ts else 0.0))
        start = 0
        triggered: Optional[list[ParsedEvent]] = None
        for end in range(len(evts_sorted)):
            while start <= end and not _within(evts_sorted[start].ts, evts_sorted[end].ts, window):
                start += 1
            if end - start + 1 >= rule.threshold:
                # Keep the window that captures the most evidence without exceeding the time window.
                triggered = evts_sorted[start : end + 1]
        if triggered:
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    tactic=rule.tactic,
                    technique=rule.technique,
                    technique_name=rule.technique_name,
                    group_key=key,
                    events=triggered,
                )
            )
    return findings


def _eval_sequence(rule: Rule, events: list[ParsedEvent], idx: list[int]) -> list[Finding]:
    first_groups: dict[str, list[tuple[int, ParsedEvent]]] = defaultdict(list)
    then_groups: dict[str, list[tuple[int, ParsedEvent]]] = defaultdict(list)
    for i in idx:
        ev = events[i]
        if _matches(ev, rule.first):
            first_groups[_group_value(ev, rule.group_by)].append((i, ev))
        if _matches(ev, rule.then):
            then_groups[_group_value(ev, rule.group_by)].append((i, ev))

    findings: list[Finding] = []
    window = timedelta(minutes=rule.window_minutes)
    for key, firsts in first_groups.items():
        if len(firsts) < rule.first_threshold:
            continue
        for then_idx, then_ev in then_groups.get(key, []):
            # First events must precede the 'then' event.
            prior: list[ParsedEvent] = []
            for i, ev in firsts:
                if ev.ts is not None and then_ev.ts is not None:
                    if ev.ts <= then_ev.ts and _within(ev.ts, then_ev.ts, window):
                        prior.append(ev)
                elif i < then_idx:
                    prior.append(ev)
            if len(prior) >= rule.first_threshold:
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        tactic=rule.tactic,
                        technique=rule.technique,
                        technique_name=rule.technique_name,
                        group_key=key,
                        events=prior + [then_ev],
                    )
                )
                break
    return findings


def evaluate_rules(events: list[ParsedEvent], rules: Optional[list[Rule]] = None) -> list[Finding]:
    rules = rules if rules is not None else list(get_rules())
    idx = list(range(len(events)))
    findings: list[Finding] = []
    for rule in rules:
        if rule.kind == "match":
            findings.extend(_eval_match(rule, events, idx))
        elif rule.kind == "threshold":
            findings.extend(_eval_threshold(rule, events, idx))
        elif rule.kind == "sequence":
            findings.extend(_eval_sequence(rule, events, idx))
    # Stable order: severity desc, then rule id
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    return findings
