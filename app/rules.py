"""Deterministic rule engine. Loads YAML rules and evaluates parsed events.

Kinds:
  - match:     every event satisfying `where` produces evidence (grouped per rule + group key)
  - threshold: at least `threshold` matching events per group inside `window_minutes`
  - sequence:  at least `first_threshold` events matching `first`, then one matching `then`

Condition keys: event_type, source, status_in, path_regex, command_regex, raw_regex,
meta_in ({field: [allowed values]}), meta_equals ({field: value}), any (OR list of conditions).
"""
from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Optional

import yaml

from app.config import settings
from app.parsers import ParsedEvent

SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
RULE_KINDS = {"match", "threshold", "sequence"}

_GROUP_FIELDS = ("source_ip", "host", "username")


class RuleValidationError(ValueError):
    """Raised when tenant-authored YAML rules are invalid."""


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


# --------------------------------------------------------------------------- loading / validation
def _validate_conditions(cond: Any, where: str) -> None:
    if cond is None:
        return
    if not isinstance(cond, dict):
        raise RuleValidationError(f"{where} must be a mapping")
    for key, value in cond.items():
        if key == "any":
            if not isinstance(value, list) or not value:
                raise RuleValidationError(f"{where}.any must be a non-empty list")
            for idx, sub in enumerate(value):
                _validate_conditions(sub, f"{where}.any[{idx}]")
        elif key.endswith("_regex"):
            if not isinstance(value, str) or len(value) > 2000:
                raise RuleValidationError(f"{where}.{key} must be a string under 2000 chars")
            try:
                re.compile(value)
            except re.error as exc:
                raise RuleValidationError(f"{where}.{key} is not a valid regex: {exc}") from exc
        elif key == "meta_in":
            if not isinstance(value, dict):
                raise RuleValidationError(f"{where}.meta_in must be a mapping")
            for fld, allowed in value.items():
                if not isinstance(allowed, list) or not allowed:
                    raise RuleValidationError(f"{where}.meta_in.{fld} must be a non-empty list")
        elif key == "meta_regex":
            if not isinstance(value, dict):
                raise RuleValidationError(f"{where}.meta_regex must be a mapping")
            for fld, pattern in value.items():
                try:
                    re.compile(pattern)
                except (re.error, TypeError) as exc:
                    raise RuleValidationError(f"{where}.meta_regex.{fld} is not a valid regex: {exc}") from exc


def _rule_from_dict(raw: Any) -> Rule:
    if not isinstance(raw, dict):
        raise RuleValidationError("Each rule must be a mapping")
    for key in ("id", "title", "kind", "severity", "technique"):
        if not raw.get(key):
            raise RuleValidationError(f"Rule is missing required field '{key}'")
    kind = str(raw["kind"])
    if kind not in RULE_KINDS:
        raise RuleValidationError(f"Rule {raw.get('id')}: kind must be one of {sorted(RULE_KINDS)}")
    severity = str(raw["severity"])
    if severity not in SEVERITY_ORDER:
        raise RuleValidationError(f"Rule {raw.get('id')}: severity must be one of {sorted(SEVERITY_ORDER)}")
    confidence = float(raw.get("confidence", 0.5))
    if not 0 <= confidence <= 1:
        raise RuleValidationError(f"Rule {raw.get('id')}: confidence must be between 0 and 1")
    group_by = list(raw.get("group_by") or ["source_ip"])
    if not group_by or not all(g in _GROUP_FIELDS for g in group_by):
        raise RuleValidationError(f"Rule {raw.get('id')}: group_by supports {list(_GROUP_FIELDS)}")
    for key in ("where", "first", "then"):
        _validate_conditions(raw.get(key) or {}, f"Rule {raw.get('id')}.{key}")
    rule = Rule(
        id=str(raw["id"]),
        title=str(raw["title"])[:200],
        description=str(raw.get("description", ""))[:1000],
        severity=severity,
        confidence=confidence,
        tactic=str(raw.get("tactic", "Unknown")),
        technique=str(raw["technique"]),
        technique_name=str(raw.get("technique_name", "")),
        kind=kind,
        where=raw.get("where") or {},
        group_by=group_by,
        threshold=max(int(raw.get("threshold", 1)), 1),
        window_minutes=max(int(raw.get("window_minutes", 10)), 1),
        first=raw.get("first") or {},
        first_threshold=max(int(raw.get("first_threshold", 1)), 1),
        then=raw.get("then") or {},
    )
    if rule.kind in {"match", "threshold"} and not rule.where:
        raise RuleValidationError(f"Rule {rule.id}: '{rule.kind}' rules require a 'where' condition")
    if rule.kind == "sequence" and (not rule.first or not rule.then):
        raise RuleValidationError(f"Rule {rule.id}: 'sequence' rules require 'first' and 'then' conditions")
    return rule


def parse_rules_data(data: Any) -> list[Rule]:
    if isinstance(data, dict):
        items = data.get("rules") or []
    elif isinstance(data, list):
        items = data
    else:
        items = []
    if not isinstance(items, list):
        raise RuleValidationError("YAML must contain a 'rules' list")
    rules: list[Rule] = []
    seen: set[str] = set()
    for raw in items:
        rule = _rule_from_dict(raw)
        if rule.id in seen:
            raise RuleValidationError(f"Duplicate rule id: {rule.id}")
        seen.add(rule.id)
        rules.append(rule)
    return rules


def parse_custom_rules_yaml(text: str) -> list[Rule]:
    """Validate tenant-authored YAML. Custom rule ids must start with 'CUS-'."""
    if not text or not text.strip():
        raise RuleValidationError("YAML rules are empty")
    if len(text) > 20000:
        raise RuleValidationError("Custom rules YAML is too large (max 20KB)")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleValidationError(f"Invalid YAML: {exc}") from exc
    rules = parse_rules_data(data)
    if not rules:
        raise RuleValidationError("At least one rule is required")
    if len(rules) > 25:
        raise RuleValidationError("A custom rule pack can contain at most 25 rules")
    for rule in rules:
        if not rule.id.startswith("CUS-"):
            raise RuleValidationError(f"Rule id '{rule.id}' must start with 'CUS-'")
    return rules


def load_rules(path: Optional[Path] = None) -> list[Rule]:
    path = path or settings.rules_file
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return parse_rules_data(data)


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
    if "meta_in" in cond:
        for fld, allowed in cond["meta_in"].items():
            if ev.meta.get(fld) not in allowed:
                return False
    if "meta_equals" in cond:
        for fld, expected in cond["meta_equals"].items():
            if ev.meta.get(fld) != expected:
                return False
    if "meta_regex" in cond:
        for fld, pattern in cond["meta_regex"].items():
            if not re.search(pattern, str(ev.meta.get(fld, ""))):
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


def _within(earlier: Optional[datetime], later: Optional[datetime], window: timedelta) -> bool:
    """Missing timestamps cannot be windowed; treat them as inside the window."""
    if earlier is None or later is None:
        return True
    return (later - earlier) <= window and later >= earlier - window


def _group_value_for_event(ev: ParsedEvent, group_by: list[str]) -> str:
    value = _group_value(ev, group_by)
    # A group key of only '-' parts means "no grouping value available".
    if all(part == "-" for part in value.split("|")):
        return "-"
    return value


# --------------------------------------------------------------------------- evaluation
def _make_finding(rule: Rule, key: str, evts: list[ParsedEvent]) -> Finding:
    return Finding(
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


def _eval_match(rule: Rule, events: list[ParsedEvent], idx: list[int]) -> list[Finding]:
    groups: dict[str, list[ParsedEvent]] = defaultdict(list)
    for i in idx:
        ev = events[i]
        if _matches(ev, rule.where):
            groups[_group_value_for_event(ev, rule.group_by)].append(ev)
    return [_make_finding(rule, key, evts) for key, evts in groups.items()]


def _eval_threshold(rule: Rule, events: list[ParsedEvent], idx: list[int]) -> list[Finding]:
    groups: dict[str, list[ParsedEvent]] = defaultdict(list)
    for i in idx:
        ev = events[i]
        if _matches(ev, rule.where):
            groups[_group_value_for_event(ev, rule.group_by)].append(ev)

    findings: list[Finding] = []
    window = timedelta(minutes=rule.window_minutes)
    for key, evts in groups.items():
        if key == "-" and rule.group_by:
            # No grouping value: fall back to treating all events as one group only when
            # the rule was explicitly written without group_by.
            continue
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
            findings.append(_make_finding(rule, key, triggered))
    return findings


def _eval_sequence(rule: Rule, events: list[ParsedEvent], idx: list[int]) -> list[Finding]:
    first_groups: dict[str, list[tuple[int, ParsedEvent]]] = defaultdict(list)
    then_groups: dict[str, list[tuple[int, ParsedEvent]]] = defaultdict(list)
    for i in idx:
        ev = events[i]
        if _matches(ev, rule.first):
            first_groups[_group_value_for_event(ev, rule.group_by)].append((i, ev))
        if _matches(ev, rule.then):
            then_groups[_group_value_for_event(ev, rule.group_by)].append((i, ev))

    findings: list[Finding] = []
    window = timedelta(minutes=rule.window_minutes)
    for key, firsts in first_groups.items():
        if key == "-" and rule.group_by:
            continue
        if len(firsts) < rule.first_threshold:
            continue
        for then_idx, then_ev in then_groups.get(key, []):
            prior: list[ParsedEvent] = []
            for i, ev in firsts:
                if ev.ts is not None and then_ev.ts is not None:
                    if ev.ts <= then_ev.ts and _within(ev.ts, then_ev.ts, window):
                        prior.append(ev)
                elif i < then_idx:
                    prior.append(ev)
            if len(prior) >= rule.first_threshold:
                findings.append(_make_finding(rule, key, prior + [then_ev]))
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
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    return findings


# --------------------------------------------------------------------------- suppressions
def _suppression_matches(suppression: Any, ev: ParsedEvent) -> bool:
    field_name = getattr(suppression, "field", "raw")
    if field_name == "source_ip":
        text = ev.source_ip or ""
    elif field_name == "path":
        text = str(ev.meta.get("path", ""))
    elif field_name == "command":
        text = str(ev.meta.get("command", ""))
    else:
        text = ev.raw or ""
    value = str(getattr(suppression, "value", ""))
    if not text:
        return False
    if getattr(suppression, "match_type", "exact") == "regex":
        try:
            return re.search(value, text, re.IGNORECASE) is not None
        except re.error:
            return False
    return text == value


def apply_suppressions(findings: list[Finding], suppressions: Iterable[Any]) -> list[Finding]:
    """Drop findings whose every evidence event matches an active tenant suppression."""
    now = datetime.now(timezone.utc)
    active = []
    for s in suppressions:
        if not getattr(s, "enabled", True):
            continue
        expires = getattr(s, "expires_at", None)
        if expires is not None:
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= now:
                continue
        active.append(s)
    if not active:
        return findings

    kept: list[Finding] = []
    for finding in findings:
        suppressed = False
        for s in active:
            rule_id = getattr(s, "rule_id", None)
            if rule_id and rule_id != finding.rule_id:
                continue
            if finding.events and all(_suppression_matches(s, ev) for ev in finding.events):
                suppressed = True
                break
        if not suppressed:
            kept.append(finding)
    return kept
