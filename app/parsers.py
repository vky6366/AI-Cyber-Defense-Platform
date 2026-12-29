"""Log parsers. Every parser emits ParsedEvent objects with a single schema so that
detection rules and the report engine never depend on log format specifics.

Supported formats:
  * SSH auth.log (syslog and ISO timestamp variants)
  * Apache / Nginx access logs (common + combined)
  * Bash history (HISTTIMEFORMAT aware)
  * JSON logs with common aliases, including Windows Event Log / Sysmon fields,
    AWS CloudTrail records and Elastic Common Schema (ECS) fields
  * Wazuh alerts, generic Elastic payloads, mixed syslog lines
"""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from app.utils import clean_text, parse_iso


@dataclass
class ParsedEvent:
    ts: Optional[datetime] = None
    source: str = "unknown"
    event_type: str = "unknown"
    raw: str = ""
    source_ip: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    meta: dict[str, Any] = field(default_factory=dict)


class ParseError(ValueError):
    pass


# --------------------------------------------------------------------------- helpers
def _safe_ip(value: Any) -> Optional[str]:
    text = clean_text(value, 64).strip().strip("[]")
    if not text:
        return None
    lower = text.lower()
    if lower.startswith("::ffff:"):
        text = text[7:]
    if re.fullmatch(r"[0-9a-fA-F:.]+", text) and ("." in text or ":" in text):
        return text
    return None


def _deep(item: Any, *paths: str) -> Any:
    """Read the first non-empty value found at a dotted path (e.g. 'source.ip')."""
    for path in paths:
        cur: Any = item
        found = True
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                found = False
                break
        if found and cur not in (None, ""):
            if isinstance(cur, dict):
                # Only unwrap XML-style {"#text": ...}; other dicts are not scalar values.
                if "#text" in cur:
                    return cur["#text"]
                continue
            if isinstance(cur, list):
                return cur[0] if cur else None
            return cur
    return None


# --------------------------------------------------------------------------- SSH auth.log
_SSH_SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<svc>sshd|sshd-session)\[\d+\]:\s+(?P<msg>.*)$"
)
_SSH_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<svc>sshd|sshd-session)\[\d+\]:\s+(?P<msg>.*)$"
)
_SSH_FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)


def _parse_syslog_ts(text: str, default_year: Optional[int]) -> Optional[datetime]:
    year = default_year or datetime.now(timezone.utc).year
    try:
        dt = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    dt = dt.replace(tzinfo=timezone.utc)
    # Handle log lines spanning New Year (Dec logs read in January).
    if dt > datetime.now(timezone.utc) + timedelta(days=2):
        try:
            dt = dt.replace(year=year - 1)
        except ValueError:
            pass
    return dt


def parse_ssh(text: str, default_year: Optional[int] = None) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _SSH_SYSLOG.match(line) or _SSH_ISO.match(line)
        if not match:
            continue
        ts_raw = match.group("ts")
        ts = parse_iso(ts_raw) if "-" in ts_raw[:5] else _parse_syslog_ts(ts_raw, default_year)
        host = match.group("host")
        msg = match.group("msg")

        accepted = _SSH_ACCEPTED.search(msg)
        if accepted:
            events.append(
                ParsedEvent(
                    ts=ts, source="ssh", event_type="successful_login", raw=line[:2000],
                    source_ip=_safe_ip(accepted.group("ip")),
                    username=clean_text(accepted.group("user"), 80), host=host,
                    meta={"method": accepted.group("method")},
                )
            )
            continue

        failed = _SSH_FAILED.search(msg)
        if failed:
            events.append(
                ParsedEvent(
                    ts=ts, source="ssh", event_type="failed_login", raw=line[:2000],
                    source_ip=_safe_ip(failed.group("ip")),
                    username=clean_text(failed.group("user"), 80), host=host, meta={},
                )
            )
            continue

        invalid = _SSH_INVALID.search(msg)
        if invalid:
            events.append(
                ParsedEvent(
                    ts=ts, source="ssh", event_type="invalid_user", raw=line[:2000],
                    source_ip=_safe_ip(invalid.group("ip")),
                    username=clean_text(invalid.group("user"), 80), host=host, meta={},
                )
            )
    return events


# --------------------------------------------------------------------------- Apache / Nginx access logs
_WEB = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+[^"]*)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def parse_web(text: str) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _WEB.match(line)
        if not match:
            continue
        try:
            ts = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        except ValueError:
            ts = parse_iso(match.group("ts"))
        path = clean_text(match.group("path"), 600)
        events.append(
            ParsedEvent(
                ts=ts, source="web", event_type="http_request", raw=line[:2000],
                source_ip=_safe_ip(match.group("ip")),
                username=None if match.group("user") in {"-", ""} else clean_text(match.group("user"), 80),
                meta={
                    "method": match.group("method"),
                    "path": path,
                    "status": int(match.group("status")),
                    "size": clean_text(match.group("size"), 16),
                    "user_agent": clean_text(match.group("ua") or "", 200),
                },
            )
        )
    return events


# --------------------------------------------------------------------------- Bash history
def parse_bash(text: str, fallback_ts: Optional[datetime] = None) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    pending_ts: Optional[datetime] = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        # HISTTIMEFORMAT timestamps: "# 1690000000"
        if stripped.startswith("#") and stripped[1:].strip().isdigit():
            try:
                pending_ts = datetime.fromtimestamp(int(stripped[1:].strip()), tz=timezone.utc)
            except (ValueError, OSError, OverflowError):
                pending_ts = None
            continue
        if stripped.startswith("#"):
            continue
        command = clean_text(stripped, 1000)
        events.append(
            ParsedEvent(
                ts=pending_ts or fallback_ts, source="bash", event_type="command_execution",
                raw=clean_text(line, 2000), meta={"command": command},
            )
        )
        pending_ts = None
    return events


# --------------------------------------------------------------------------- Generic JSON (incl. Windows / CloudTrail / ECS)
_EVENT_ALIASES = {
    "failed_login": "failed_login",
    "login_failed": "failed_login",
    "auth_failure": "failed_login",
    "authentication_failure": "failed_login",
    "failed_password": "failed_login",
    "invalid_user": "invalid_user",
    "successful_login": "successful_login",
    "login_success": "successful_login",
    "login_succeeded": "successful_login",
    "authentication_success": "successful_login",
    "accepted": "successful_login",
    "command_execution": "command_execution",
    "process_started": "command_execution",
    "exec": "command_execution",
    "command": "command_execution",
    "http_request": "http_request",
    "web_request": "http_request",
    "access": "http_request",
}

_WIN_EVENT_TYPES = {
    4625: "failed_login",
    4624: "successful_login",
    4688: "command_execution",
    1: "command_execution",      # Sysmon process creation
    4672: "special_privileges",
}


def _normalize_event_type(raw_type: Any) -> str:
    if isinstance(raw_type, list):
        raw_type = raw_type[0] if raw_type else ""
    slug = re.sub(r"[\s\-]+", "_", str(raw_type or "unknown").strip().lower())
    return _EVENT_ALIASES.get(slug, slug or "unknown")


def _windows_event_id(item: dict) -> Optional[int]:
    candidate = _deep(item, "EventID", "EventCode", "winlog.event_id", "event.code", "System.EventID")
    if candidate is None:
        return None
    try:
        return int(str(candidate).strip())
    except (TypeError, ValueError):
        return None


def _is_cloudtrail(item: dict) -> bool:
    return isinstance(item.get("eventSource"), str) and isinstance(item.get("eventName"), str)


def _parse_cloudtrail_item(item: dict) -> ParsedEvent:
    event_name = clean_text(item.get("eventName"), 100)
    event_source = clean_text(item.get("eventSource"), 100)
    identity = item.get("userIdentity") if isinstance(item.get("userIdentity"), dict) else {}
    user = _deep(identity, "userName", "principalId", "arn", "type")
    session = identity.get("sessionContext", {}) if isinstance(identity.get("sessionContext"), dict) else {}
    session_issuer = session.get("sessionIssuer", {}) if isinstance(session.get("sessionIssuer"), dict) else {}
    if not user and session_issuer:
        user = session_issuer.get("userName") or session_issuer.get("arn")
    raw_ip = str(item.get("sourceIPAddress") or "")
    ip = _safe_ip(raw_ip)
    response = item.get("responseElements") if isinstance(item.get("responseElements"), dict) else {}
    error = item.get("errorCode") or item.get("errorMessage")

    if event_name == "ConsoleLogin":
        success = str(response.get("ConsoleLogin", "")).lower() == "success" and not error
        event_type = "successful_login" if success else "failed_login"
    elif event_name in {"FailedAuthentication", "GetSessionToken"} and error:
        event_type = "failed_login"
    else:
        event_type = "cloud_audit"

    meta: dict[str, Any] = {
        "event_name": event_name,
        "event_source": event_source,
        "aws_region": clean_text(item.get("awsRegion") or item.get("region"), 32),
        "account_id": clean_text(item.get("recipientAccountId") or "", 32),
        "user_agent": clean_text(item.get("userAgent") or "", 200),
    }
    if error:
        meta["error_code"] = clean_text(error, 80)
    if raw_ip and not ip:
        meta["reported_source"] = clean_text(raw_ip, 120)
    ts = parse_iso(item.get("eventTime"))
    return ParsedEvent(
        ts=ts, source="cloudtrail", event_type=event_type,
        raw=clean_text(json.dumps(item, ensure_ascii=False, default=str), 2000),
        source_ip=ip, username=clean_text(user, 120) if user else None, host=None, meta=meta,
    )


def parse_json_items(items: list[dict], source: str = "json") -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if _is_cloudtrail(item):
            events.append(_parse_cloudtrail_item(item))
            continue

        meta: dict[str, Any] = {}
        ts = parse_iso(_deep(item, "timestamp", "ts", "time", "@timestamp", "datetime", "TimeGenerated", "TimeCreated"))
        ip = _safe_ip(_deep(item, "source_ip", "ip", "src_ip", "client_ip", "remote_addr", "src",
                           "source.ip", "IpAddress", "ip_address", "ClientIP"))
        user = _deep(item, "username", "user", "account", "principal", "user.name",
                     "TargetUserName", "SubjectUserName", "winlog.event_data.TargetUserName")
        host = _deep(item, "host", "hostname", "computer", "Computer", "ComputerName",
                     "host.name", "host.hostname", "winlog.computer_name")

        win_id = _windows_event_id(item)
        raw_type = _deep(item, "event_type", "event", "type", "action", "eventname",
                         "event.action", "event.category")
        event_type = _normalize_event_type(raw_type) if raw_type else "unknown"
        if event_type == "unknown" and win_id in _WIN_EVENT_TYPES:
            event_type = _WIN_EVENT_TYPES[win_id]

        command = _deep(item, "command", "cmd", "cmdline", "command_line", "process_command",
                        "process.command_line", "CommandLine", "winlog.event_data.CommandLine")
        image = _deep(item, "Image", "process.executable", "NewProcessName")
        if command is not None:
            meta["command"] = clean_text(command, 1000)
            if event_type == "unknown":
                event_type = "command_execution"
        elif image is not None and event_type == "command_execution":
            meta["command"] = clean_text(image, 1000)

        path = _deep(item, "path", "url", "uri", "request_path", "http_url", "url.path", "request.url")
        if path is not None:
            meta["path"] = clean_text(path, 600)
            if event_type == "unknown":
                event_type = "http_request"
        status = _deep(item, "status", "status_code", "http_status", "http.response.status_code")
        if status is not None:
            try:
                meta["status"] = int(status)
            except (TypeError, ValueError):
                pass
        method = _deep(item, "method", "http_method", "http.request.method")
        if method is not None:
            meta["method"] = clean_text(method, 16)
        if win_id is not None:
            meta.setdefault("windows_event_id", win_id)

        # Preserve remaining scalar fields for analysts without letting payloads grow unbounded.
        for key, value in item.items():
            if key in meta or key in {"raw", "raw_log"}:
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                if len(meta) < 20:
                    if value is None or isinstance(value, (int, float, bool)):
                        meta[key] = value
                    else:
                        meta[key] = clean_text(value, 240)

        events.append(
            ParsedEvent(
                ts=ts, source=source, event_type=event_type,
                raw=clean_text(json.dumps(item, ensure_ascii=False, default=str), 2000),
                source_ip=ip,
                username=clean_text(user, 80) if user is not None else None,
                host=clean_text(host, 160) if host is not None else None,
                meta=meta,
            )
        )
    return events


def parse_json_text(text: str) -> list[ParsedEvent]:
    stripped = text.strip()
    if not stripped:
        return []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return parse_json_items([p for p in parsed if isinstance(p, dict)])
        if isinstance(parsed, dict):
            logs = parsed.get("logs") if isinstance(parsed.get("logs"), list) else [parsed]
            return parse_json_items([p for p in logs if isinstance(p, dict)])
    except json.JSONDecodeError:
        pass
    items: list[dict] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            items.append(obj)
    return parse_json_items(items)


# --------------------------------------------------------------------------- Elastic (ECS) payloads
def parse_elastic_payload(payload: Any) -> list[ParsedEvent]:
    items: list[dict] = []
    if isinstance(payload, dict) and isinstance(payload.get("hits"), dict):
        hits = payload["hits"].get("hits") or []
        for hit in hits:
            if isinstance(hit, dict):
                src = hit.get("_source") if isinstance(hit.get("_source"), dict) else hit
                items.append(src)
    elif isinstance(payload, list):
        for entry in payload:
            if isinstance(entry, dict):
                src = entry.get("_source") if isinstance(entry.get("_source"), dict) else entry
                items.append(src)
    elif isinstance(payload, dict):
        # support {"alerts": [...]} or a single document
        if isinstance(payload.get("alerts"), list):
            items = [a for a in payload["alerts"] if isinstance(a, dict)]
        elif isinstance(payload.get("logs"), list):
            items = [a for a in payload["logs"] if isinstance(a, dict)]
        else:
            items = [payload]
    return parse_json_items(items, source="elastic")


# --------------------------------------------------------------------------- Wazuh alerts
def parse_wazuh_payload(payload: Any) -> list[ParsedEvent]:
    if isinstance(payload, list):
        alerts = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("alerts"), list):
            alerts = payload["alerts"]
        elif isinstance(payload.get("affectedItems"), list):
            alerts = [a.get("alert", a) if isinstance(a, dict) else a for a in payload["affectedItems"]]
        else:
            alerts = [payload]
    else:
        return []

    events: list[ParsedEvent] = []
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
        rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
        data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
        host = clean_text(agent.get("name") or agent.get("id") or "", 160) or None
        ts = parse_iso(alert.get("timestamp"))
        full_log = clean_text(alert.get("full_log") or "", 2000)
        description = clean_text(rule.get("description") or "", 240)
        rule_meta = {
            "wazuh_rule_id": rule.get("id"),
            "wazuh_level": rule.get("level"),
            "wazuh_description": description,
        }
        src_ip = _safe_ip(data.get("srcip"))
        src_user = data.get("srcuser")

        parsed: list[ParsedEvent] = []
        if full_log:
            parsed = parse_mixed_lines(full_log, fallback_ts=ts)
        if parsed:
            for ev in parsed:
                ev.source = "wazuh"
                ev.host = ev.host or host
                ev.source_ip = ev.source_ip or src_ip
                if not ev.username and src_user:
                    ev.username = clean_text(src_user, 80)
                if ev.ts is None and ts is not None:
                    ev.ts = ts
                ev.meta = {**(ev.meta or {}), **rule_meta}
                events.append(ev)
            continue

        lower = f"{description} {full_log}".lower()
        if any(k in lower for k in ("authentication failure", "failed password", "login failed", "brute force", "invalid user")):
            event_type = "failed_login"
        elif any(k in lower for k in ("accepted password", "successful login", "authentication success")):
            event_type = "successful_login"
        elif any(k in lower for k in ("command", "process created", "powershell")):
            event_type = "command_execution"
        else:
            event_type = "alert"
        meta = {**rule_meta}
        if event_type == "command_execution":
            meta["command"] = full_log[:1000]
        elif full_log:
            meta["detail"] = full_log[:800]
        events.append(
            ParsedEvent(
                ts=ts, source="wazuh", event_type=event_type,
                raw=full_log or clean_text(json.dumps(alert, ensure_ascii=False, default=str), 2000),
                source_ip=src_ip,
                username=clean_text(src_user, 80) if src_user else None,
                host=host, meta=meta,
            )
        )
    return events


# --------------------------------------------------------------------------- mixed syslog / line streams
def parse_mixed_lines(text: str, fallback_ts: Optional[datetime] = None) -> list[ParsedEvent]:
    """Parse a stream where lines may come from different sources (SSH, web, JSON)."""
    events: list[ParsedEvent] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict):
                events.extend(parse_json_items([obj]))
                continue
        parsed = parse_ssh(stripped)
        if parsed:
            events.extend(parsed)
            continue
        parsed = parse_web(stripped)
        if parsed:
            events.extend(parsed)
            continue
    if fallback_ts is not None:
        for ev in events:
            if ev.ts is None:
                ev.ts = fallback_ts
    return events


# --------------------------------------------------------------------------- format detection
def _looks_like_json(text: str) -> bool:
    stripped = text.lstrip()
    return stripped.startswith("{") or stripped.startswith("[")


def detect_format(filename: str, text: str, forced: Optional[str] = None) -> str:
    if forced:
        forced = forced.lower()
        aliases = {"auth": "ssh", "sshd": "ssh", "apache": "web", "nginx": "web", "access": "web",
                   "bash": "bash", "json": "json"}
        return aliases.get(forced, forced)
    name = (filename or "").lower()
    sample = "\n".join(text.splitlines()[:25])
    if "sshd[" in sample or "Failed password for" in sample or "Accepted password for" in sample:
        return "ssh"
    if re.search(r'"[A-Z]+\s+\S+\s+HTTP/[\d.]+"', sample):
        return "web"
    if "bash" in name or name.endswith(".bash_history") or "history" in name:
        return "bash"
    if _looks_like_json(sample):
        return "json"
    if name.endswith((".log", ".json")) and _looks_like_json(sample):
        return "json"
    return "unknown"


def parse_content(
    filename: str,
    text: str,
    *,
    forced_format: Optional[str] = None,
    fallback_ts: Optional[datetime] = None,
) -> tuple[str, list[ParsedEvent]]:
    fmt = detect_format(filename, text, forced_format)
    if fmt == "ssh":
        return fmt, parse_ssh(text)
    if fmt == "web":
        return fmt, parse_web(text)
    if fmt == "bash":
        return fmt, parse_bash(text, fallback_ts=fallback_ts)
    if fmt == "json":
        return fmt, parse_json_text(text)
    # Last resort: try structured formats before giving up. Bash is deliberately
    # NOT a fallback because any free text would otherwise look like shell history.
    for candidate in ("json", "ssh", "web"):
        if candidate == "json":
            events = parse_json_text(text)
        elif candidate == "ssh":
            events = parse_ssh(text)
        else:
            events = parse_web(text)
        if events:
            return candidate, events
    return "unknown", []


def summarize_events(events: list[ParsedEvent]) -> dict[str, int]:
    return Counter(e.event_type for e in events)
