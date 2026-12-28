"""Log parsers. Every parser emits ParsedEvent objects with a single schema so that
detection rules and the report engine never depend on log format specifics."""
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
    if re.fullmatch(r"[0-9a-fA-F:.]+", text) and ("." in text or ":" in text):
        return text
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
                    ts=ts,
                    source="ssh",
                    event_type="successful_login",
                    raw=line[:2000],
                    source_ip=_safe_ip(accepted.group("ip")),
                    username=clean_text(accepted.group("user"), 80),
                    host=host,
                    meta={"method": accepted.group("method")},
                )
            )
            continue

        failed = _SSH_FAILED.search(msg)
        if failed:
            events.append(
                ParsedEvent(
                    ts=ts,
                    source="ssh",
                    event_type="failed_login",
                    raw=line[:2000],
                    source_ip=_safe_ip(failed.group("ip")),
                    username=clean_text(failed.group("user"), 80),
                    host=host,
                    meta={},
                )
            )
            continue

        invalid = _SSH_INVALID.search(msg)
        if invalid:
            events.append(
                ParsedEvent(
                    ts=ts,
                    source="ssh",
                    event_type="invalid_user",
                    raw=line[:2000],
                    source_ip=_safe_ip(invalid.group("ip")),
                    username=clean_text(invalid.group("user"), 80),
                    host=host,
                    meta={},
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
                ts=ts,
                source="web",
                event_type="http_request",
                raw=line[:2000],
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
                ts=pending_ts or fallback_ts,
                source="bash",
                event_type="command_execution",
                raw=clean_text(line, 2000),
                meta={"command": command},
            )
        )
        pending_ts = None
    return events


# --------------------------------------------------------------------------- Generic JSON
_EVENT_ALIASES = {
    "failed_login": "failed_login",
    "login_failed": "failed_login",
    "auth_failure": "failed_login",
    "failed_password": "failed_login",
    "successful_login": "successful_login",
    "login_success": "successful_login",
    "login_succeeded": "successful_login",
    "accepted": "successful_login",
    "command_execution": "command_execution",
    "process_started": "command_execution",
    "exec": "command_execution",
    "command": "command_execution",
    "http_request": "http_request",
    "web_request": "http_request",
    "access": "http_request",
}


def _first(item: dict, keys: Iterable[str]) -> Any:
    for key in keys:
        if key in item and item[key] not in (None, ""):
            return item[key]
    return None


def _normalize_event_type(raw_type: Any) -> str:
    slug = re.sub(r"[\s\-]+", "_", str(raw_type or "unknown").strip().lower())
    return _EVENT_ALIASES.get(slug, slug or "unknown")


def parse_json_items(items: list[dict], source: str = "json") -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        meta: dict[str, Any] = {}
        ts = parse_iso(_first(item, ("timestamp", "ts", "time", "@timestamp", "datetime")))
        ip = _safe_ip(_first(item, ("source_ip", "ip", "src_ip", "client_ip", "remote_addr", "src")))
        user = _first(item, ("username", "user", "account", "principal"))
        host = _first(item, ("host", "hostname", "computer", "host_name"))
        event_type = _normalize_event_type(_first(item, ("event_type", "event", "type", "action", "eventname")))

        command = _first(item, ("command", "cmd", "cmdline", "command_line", "process_command"))
        if command is not None:
            meta["command"] = clean_text(command, 1000)
            if event_type == "unknown":
                event_type = "command_execution"
        path = _first(item, ("path", "url", "uri", "request_path", "http_url"))
        if path is not None:
            meta["path"] = clean_text(path, 600)
            if event_type == "unknown":
                event_type = "http_request"
        status = _first(item, ("status", "status_code", "http_status"))
        if status is not None:
            try:
                meta["status"] = int(status)
            except (TypeError, ValueError):
                pass
        method = _first(item, ("method", "http_method"))
        if method is not None:
            meta["method"] = clean_text(method, 16)
        # Preserve any remaining scalar fields for analysts without letting payloads grow unbounded.
        for key, value in item.items():
            if key in meta or key in {"raw", "raw_log"}:
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                if len(meta) < 20:
                    meta[key] = value if value is None or isinstance(value, (int, float, bool)) else clean_text(value, 240)

        events.append(
            ParsedEvent(
                ts=ts,
                source=source,
                event_type=event_type,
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
