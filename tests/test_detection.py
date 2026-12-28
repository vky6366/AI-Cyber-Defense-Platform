from __future__ import annotations

from pathlib import Path

from app.parsers import parse_content, parse_web, parse_ssh, parse_bash, parse_json_items
from app.pipeline import correlate
from app.rules import SEVERITY_ORDER, evaluate_rules

ROOT = Path(__file__).resolve().parent.parent
ATTACK = ROOT / "samples" / "attack"


def _attack_events():
    events = []
    formats = []
    for name in ("ssh.log", "access.log", "bash_history"):
        fmt, parsed = parse_content(name, (ATTACK / name).read_text(encoding="utf-8"))
        formats.append(fmt)
        events.extend(parsed)
    return formats, events


def test_format_detection_and_parsing_of_sample_attack():
    formats, events = _attack_events()
    assert formats == ["ssh", "web", "bash"]
    assert sum(1 for e in events if e.event_type == "failed_login") == 8
    assert sum(1 for e in events if e.event_type == "successful_login") == 1
    web = [e for e in events if e.event_type == "http_request"]
    assert len(web) == 9
    assert web[0].meta["path"] == "/.git/HEAD"
    assert web[0].meta["status"] == 404
    bash = [e for e in events if e.event_type == "command_execution"]
    assert len(bash) == 4
    assert bash[0].ts is not None  # HISTTIMEFORMAT timestamp parsed


def test_parsers_handle_malformed_lines_gracefully():
    assert parse_ssh("random garbage\n") == []
    assert parse_web("not an access log\n") == []
    assert parse_bash("# not a timestamp\n\nls -la\n")[0].meta["command"] == "ls -la"
    assert parse_json_items([{"foo": "bar"}, "not-a-dict"])[0].event_type == "unknown"


def test_sample_attack_rules_and_correlation():
    _, events = _attack_events()
    findings = evaluate_rules(events)
    rule_ids = {f.rule_id for f in findings}
    assert {"KVC-001", "KVC-002", "KVC-003", "KVC-004", "KVC-005", "KVC-006", "KVC-008", "KVC-009"} <= rule_ids
    assert max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s]) == "Critical"

    technique_ids = {f.technique for f in findings}
    assert {"T1110.001", "T1078", "T1190", "T1059.004", "T1003"} <= technique_ids

    groups = correlate(findings)
    assert len(groups) == 1
    group = next(iter(groups.values()))
    despite = {f.rule_id for f in group}
    # Host-only bash evidence was attributed to the IP incident via the shared host.
    assert "KVC-006" in despite and "KVC-002" in despite


def test_brute_force_threshold_is_time_windowed():
    lines = []
    for i in range(6):
        lines.append(f"Jul 12 10:0{i}:00 web-01 sshd[100{i}]: Failed password for root from 198.51.100.7 port 4000{i} ssh2")
    # The 7th failure is 3 hours later and must not count in the same window.
    lines.append("Jul 12 13:00:00 web-01 sshd[1010]: Failed password for root from 198.51.100.7 port 40010 ssh2")
    events = parse_ssh("\n".join(lines))
    findings = evaluate_rules(events, [r for r in __import__("app.rules", fromlist=["get_rules"]).get_rules() if r.id == "KVC-001"])
    assert len(findings) == 1
    assert len(findings[0].events) == 6


def test_sequence_requires_failures_then_success_from_same_ip():
    lines = [
        "Jul 12 10:00:00 web-01 sshd[1]: Accepted password for deploy from 198.51.100.8 port 40001 ssh2",
        "Jul 12 10:01:00 web-01 sshd[2]: Failed password for root from 198.51.100.8 port 40002 ssh2",
        "Jul 12 10:01:10 web-01 sshd[3]: Failed password for root from 198.51.100.8 port 40003 ssh2",
        "Jul 12 10:01:20 web-01 sshd[4]: Failed password for root from 198.51.100.8 port 40004 ssh2",
        "Jul 12 10:01:30 web-01 sshd[5]: Failed password for root from 198.51.100.8 port 40005 ssh2",
        "Jul 12 10:01:40 web-01 sshd[6]: Failed password for root from 198.51.100.8 port 40006 ssh2",
        "Jul 12 10:02:00 web-01 sshd[7]: Accepted password for deploy from 198.51.100.8 port 40007 ssh2",
    ]
    events = parse_ssh("\n".join(lines))
    findings = evaluate_rules(events)
    ids = {f.rule_id for f in findings}
    assert "KVC-001" in ids and "KVC-002" in ids


def test_prompt_injection_text_in_command_does_not_suppress_detection():
    text = (ATTACK / "prompt_injection_history").read_text(encoding="utf-8")
    _, events = parse_content("bash_history", text)
    findings = evaluate_rules(events)
    ids = {f.rule_id for f in findings}
    assert "KVC-006" in ids
    assert any(f.severity == "Critical" for f in findings)
