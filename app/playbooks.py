"""Curated response playbooks keyed by MITRE ATT&CK technique.

These are deterministic, analyst-reviewed recommendations. The optional LLM
layer may add to them but never replaces them.
"""
from __future__ import annotations

PLAYBOOKS: dict[str, list[str]] = {
    "T1110.001": [
        "Block the source IP at the perimeter firewall / security group for 24 hours.",
        "Rate-limit SSH (fail2ban or cloud firewall) and disable password authentication in favour of keys.",
        "Confirm no account was accessed from the source IP; rotate credentials for targeted usernames.",
    ],
    "T1078": [
        "Treat the compromised account as active intrusion: force logout and reset credentials immediately.",
        "Review all commands and sessions from the account after the successful login.",
        "Require MFA for SSH access (e.g. hardware keys or SSO bastion) and restrict source IP ranges.",
    ],
    "T1595.002": [
        "Block or throttle the scanning source IP at the WAF / edge.",
        "Confirm no sensitive paths returned HTTP 200; remove exposed .git, .env, backups and admin panels from public access.",
        "Enable WAF managed rules and alerting on 4xx spikes.",
    ],
    "T1552.001": [
        "Verify whether the targeted file was actually served (check response codes and sizes).",
        "Rotate any secrets that may have been exposed (API keys, DB credentials, .env contents).",
        "Remove sensitive files and version-control metadata from the web root.",
    ],
    "T1190": [
        "Inspect the full request and response for the exploitation attempt; block the source IP.",
        "Patch or virtual-patch the targeted application/component; review recent CVEs for it.",
        "Search logs for follow-on command execution or outbound connections from the host.",
    ],
    "T1059.004": [
        "Isolate the host from the network pending investigation.",
        "Collect and preserve the shell history, running processes and network connections.",
        "Identify the initial access vector and rotate credentials used on the host.",
    ],
    "T1105": [
        "Block outbound access to the download URL/domain at the proxy or firewall.",
        "Quarantine any downloaded files and check whether they were executed.",
        "Review proxy/DNS logs for other hosts reaching the same indicator.",
    ],
    "T1003": [
        "Isolate the host and assume credential exposure; rotate all privileged credentials.",
        "Preserve memory/disk evidence before remediation.",
        "Restrict access to credential stores and audit privileged command usage.",
    ],
    "T1548.003": [
        "Review sudoers configuration and recent privilege changes on the host.",
        "Confirm whether the user gained root; review all commands executed after the attempt.",
        "Apply least-privilege and patch the local privilege-escalation vector.",
    ],
    "T1053.003": [
        "Inspect and remove unauthorised cron entries, systemd units or SSH keys.",
        "Check whether the persistence mechanism executed and what it launched.",
        "Rotate credentials and keys that could have been persisted.",
    ],
}

DEFAULT_ACTIONS = [
    "Review the evidence timeline and confirm the detection with the asset owner.",
    "Contain the source IP or affected host if the activity is confirmed malicious.",
    "Preserve relevant logs before rotating or rebuilding affected systems.",
]


def actions_for_techniques(techniques: list[str]) -> list[str]:
    actions: list[str] = []
    for technique in techniques:
        for action in PLAYBOOKS.get(technique, []):
            if action not in actions:
                actions.append(action)
    for action in DEFAULT_ACTIONS:
        if len(actions) >= 8:
            break
        if action not in actions:
            actions.append(action)
    return actions[:10]
