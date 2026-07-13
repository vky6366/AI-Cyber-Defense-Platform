# MITRE ATT&CK Critical Techniques Guide

## T1110: Brute Force
**Tactic:** Credential Access
**Description:** Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. This can include password guessing, credential stuffing, or password spraying.
**Detection:** Monitor authentication logs for high volumes of failed login attempts from a single IP or targeted against a single user account.
**Response:** 
- Immediately block the offending IP address.
- Force a password reset for the targeted account if any successful logins followed the brute force attempts.
- Enable Multi-Factor Authentication (MFA).

## T1059: Command and Scripting Interpreter
**Tactic:** Execution
**Description:** Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. These interfaces and languages provide ways of interacting with computer systems and are a common feature across many different platforms.
**Detection:** Monitor command-line arguments for suspicious activity, such as encoded PowerShell commands (e.g., `-enc`), downloading arbitrary payloads via `curl` or `wget`, or spawning interactive shells (`/bin/bash -i`).
**Response:**
- Isolate the affected endpoint from the network.
- Terminate the suspicious process tree.
- Review recent file downloads and scheduled tasks for persistence mechanisms.

## T1190: Exploit Public-Facing Application
**Tactic:** Initial Access
**Description:** Adversaries may attempt to take advantage of a weakness in an Internet-facing computer or program using software, data, or commands in order to cause unintended or unanticipated behavior.
**Detection:** Monitor web application firewalls (WAF) and web server access logs for anomalous requests, known exploit signatures, or excessive 4xx/5xx HTTP errors.
**Response:**
- Identify the targeted software and immediately patch or mitigate the CVE.
- Review server logs to determine if the exploitation was successful (e.g., subsequent command execution or file drops).
