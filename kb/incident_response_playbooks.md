# Incident Response Playbooks

## Playbook: Ransomware / Data Extortion
**Trigger:** Detection of mass file modifications, unexpected encryption routines, or known ransomware execution markers (e.g., vssadmin delete shadows).
**Immediate Actions:**
1. **Isolate:** Immediately disconnect the affected endpoints or network segments from the rest of the corporate network and the internet. Do not power off the machines; hibernate them if RAM capture is required.
2. **Contain:** Revoke all active user sessions for the affected identities. Disable potentially compromised VPN or RDP access points.
3. **Investigate:** Identify the patient zero. Review email gateways for phishing payloads and perimeter firewalls for exploited edge services.
4. **Eradicate:** Deploy EDR blocking rules for the identified ransomware hashes. Rebuild affected machines from known-good gold images.
5. **Recover:** Restore data from offline, immutable backups. Verify data integrity before bringing systems back online.

## Playbook: Insider Threat Data Exfiltration
**Trigger:** Detection of abnormal outbound data transfers, sudden archiving of sensitive directories, or unauthorized access to critical databases by an internal user.
**Immediate Actions:**
1. **Monitor:** If the exfiltration is ongoing but low-risk, monitor to determine the scope. If high-risk (e.g., PII/PHI or IP), proceed to containment.
2. **Contain:** Revoke the user's access to external storage (e.g., USB, Cloud Drives). Block the destination IP/domain at the egress firewall.
3. **Investigate:** Audit the user's recent file access history and email communications. Coordinate with HR and Legal departments.
4. **Eradicate:** Wipe any unauthorized archiving tools or scripts used by the insider.

## Playbook: Compromised Credentials / Account Takeover
**Trigger:** Impossible travel alerts, logins from known malicious IP addresses, or successful brute-force campaigns.
**Immediate Actions:**
1. **Contain:** Force an immediate password reset for the compromised account. Terminate all active sessions (e.g., clear cookies, revoke OAuth tokens).
2. **Investigate:** Review audit logs to determine what the attacker accessed during the compromised session. Check for newly created inbox rules (e.g., forwarding emails to external addresses) or newly created admin accounts.
3. **Recover:** Revert any malicious changes made by the attacker. Enforce strict Multi-Factor Authentication (MFA) for the user.
