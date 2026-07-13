# CIS Critical Security Controls (Benchmarks)

## Control 1: Inventory and Control of Enterprise Assets
**Description:** Actively manage (inventory, track, and correct) all enterprise assets connected to the infrastructure physically, virtually, remotely, and those within cloud environments, to accurately know the totality of assets that need to be monitored and protected.
**Recommendation:** Implement an automated asset discovery tool. Ensure all authorized assets have a deployed EDR agent.

## Control 3: Data Protection
**Description:** Develop processes and technical controls to identify, classify, securely handle, retain, and dispose of data.
**Recommendation:** Enforce Full Disk Encryption (FDE) on all endpoints. Implement Data Loss Prevention (DLP) tools to monitor sensitive data egress.

## Control 8: Audit Log Management
**Description:** Collect, alert, review, and retain audit logs of events that could help detect, understand, or recover from an attack.
**Recommendation:** Ensure all endpoints, firewalls, and cloud services forward logs to a centralized SIEM. Retain logs for a minimum of 90 days hot, and 1 year cold.

## Control 9: Email and Web Browser Protections
**Description:** Improve protections and detections of threats from email and web vectors, as these are opportunities for attackers to manipulate human behavior through direct engagement.
**Recommendation:** Deploy DMARC, SPF, and DKIM. Use a Secure Web Gateway (SWG) to block known malicious domains and enforce URL filtering.
