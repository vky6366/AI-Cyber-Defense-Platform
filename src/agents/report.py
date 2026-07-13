from typing import Dict, Any
from src.schema import State
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate

import logging
logger = logging.getLogger(__name__)


def report_node(state: State) -> Dict[str, Any]:
    """Compiles the threats and severity into a professional Markdown Incident Report."""
    logger.info("--- Completed Node: report ---")
    threats = state.get("enriched_threats") or state.get("threats", [])
    severity = state.get("severity", "Unknown")
    
    if not threats:
        return {"report_markdown": "No threats detected. System operating normally."}
        
    clean_logs = state.get("clean_logs", [])
    logs_str = "\n".join([f"{log['timestamp']} | {log['event']} | {log.get('kwargs', {})}" for log in clean_logs])
        
    prompt = ChatPromptTemplate.from_messages([
        ("system", """You are an elite Incident Response Report Agent. Generate a highly structured, commercial-grade Markdown incident report.
        
CRITICAL REQUIREMENTS:
1. Format the report by MITRE Attack Phases (Initial Access, Credential Access, Discovery, Privilege Escalation, Collection, Exfiltration).
2. Note on MITRE mappings: 
   - Initial Access should be T1110 (Brute Force) because brute force is used to gain entry.
   - Credential Access should be T1078 (Valid Accounts) because a valid account was obtained.
   - Discovery for web requests (e.g. GET /.git/HEAD) should be "Potential reconnaissance of exposed web resources through HTTP enumeration", NOT T1083 File Discovery.
3. Generate a chronological timeline of the attack mapping exact timestamps to actions across all log sources merged chronologically (SSH, Apache, Bash).
4. Include a deep, rich Threat Intelligence section (IP Reputation, AbuseIPDB, Country, ASN, WHOIS, Previous incidents, Related CVEs).
5. EXACTLY AT THE VERY BEGINNING OF THE REPORT, create an "Attack Narrative" section. Reconstruct the attack visually focusing purely on INTENT (no timestamps), using elegant ASCII arrows (│\n▼) to show the progression. For example:
```
Reconnaissance
      │
      ▼
Brute Force
      │
      ▼
Successful Login
      │
      ▼
HTTP Enumeration
      │
      ▼
High Severity Incident
```
6. Do not infer exfiltration without concrete evidence. Distinguish between 'observed', 'inferred', and 'confirmed'. If no exfiltration is confirmed, explicitly state 'Evidence: No confirmed exfiltration observed. Assessment: Potential post-compromise activity. Confidence: Low'.
7. Format the confidence score with its reasons from the Enriched Threats section (e.g. `Confidence: 0.94\nReasons:\n✓ 10 failed logins\n✓ successful authentication`).

"""),
        ("user", "Severity: {severity}\n\nEnriched Threats:\n{threats}\n\nRaw Event Timeline:\n{logs}")
    ])
    
    threats_str_list = []
    for t in threats:
        # t is now a dict
        threat = t.get("threat", "Unknown Threat")
        confidence = t.get("confidence", 0.0)
        reasons = t.get("reasons", [])
        details = t.get("details", "")
        t_str = f"- {threat} (Confidence: {confidence}): {details}"
        if reasons:
            t_str += "\n  Reasons for Confidence Score:\n" + "\n".join([f"  ✓ {r}" for r in reasons])
        
        mitre_tactic = t.get("mitre_tactic")
        if mitre_tactic:
            t_str += f"\n  - MITRE Tactic: {mitre_tactic} ({t.get('mitre_technique_id', '')})"
            
        ip_rep = t.get("ip_reputation")
        if ip_rep:
            abuse_score = t.get("abuse_confidence_score", 0)
            country = t.get("country", "Unknown")
            t_str += f"\n  - Threat Intel: {ip_rep.capitalize()} (AbuseIPDB: {abuse_score}/100, Country: {country})"
            
        playbook = t.get("playbook_recommendation")
        if playbook:
            t_str += f"\n  - Playbook: {playbook}"
            
        cve = t.get("cve")
        if cve:
            t_str += f"\n  - CVE: {cve}"
            
        threats_str_list.append(t_str)
        
    threats_str = "\n".join(threats_str_list)

    import os
    if not os.getenv("OPENAI_API_KEY"):
        logger.info("OPENAI_API_KEY not found. Using fallback heuristic for reporting.")
        report = f"""# Incident Report

**Severity:** {severity}

## Threats Detected (Enriched):
{threats_str}

## Recommended Actions:
- Review the matched playbooks and MITRE techniques above.
- Block any malicious IP addresses immediately.

*Note: Report generated via fallback due to LLM error or missing API key.*"""
        return {"report_markdown": report}

    llm = ChatOpenAI(model="gpt-4o-mini", temperature=0.2)
    chain = prompt | llm

    try:
        result = chain.invoke({"severity": severity, "threats": threats_str, "logs": logs_str})
        report = result.content
    except Exception as e:
        logger.info(f"Error during report generation (using fallback heuristic): {e}")
        # Fallback
        report = f"""# Incident Report

**Severity:** {severity}

## Threats Detected:
{threats_str}

## Recommended Actions:
- Review the matched playbooks and MITRE techniques above.
- Block any malicious IP addresses immediately.

*Note: Report generated via fallback due to LLM error or missing API key.*"""
        
    return {"report_markdown": report}
