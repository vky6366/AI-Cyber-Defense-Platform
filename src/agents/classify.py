from typing import Dict, Any
import re
from src.schema import State

import logging
logger = logging.getLogger(__name__)


def classify_node(state: State) -> Dict[str, Any]:
    """Evaluates the threats and assigns a severity using weighted risk scoring."""
    threats = state.get("enriched_threats") or state.get("threats", [])
    
    if not threats:
        return {"severity": "Low", "risk_score": 0}
        
    history = state.get("historical_incidents", [])
    clean_logs = state.get("clean_logs", [])
    
    max_risk_score = 0
    
    # Analyze raw timeline context for dynamic severity
    failed_logins = [log for log in clean_logs if log.get('event') == "failed_login"]
    success_logins = [log for log in clean_logs if log.get('event') == "successful_login"]
    commands = [log for log in clean_logs if log.get('event') == "command_execution"]
    
    privilege_escalation = any(
        cmd.get('kwargs', {}).get('cmdline', '').startswith('sudo') 
        or 'cat /etc/shadow' in cmd.get('kwargs', {}).get('cmdline', '')
        for cmd in commands
    )
    
    # Dynamic Severity Heuristic
    if privilege_escalation:
        severity = "Critical"
        max_risk_score = 100
    elif len(failed_logins) > 0 and len(success_logins) > 0:
        # Successful login after brute force
        severity = "High"
        max_risk_score = 85
    elif len(failed_logins) >= 50:
        severity = "Medium"
        max_risk_score = 60
    elif len(failed_logins) > 0:
        severity = "Low"
        max_risk_score = 30
    else:
        # Fallback for other threats
        severity = "Medium"
        max_risk_score = 50

    for t in threats:
        # IP Reputation bump
        abuse_score = t.get("abuse_confidence_score", 0) or 0
        if abuse_score > 90 or t.get("ip_reputation", "") == "malicious":
            max_risk_score = min(max_risk_score + 20, 100)
            
        # Previous Incidents bump
        if "MEMORY: This IP has appeared" in t.get("details", ""):
            max_risk_score = min(max_risk_score + 10, 100)
            
    # Re-evaluate severity if risk score bumped it higher
    if max_risk_score > 85 and severity not in ["Critical", "High"]:
        severity = "High"
    elif max_risk_score > 60 and severity not in ["Critical", "High", "Medium"]:
        severity = "Medium"
        
    return {"severity": severity, "risk_score": max_risk_score}
