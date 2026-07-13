from typing import Dict, Any
from src.schema import State, LogEntry

import logging
logger = logging.getLogger(__name__)


def ingest_node(state: State) -> Dict[str, Any]:
    """Parses, validates, and normalizes the input security logs."""
    raw_logs = state.get("raw_logs", [])
    clean_logs = []
    
    for log in raw_logs:
        # Unwrap if the user accidentally nested it inside a 'logs' key
        if "logs" in log and isinstance(log["logs"], list):
            for sub_log in log["logs"]:
                try:
                    core_fields = {"timestamp", "ip", "event"}
                    kwargs = {k: v for k, v in sub_log.items() if k not in core_fields}
                    entry = {
                        "timestamp": sub_log.get("timestamp", ""),
                        "ip": sub_log.get("ip", ""),
                        "event": sub_log.get("event", ""),
                        "kwargs": kwargs
                    }
                    clean_logs.append(entry)
                except Exception as e:
                    logger.info(f"Failed to parse log entry: {sub_log}. Error: {e}")
            continue

        try:
            # Basic validation
            core_fields = {"timestamp", "ip", "event"}
            kwargs = {k: v for k, v in log.items() if k not in core_fields}
            entry = {
                "timestamp": log.get("timestamp", ""),
                "ip": log.get("ip", ""),
                "event": log.get("event", ""),
                "kwargs": kwargs
            }
            clean_logs.append(entry)
        except Exception as e:
            # In a real system, we might log the error and continue or send to dead-letter queue
            logger.info(f"Failed to parse log entry: {log}. Error: {e}")
            
    return {"clean_logs": clean_logs}
