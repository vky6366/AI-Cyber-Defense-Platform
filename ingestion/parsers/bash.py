import os
from datetime import datetime
from typing import Iterator
from ingestion.models import SecurityEvent

class BashParser:
    def __init__(self):
        pass

    def parse(self, filepath: str) -> Iterator[SecurityEvent]:
        # Bash history without timestamps just yields commands.
        # We assign the file's modification time as a fallback timestamp.
        mod_time = datetime.fromtimestamp(os.path.getmtime(filepath))
        
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                    
                yield SecurityEvent(
                    timestamp=mod_time,
                    event_type="command_execution",
                    severity="high" if "sudo " in line or "wget " in line or "curl " in line else "low",
                    raw_log=line,
                    metadata={"command": line}
                )
