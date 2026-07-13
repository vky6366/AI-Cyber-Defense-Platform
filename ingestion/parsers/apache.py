import re
from datetime import datetime
from typing import Iterator
from ingestion.models import SecurityEvent

class ApacheParser:
    def __init__(self):
        # Example: 192.168.127.132 - - [09/Jul/2026:13:21:45 +0000] "GET / HTTP/1.1" 200 3460 "-" "Mozilla..."
        self.log_pattern = re.compile(
            r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
            r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+(?P<status>\d+)\s+(?P<bytes>\S+)'
        )

    def parse(self, filepath: str) -> Iterator[SecurityEvent]:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                    
                match = self.log_pattern.search(line)
                if not match:
                    continue
                    
                ip = match.group('ip')
                timestamp_str = match.group('timestamp')
                path = match.group('path')
                status = match.group('status')
                
                # Parse timestamp: 09/Jul/2026:13:21:45 +0000
                dt = datetime.strptime(timestamp_str.split(' ')[0], "%d/%b/%Y:%H:%M:%S")
                
                # Assign severity (e.g., 404s might be recon, 200 is normal)
                severity = "low"
                if status == "404":
                    severity = "medium"
                    
                yield SecurityEvent(
                    timestamp=dt,
                    event_type="apache_request",
                    severity=severity,
                    raw_log=line,
                    source_ip=ip,
                    metadata={"path": path, "status_code": status}
                )
