import re
from datetime import datetime
from typing import Iterator
from ingestion.models import SecurityEvent

class SSHParser:
    def __init__(self):
        # Example: Jul 09 13:02:38 testserver sshd[4157]: Failed password for invalid user testserver from 192.168.126.128 port 47322 ssh2
        # Example: Jul 09 13:03:43 testserver sshd[4164]: Accepted password for test from 192.168.126.128 port 51658 ssh2
        self.log_pattern = re.compile(
            r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<hostname>\S+)\s+sshd\[\d+\]:\s+(?P<message>.*)$'
        )
        self.failed_pattern = re.compile(r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)')
        self.success_pattern = re.compile(r'Accepted password for (?P<user>\S+) from (?P<ip>\S+)')

    def parse(self, filepath: str, current_year: int = 2026) -> Iterator[SecurityEvent]:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                    
                match = self.log_pattern.match(line)
                if not match:
                    continue
                    
                timestamp_str = match.group('timestamp')
                hostname = match.group('hostname')
                message = match.group('message')
                
                # Parse timestamp (auth.log doesn't have year, so we inject it)
                dt = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
                
                failed_match = self.failed_pattern.search(message)
                success_match = self.success_pattern.search(message)
                
                if failed_match:
                    yield SecurityEvent(
                        timestamp=dt,
                        event_type="failed_login",
                        severity="high",
                        raw_log=line,
                        source_ip=failed_match.group('ip'),
                        username=failed_match.group('user'),
                        hostname=hostname
                    )
                elif success_match:
                    yield SecurityEvent(
                        timestamp=dt,
                        event_type="successful_login",
                        severity="info",
                        raw_log=line,
                        source_ip=success_match.group('ip'),
                        username=success_match.group('user'),
                        hostname=hostname
                    )
