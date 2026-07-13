import json
import random
import os
from datetime import datetime, timedelta

def generate_logs(num_normal=10000, num_malicious=50):
    os.makedirs('data/raw_logs', exist_ok=True)
    
    start_time = datetime(2026, 7, 5, 10, 0, 0)
    
    logs = []
    
    # Generate Normal Logs
    normal_ips = [f"192.168.1.{i}" for i in range(1, 200)]
    users = [f"user_{i}" for i in range(1, 50)]
    events = ["login_success", "file_read", "api_call", "logout", "health_check"]
    
    for _ in range(num_normal):
        log_time = start_time + timedelta(seconds=random.randint(0, 86400))
        logs.append({
            "timestamp": log_time.isoformat() + "Z",
            "ip": random.choice(normal_ips),
            "user": random.choice(users),
            "event": random.choice(events),
            "bytes_transferred": random.randint(100, 5000)
        })
        
    # Generate Malicious Logs (Brute Force + Exfiltration)
    malicious_ip = "45.12.32.18"
    malicious_user = "admin"
    attack_time = start_time + timedelta(hours=12)
    
    # 40 failed logins in 2 minutes
    for i in range(40):
        logs.append({
            "timestamp": (attack_time + timedelta(seconds=i*3)).isoformat() + "Z",
            "ip": malicious_ip,
            "user": malicious_user,
            "event": "login_failed",
            "reason": "invalid_password"
        })
        
    # 1 successful login
    attack_time += timedelta(seconds=125)
    logs.append({
        "timestamp": attack_time.isoformat() + "Z",
        "ip": malicious_ip,
        "user": malicious_user,
        "event": "login_success"
    })
    
    # Commands and Data Exfiltration
    for i in range(5):
        attack_time += timedelta(seconds=10)
        logs.append({
            "timestamp": attack_time.isoformat() + "Z",
            "ip": malicious_ip,
            "user": malicious_user,
            "event": "process_creation",
            "cmdline": "whoami" if i == 0 else "ls -la /etc" if i == 1 else "tar -czf /tmp/backup.tar.gz /var/www"
        })
        
    attack_time += timedelta(seconds=20)
    logs.append({
        "timestamp": attack_time.isoformat() + "Z",
        "ip": malicious_ip,
        "user": malicious_user,
        "event": "file_download",
        "file_path": "/tmp/backup.tar.gz",
        "bytes_transferred": 500000000 # 500MB
    })
    
    # Sort chronologically
    logs.sort(key=lambda x: x["timestamp"])
    
    # Write to file
    output_file = 'data/raw_logs/synthetic_logs.json'
    with open(output_file, 'w') as f:
        for log in logs:
            f.write(json.dumps(log) + '\n')
            
    print(f"Generated {len(logs)} logs in {output_file}")

if __name__ == "__main__":
    generate_logs()
