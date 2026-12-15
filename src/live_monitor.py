
import time
from pathlib import Path
from collections import defaultdict, deque
from datetime import timedelta

from src.collector import parse_auth_log_line

LOG_FILE = Path("/var/log/auth.log")

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)


def monitor_auth_log():
    print("[+] SentinelX live monitoring started")
    print(f"[+] Monitoring: {LOG_FILE}")
    print("[+] Brute-force threshold: {THRESHOLD} failed attempts")
    print("[+] Time window: 5 minutes")
    print("[+] Press Ctrl+C to stop\n")

    attempts = defaultdict(deque)
    alerted_ips = set()

    with open(LOG_FILE, "r") as file:
        file.seek(0, 2)

        try:
            while True:
                line = file.readline()

                if not line:
                    time.sleep(0.5)
                    continue

                event = parse_auth_log_line(line)

                if not event:
                    continue

                print("\n[+] Authentication event detected")
                for key, value in event.items():
                    print(f"{key}: {value}")

                # Count only failed password events.
                if event["event"] != "failed_login":
                    continue

                ip = event["src_ip"]
                timestamp = event["timestamp"]

                # Parse the ISO timestamp.
                from datetime import datetime
                event_time = datetime.fromisoformat(timestamp)

                ip_attempts = attempts[ip]
                ip_attempts.append(event_time)

                # Remove attempts older than five minutes.
                while (
                    ip_attempts
                    and event_time - ip_attempts[0] > TIME_WINDOW
                ):
                    ip_attempts.popleft()

                if len(ip_attempts) >= THRESHOLD and ip not in alerted_ips:
                    print("\n" + "=" * 45)
                    print("[!] HIGH SEVERITY SECURITY ALERT")
                    print("Type: BRUTE_FORCE")
                    print(f"Source IP: {ip}")
                    print(f"Failed attempts: {len(ip_attempts)}")
                    print("Time window: 5 minutes")
                    print("=" * 45)

                    alerted_ips.add(ip)

        except KeyboardInterrupt:
            print("\n[+] SentinelX monitoring stopped")


if __name__ == "__main__":
    monitor_auth_log()
