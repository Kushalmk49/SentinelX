
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

LOG_FILE = Path("data/logs/auth_events.csv")
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)


def detect_brute_force(log_file=LOG_FILE):
    attempts = defaultdict(deque)
    alerts = []

    with open(log_file, "r", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row["event"] != "failed_login":
                continue

            timestamp = datetime.strptime(
                row["timestamp"], "%Y-%m-%d %H:%M:%S"
            )

            ip = row["src_ip"]
            ip_attempts = attempts[ip]
            ip_attempts.append(timestamp)

            while (
                ip_attempts
                and timestamp - ip_attempts[0] > TIME_WINDOW
            ):
                ip_attempts.popleft()

            if len(ip_attempts) >= THRESHOLD:
                alert = {
                    "type": "BRUTE_FORCE",
                    "source_ip": ip,
                    "attempts": len(ip_attempts),
                    "timestamp": row["timestamp"],
                    "severity": "HIGH"
                }

                alerts.append(alert)
                ip_attempts.clear()

    return alerts


if __name__ == "__main__":
    detected_alerts = detect_brute_force()

    if detected_alerts:
        for alert in detected_alerts:
            print("\n[!] SECURITY ALERT")
            for key, value in alert.items():
                print(f"{key}: {value}")
    else:
        print("[+] No brute-force activity detected.")
