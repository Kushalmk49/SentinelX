
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

LOG_FILE = Path("data/logs/auth_events.csv")

TIME_WINDOW = timedelta(minutes=5)
USERNAME_THRESHOLD = 3

PRIVILEGED_USERS = {"root", "admin"}


def detect_suspicious_logins(log_file=LOG_FILE):
    attempts = defaultdict(deque)
    alerts = []

    alerted_ips = set()
    alerted_privileged = set()

    with open(log_file, "r", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row["event"] != "failed_login":
                continue

            timestamp = datetime.strptime(
                row["timestamp"], "%Y-%m-%d %H:%M:%S"
            )

            ip = row["src_ip"]
            username = row["username"]

            ip_attempts = attempts[ip]
            ip_attempts.append((timestamp, username))

            while (
                ip_attempts
                and timestamp - ip_attempts[0][0] > TIME_WINDOW
            ):
                ip_attempts.popleft()

            unique_usernames = {
                attempt[1] for attempt in ip_attempts
            }

            # Rule 1: Multiple usernames from one IP
            if (
                len(unique_usernames) >= USERNAME_THRESHOLD
                and ip not in alerted_ips
            ):
                alerts.append({
                    "type": "MULTIPLE_USERNAME_ATTEMPTS",
                    "source_ip": ip,
                    "unique_usernames": len(unique_usernames),
                    "severity": "HIGH",
                    "timestamp": row["timestamp"]
                })

                alerted_ips.add(ip)

            # Rule 2: Privileged account targeting
            alert_key = (ip, username)

            if (
                username.lower() in PRIVILEGED_USERS
                and alert_key not in alerted_privileged
            ):
                alerts.append({
                    "type": "PRIVILEGED_ACCOUNT_TARGETING",
                    "source_ip": ip,
                    "target_username": username,
                    "severity": "MEDIUM",
                    "timestamp": row["timestamp"]
                })

                alerted_privileged.add(alert_key)

    return alerts


if __name__ == "__main__":
    detected_alerts = detect_suspicious_logins()

    if detected_alerts:
        for alert in detected_alerts:
            print("\n[!] SUSPICIOUS LOGIN ALERT")

            for key, value in alert.items():
                print(f"{key}: {value}")
    else:
        print("[+] No suspicious login activity detected.")
