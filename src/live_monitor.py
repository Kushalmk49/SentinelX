
import time
from pathlib import Path

from src.collector import parse_auth_log_line
from src.detection.live_bruteforce import LiveBruteForceDetector

LOG_FILE = Path("/var/log/auth.log")


def monitor_auth_log():
    detector = LiveBruteForceDetector(
        threshold=5,
        window_minutes=5,
        cooldown_minutes=5
    )

    print("[+] SentinelX live monitoring started")
    print(f"[+] Monitoring: {LOG_FILE}")
    print("[+] Brute-force threshold: 5 failed attempts")
    print("[+] Detection window: 5 minutes")
    print("[+] Alert cooldown: 5 minutes")
    print("[+] Press Ctrl+C to stop\n")

    try:
        with open(LOG_FILE, "r") as file:
            file.seek(0, 2)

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

                alert = detector.process_event(event)

                if alert:
                    print("\n" + "=" * 45)
                    print("[!] HIGH SEVERITY SECURITY ALERT")

                    for key, value in alert.items():
                        print(f"{key}: {value}")

                    print("=" * 45)

    except PermissionError:
        print("[!] Permission denied. Run with sudo.")
    except FileNotFoundError:
        print(f"[!] Authentication log not found: {LOG_FILE}")
    except KeyboardInterrupt:
        print("\n[+] SentinelX monitoring stopped")


if __name__ == "__main__":
    monitor_auth_log()
