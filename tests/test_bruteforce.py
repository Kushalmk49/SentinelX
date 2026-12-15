
import csv
from pathlib import Path

from src.detection.bruteforce import detect_brute_force


def create_log_file(tmp_path, events):
    """Create a temporary authentication log CSV."""
    log_file = tmp_path / "auth_events.csv"

    with open(log_file, "w", newline="") as file:
        writer = csv.writer(file)

        writer.writerow([
            "timestamp", "event", "username", "src_ip"
        ])

        writer.writerows(events)

    return log_file


def test_detects_brute_force(tmp_path):
    events = [
        [f"2026-12-15 10:0{i}:00", "failed_login",
         "admin", "203.0.113.10"]
        for i in range(5)
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_brute_force(log_file)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "BRUTE_FORCE"
    assert alerts[0]["source_ip"] == "203.0.113.10"
    assert alerts[0]["severity"] == "HIGH"


def test_two_failed_attempts_no_alert(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "failed_login",
         "admin", "203.0.113.10"],
        ["2026-12-15 10:01:00", "failed_login",
         "admin", "203.0.113.10"]
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_brute_force(log_file)

    assert len(alerts) == 0


def test_successful_login_not_counted(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "successful_login",
         "admin", "203.0.113.10"]
        for _ in range(5)
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_brute_force(log_file)

    assert len(alerts) == 0


def test_attempts_outside_time_window_no_alert(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "failed_login",
         "admin", "203.0.113.10"],
        ["2026-12-15 10:01:00", "failed_login",
         "admin", "203.0.113.10"],
        ["2026-12-15 10:02:00", "failed_login",
         "admin", "203.0.113.10"],
        ["2026-12-15 10:03:00", "failed_login",
         "admin", "203.0.113.10"],
        ["2026-12-15 10:06:00", "failed_login",
         "admin", "203.0.113.10"]
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_brute_force(log_file)

    assert len(alerts) == 0
