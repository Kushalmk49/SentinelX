
import csv

from src.detection.suspicious_login import detect_suspicious_logins


def create_log_file(tmp_path, events):
    log_file = tmp_path / "auth_events.csv"

    with open(log_file, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            "timestamp", "event", "username", "src_ip"
        ])
        writer.writerows(events)

    return log_file


def test_detects_multiple_usernames_from_one_ip(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "failed_login", "admin", "203.0.113.10"],
        ["2026-12-15 10:01:00", "failed_login", "root", "203.0.113.10"],
        ["2026-12-15 10:02:00", "failed_login", "guest", "203.0.113.10"],
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_suspicious_logins(log_file)

    multiple_user_alerts = [
        alert for alert in alerts
        if alert["type"] == "MULTIPLE_USERNAME_ATTEMPTS"
    ]

    assert len(multiple_user_alerts) == 1
    assert multiple_user_alerts[0]["unique_usernames"] == 3
    assert multiple_user_alerts[0]["severity"] == "HIGH"


def test_two_usernames_do_not_trigger_multiple_username_alert(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "failed_login", "user1", "203.0.113.10"],
        ["2026-12-15 10:01:00", "failed_login", "user2", "203.0.113.10"],
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_suspicious_logins(log_file)

    multiple_user_alerts = [
        alert for alert in alerts
        if alert["type"] == "MULTIPLE_USERNAME_ATTEMPTS"
    ]

    assert len(multiple_user_alerts) == 0


def test_detects_privileged_account_targeting(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "failed_login", "root", "203.0.113.10"],
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_suspicious_logins(log_file)

    assert any(
        alert["type"] == "PRIVILEGED_ACCOUNT_TARGETING"
        and alert["target_username"] == "root"
        and alert["severity"] == "MEDIUM"
        for alert in alerts
    )


def test_successful_login_does_not_trigger_alert(tmp_path):
    events = [
        ["2026-12-15 10:00:00", "successful_login", "admin", "203.0.113.10"],
        ["2026-12-15 10:01:00", "successful_login", "root", "203.0.113.10"],
        ["2026-12-15 10:02:00", "successful_login", "guest", "203.0.113.10"],
    ]

    log_file = create_log_file(tmp_path, events)
    alerts = detect_suspicious_logins(log_file)

    assert alerts == []

