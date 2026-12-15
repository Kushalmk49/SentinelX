
from datetime import datetime, timedelta, timezone

from src.detection.live_bruteforce import LiveBruteForceDetector


def make_event(ip, timestamp, event_type="failed_login"):
    return {
        "event": event_type,
        "src_ip": ip,
        "timestamp": timestamp.isoformat()
    }


def test_detects_five_failed_attempts():
    detector = LiveBruteForceDetector()

    start = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)

    alert = None

    for i in range(5):
        event = make_event(
            "127.0.0.1",
            start + timedelta(seconds=i * 30)
        )
        alert = detector.process_event(event)

    assert alert is not None
    assert alert["type"] == "BRUTE_FORCE"
    assert alert["attempts"] == 5
    assert alert["severity"] == "HIGH"


def test_ignores_non_failed_login():
    detector = LiveBruteForceDetector()

    event = make_event(
        "127.0.0.1",
        datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc),
        "invalid_user"
    )

    assert detector.process_event(event) is None


def test_old_attempts_expire():
    detector = LiveBruteForceDetector()

    start = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)

    for i in range(4):
        event = make_event(
            "127.0.0.1",
            start + timedelta(seconds=i * 30)
        )
        detector.process_event(event)

    # This attempt arrives after the previous four have expired.
    event = make_event(
        "127.0.0.1",
        start + timedelta(minutes=6)
    )

    assert detector.process_event(event) is None


def test_different_ips_are_tracked_independently():
    detector = LiveBruteForceDetector()

    start = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)

    for i in range(4):
        detector.process_event(
            make_event("127.0.0.1", start + timedelta(seconds=i))
        )

    alert = None

    for i in range(5):
        alert = detector.process_event(
            make_event("192.0.2.10", start + timedelta(seconds=i))
        )

    assert alert is not None
    assert alert["source_ip"] == "192.0.2.10"


def test_alert_cooldown():
    detector = LiveBruteForceDetector(cooldown_minutes=5)

    start = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)

    first_alert = None

    for i in range(5):
        first_alert = detector.process_event(
            make_event("127.0.0.1", start + timedelta(seconds=i))
        )

    assert first_alert is not None

    # Another threshold-crossing attempt during cooldown.
    next_event = make_event(
        "127.0.0.1",
        start + timedelta(minutes=1)
    )

    assert detector.process_event(next_event) is None


def test_invalid_threshold_is_rejected():
    try:
        LiveBruteForceDetector(threshold=0)
    except ValueError:
        pass
    else:
        assert False, "Expected ValueError"
