
from src.network.connection_detector import ConnectionDetector


def create_event(source_ip, timestamp):
    return {
        "src_ip": source_ip,
        "timestamp": timestamp
    }


def test_detects_repeated_connections():
    detector = ConnectionDetector(threshold=15, window_seconds=60)

    alert = None

    for i in range(15):
        event = create_event(
            "192.168.1.20",
            f"2026-12-16T10:00:{i:02d}"
        )
        alert = detector.process_event(event)

    assert alert is not None
    assert alert["type"] == "REPEATED_CONNECTIONS"
    assert alert["source_ip"] == "192.168.1.20"
    assert alert["attempts"] == 15
    assert alert["severity"] == "HIGH"


def test_no_alert_below_threshold():
    detector = ConnectionDetector(threshold=15, window_seconds=60)

    for i in range(14):
        event = create_event(
            "192.168.1.20",
            f"2026-12-16T10:00:{i:02d}"
        )

        alert = detector.process_event(event)

    assert alert is None


def test_tracks_ips_independently():
    detector = ConnectionDetector(threshold=15, window_seconds=60)

    for i in range(10):
        detector.process_event(
            create_event("192.168.1.20", f"2026-12-16T10:00:{i:02d}")
        )

        alert = detector.process_event(
            create_event("192.168.1.30", f"2026-12-16T10:00:{i:02d}")
        )

    assert alert is None


def test_ignores_missing_data():
    detector = ConnectionDetector()

    event = {"src_ip": "192.168.1.20"}

    assert detector.process_event(event) is None


def test_ignores_invalid_timestamp():
    detector = ConnectionDetector()

    event = {
        "src_ip": "192.168.1.20",
        "timestamp": "not-a-valid-timestamp"
    }

    assert detector.process_event(event) is None
def test_repeated_connection_alerts_only_once():
    detector = ConnectionDetector(threshold=3, window_seconds=60)

    alert = None

    for i in range(3):
        event = {
            "src_ip": "192.168.1.20",
            "timestamp": f"2026-12-16T10:00:0{i}"
        }
        alert = detector.process_event(event)

    assert alert is not None
    assert alert["type"] == "REPEATED_CONNECTIONS"

    # Further connections should not generate another alert
    event = {
        "src_ip": "192.168.1.20",
        "timestamp": "2026-12-16T10:00:10"
    }

    assert detector.process_event(event) is None
