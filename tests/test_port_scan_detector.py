
from src.network.port_scan_detector import PortScanDetector


def create_event(source_ip, destination_port, timestamp):
    return {
        "src_ip": source_ip,
        "dst_port": destination_port,
        "timestamp": timestamp
    }


def test_detects_port_scan():
    detector = PortScanDetector(threshold=10, window_seconds=60)

    alert = None

    for i in range(10):
        event = create_event(
            "192.168.1.20",
            20 + i,
            f"2026-12-16T10:00:{i:02d}"
        )
        alert = detector.process_event(event)

    assert alert is not None
    assert alert["type"] == "PORT_SCAN"
    assert alert["source_ip"] == "192.168.1.20"
    assert alert["unique_ports"] == 10
    assert alert["severity"] == "HIGH"


def test_no_alert_below_threshold():
    detector = PortScanDetector(threshold=10, window_seconds=60)

    for i in range(9):
        alert = detector.process_event(
            create_event(
                "192.168.1.20",
                20 + i,
                f"2026-12-16T10:00:{i:02d}"
            )
        )

    assert alert is None


def test_duplicate_ports_not_counted():
    detector = PortScanDetector(threshold=10, window_seconds=60)

    alert = None

    for i in range(15):
        alert = detector.process_event(
            create_event(
                "192.168.1.20",
                22,
                f"2026-12-16T10:00:{i:02d}"
            )
        )

    assert alert is None


def test_tracks_ips_independently():
    detector = PortScanDetector(threshold=10, window_seconds=60)

    alert = None

    for i in range(5):
        detector.process_event(
            create_event(
                "192.168.1.20",
                20 + i,
                f"2026-12-16T10:00:{i:02d}"
            )
        )

        alert = detector.process_event(
            create_event(
                "192.168.1.30",
                30 + i,
                f"2026-12-16T10:00:{i:02d}"
            )
        )

    assert alert is None


def test_invalid_port_is_ignored():
    detector = PortScanDetector()

    event = create_event(
        "192.168.1.20",
        70000,
        "2026-12-16T10:00:00"
    )

    assert detector.process_event(event) is None
def test_port_scan_alerts_only_once():
    detector = PortScanDetector(threshold=3, window_seconds=60)

    alert = None

    for port in range(5001, 5004):
        event = {
            "src_ip": "192.168.1.10",
            "dst_port": port,
            "timestamp": "2026-12-16T10:00:00"
        }
        alert = detector.process_event(event)

    assert alert is not None
    assert alert["type"] == "PORT_SCAN"

    # More unique ports should not trigger another alert
    event = {
        "src_ip": "192.168.1.10",
        "dst_port": 5004,
        "timestamp": "2026-12-16T10:00:10"
    }

    assert detector.process_event(event) is None
