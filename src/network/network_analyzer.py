
import time

from collections import defaultdict, deque
from datetime import datetime, timezone

from src.network.network_collector import collect_network_connections
from src.network.connection_detector import ConnectionDetector
from src.network.port_scan_detector import PortScanDetector
from src.ml.network_ml_detector import NetworkMLDetector


def analyze_network():
    connection_detector = ConnectionDetector(
        threshold=15,
        window_seconds=60
    )

    port_scan_detector = PortScanDetector(
        threshold=10,
        window_seconds=60
    )

    ml_detector = NetworkMLDetector()

    previous_connections = set()

    # Store network events for each source IP.
    network_history = defaultdict(deque)

    # Track sources that have already triggered an ML alert.
    ml_alerted_ips = set()

    ml_window_seconds = 60

    print("[+] SentinelX Network Analyzer started")
    print("[+] Repeated connection threshold: 15")
    print("[+] Port scan threshold: 10 unique ports")
    print("[+] ML anomaly detection: ENABLED")
    print("[+] Detection window: 60 seconds")
    print("[+] Press Ctrl+C to stop\n")

    try:
        while True:
            events = collect_network_connections()

            current_connections = {
                (
                    event["src_ip"],
                    event["src_port"],
                    event["dst_ip"],
                    event["dst_port"],
                    event["protocol"]
                )
                for event in events
            }

            new_events = [
                event for event in events
                if (
                    event["src_ip"],
                    event["src_port"],
                    event["dst_ip"],
                    event["dst_port"],
                    event["protocol"]
                ) not in previous_connections
            ]

            previous_connections = current_connections

            # Process rule-based network detections.
            for event in new_events:
                connection_alert = connection_detector.process_event(event)
                port_scan_alert = port_scan_detector.process_event(event)

                for alert in (connection_alert, port_scan_alert):
                    if alert:
                        print("\n" + "=" * 45)
                        print("[!] SECURITY ALERT")

                        for key, value in alert.items():
                            print(f"{key}: {value}")

                        print("=" * 45)

            # Add newly observed connections to rolling history.
            for event in new_events:
                source_ip = event["src_ip"]
                network_history[source_ip].append(event)

            current_time = datetime.now(timezone.utc)

            # Analyze accumulated network activity.
            for source_ip, history in list(network_history.items()):

                # Remove events older than 60 seconds.
                while history:
                    event_time = datetime.fromisoformat(
                        history[0]["timestamp"]
                    )

                    if event_time.tzinfo is None:
                        event_time = event_time.replace(
                            tzinfo=timezone.utc
                        )

                    if (
                        current_time - event_time
                    ).total_seconds() > ml_window_seconds:
                        history.popleft()
                    else:
                        break

                if not history:
                    del network_history[source_ip]
                    ml_alerted_ips.discard(source_ip)
                    continue

                # Run ML analysis on accumulated events.
                ml_results = ml_detector.analyze(list(history))

                for result in ml_results:
                    source_ip = result["source_ip"]

                    if result["classification"] == "ANOMALY":

                        # Print only one alert per source until it
                        # is classified as normal again.
                        if source_ip not in ml_alerted_ips:
                            print("\n" + "=" * 45)
                            print("[!] ML NETWORK ANOMALY DETECTED")
                            print(f"Source IP: {source_ip}")
                            print(
                                f"Anomaly Score: "
                                f"{result['anomaly_score']:.4f}"
                            )
                            print(f"Features: {result['features']}")
                            print("=" * 45)

                            ml_alerted_ips.add(source_ip)

                    else:
                        ml_alerted_ips.discard(source_ip)

            time.sleep(2)

    except KeyboardInterrupt:
        print("\n[+] SentinelX Network Analyzer stopped")


if __name__ == "__main__":
    analyze_network()
