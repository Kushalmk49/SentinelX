
import time

from src.network.network_collector import collect_network_connections
from src.network.connection_detector import ConnectionDetector
from src.network.port_scan_detector import PortScanDetector


def analyze_network():
    connection_detector = ConnectionDetector(
        threshold=15,
        window_seconds=60
    )

    port_scan_detector = PortScanDetector(
        threshold=10,
        window_seconds=60
    )

    # Remember connections from the previous snapshot.
    previous_connections = set()

    print("[+] SentinelX Network Analyzer started")
    print("[+] Repeated connection threshold: 15")
    print("[+] Port scan threshold: 10 unique ports")
    print("[+] Detection window: 60 seconds")
    print("[+] Press Ctrl+C to stop\n")

    try:
        while True:
            events = collect_network_connections()

            # Identify connections currently visible on the system.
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

            # Process only connections not seen in the previous snapshot.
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

            # Save this snapshot for the next comparison.
            previous_connections = current_connections

            # Analyze newly observed connections.
            for event in new_events:

                connection_alert = connection_detector.process_event(event)

                port_scan_alert = port_scan_detector.process_event(event)

                # Display any generated security alerts.
                for alert in (connection_alert, port_scan_alert):
                    if alert:
                        print("\n" + "=" * 45)
                        print("[!] SECURITY ALERT")

                        for key, value in alert.items():
                            print(f"{key}: {value}")

                        print("=" * 45)

            time.sleep(2)

    except KeyboardInterrupt:
        print("\n[+] SentinelX Network Analyzer stopped")


if __name__ == "__main__":
    analyze_network()
