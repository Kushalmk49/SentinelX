
from collections import defaultdict, deque
from datetime import datetime, timedelta


class PortScanDetector:
    def __init__(self, threshold=10, window_seconds=60):
        if threshold < 1:
            raise ValueError("Threshold must be at least 1")

        if window_seconds <= 0:
            raise ValueError("Window must be greater than 0")

        self.threshold = threshold
        self.time_window = timedelta(seconds=window_seconds)

        # Store destination ports and timestamps for each source IP.
        self.connections = defaultdict(deque)

        # Track IPs that have already triggered an alert.
        self.alerted_ips = set()

    def process_event(self, event):
        """Detect one source IP connecting to many destination ports."""

        source_ip = event.get("src_ip")
        destination_port = event.get("dst_port")
        timestamp = event.get("timestamp")

        if not source_ip or destination_port is None or not timestamp:
            return None

        try:
            event_time = datetime.fromisoformat(timestamp)
            destination_port = int(destination_port)
        except (ValueError, TypeError):
            return None

        if not 1 <= destination_port <= 65535:
            return None

        ip_connections = self.connections[source_ip]

        # Remove connections outside the rolling time window.
        while (
            ip_connections
            and event_time - ip_connections[0][1] > self.time_window
        ):
            ip_connections.popleft()

        # Record the destination port and timestamp.
        ip_connections.append((destination_port, event_time))

        # Count unique destination ports in the current window.
        unique_ports = {port for port, _ in ip_connections}

        # Generate only one alert while the threshold remains reached.
        if len(unique_ports) >= self.threshold:

            if source_ip in self.alerted_ips:
                return None

            self.alerted_ips.add(source_ip)

            return {
                "type": "PORT_SCAN",
                "source_ip": source_ip,
                "unique_ports": len(unique_ports),
                "timestamp": timestamp,
                "severity": "HIGH"
            }

        # Allow another alert if the count falls below the threshold.
        self.alerted_ips.discard(source_ip)

        return None
