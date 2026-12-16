
from collections import defaultdict, deque
from datetime import datetime, timedelta


class ConnectionDetector:
    def __init__(self, threshold=15, window_seconds=60):
        if threshold < 1:
            raise ValueError("Threshold must be at least 1")

        if window_seconds <= 0:
            raise ValueError("Window must be greater than 0")

        self.threshold = threshold
        self.time_window = timedelta(seconds=window_seconds)

        # Store connection timestamps separately for each IP.
        self.connections = defaultdict(deque)

        # Track IPs that have already triggered an alert.
        self.alerted_ips = set()

    def process_event(self, event):
        """Process a network event and detect repeated connections."""

        source_ip = event.get("src_ip")
        timestamp = event.get("timestamp")

        if not source_ip or not timestamp:
            return None

        try:
            event_time = datetime.fromisoformat(timestamp)
        except (ValueError, TypeError):
            return None

        ip_connections = self.connections[source_ip]

        # Remove connections outside the rolling time window.
        while (
            ip_connections
            and event_time - ip_connections[0] > self.time_window
        ):
            ip_connections.popleft()

        # Record the new connection.
        ip_connections.append(event_time)

        # Check whether the threshold has been reached.
        if len(ip_connections) >= self.threshold:

            # Avoid generating repeated alerts for the same IP.
            if source_ip in self.alerted_ips:
                return None

            self.alerted_ips.add(source_ip)

            return {
                "type": "REPEATED_CONNECTIONS",
                "source_ip": source_ip,
                "attempts": len(ip_connections),
                "window_seconds": int(self.time_window.total_seconds()),
                "timestamp": timestamp,
                "severity": "HIGH"
            }

        # Reset alert status once the count falls below threshold.
        if len(ip_connections) < self.threshold:
            self.alerted_ips.discard(source_ip)

        return None
