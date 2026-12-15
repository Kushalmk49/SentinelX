
from collections import defaultdict, deque
from datetime import datetime, timedelta


class LiveBruteForceDetector:
    def __init__(
        self,
        threshold=5,
        window_minutes=5,
        cooldown_minutes=5
    ):
        if threshold < 1:
            raise ValueError("Threshold must be at least 1")

        if window_minutes <= 0 or cooldown_minutes < 0:
            raise ValueError("Invalid time configuration")

        self.threshold = threshold
        self.time_window = timedelta(minutes=window_minutes)
        self.cooldown = timedelta(minutes=cooldown_minutes)

        self.attempts = defaultdict(deque)
        self.last_alert = {}

    def process_event(self, event):
        """Process one authentication event and return an alert if triggered."""

        if event.get("event") != "failed_login":
            return None

        ip = event.get("src_ip")
        timestamp = event.get("timestamp")

        if not ip or not timestamp:
            return None

        event_time = datetime.fromisoformat(timestamp)
        ip_attempts = self.attempts[ip]

        # Remove attempts outside the rolling time window.
        while (
            ip_attempts
            and event_time - ip_attempts[0] > self.time_window
        ):
            ip_attempts.popleft()

        ip_attempts.append(event_time)

        if len(ip_attempts) < self.threshold:
            return None

        previous_alert = self.last_alert.get(ip)

        if (
            previous_alert is not None
            and event_time - previous_alert < self.cooldown
        ):
            return None

        self.last_alert[ip] = event_time

        return {
            "type": "BRUTE_FORCE",
            "source_ip": ip,
            "attempts": len(ip_attempts),
            "timestamp": timestamp,
            "severity": "HIGH"
        }
