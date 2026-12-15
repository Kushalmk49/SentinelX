
import re
from datetime import datetime


def parse_auth_log_line(line):
    """Convert an SSH authentication log line into a structured event."""

    patterns = [
        (
            r"Failed password for (?:invalid user )?(\S+) from "
            r"(\S+) port (\d+)",
            "failed_login"
        ),
        (
            r"Invalid user (\S+) from (\S+) port (\d+)",
            "invalid_user"
        ),
    ]

    for pattern, event_type in patterns:
        match = re.search(pattern, line)

        if match:
            username, source_ip, port = match.groups()

            timestamp_text = line.split()[0]

            try:
                timestamp = datetime.fromisoformat(
                    timestamp_text
                )
            except ValueError:
                timestamp = None

            return {
                "timestamp": timestamp.isoformat() if timestamp else timestamp_text,
                "event": event_type,
                "username": username,
                "src_ip": source_ip,
                "src_port": int(port)
            }

    return None


if __name__ == "__main__":
    sample = (
        "2026-12-15T13:57:53.827082+00:00 "
        "DESKTOP-M0PLG7E sshd-session[3383]: "
        "Failed password for invalid user nonexistentuser "
        "from 127.0.0.1 port 59026 ssh2"
    )

    print(parse_auth_log_line(sample))
