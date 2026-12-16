
import psutil
from datetime import datetime, timezone


def collect_network_connections():
    """Collect outgoing TCP connections visible on the local system."""

    events = []

    try:
        connections = psutil.net_connections(kind="tcp")

        for connection in connections:

            # Ignore sockets without a local or remote address.
            if not connection.laddr or not connection.raddr:
                continue

            # Ignore listening sockets and other non-established states.
            if connection.status != psutil.CONN_ESTABLISHED:
                continue

            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": connection.laddr.ip,
                "src_port": connection.laddr.port,
                "dst_ip": connection.raddr.ip,
                "dst_port": connection.raddr.port,
                "status": connection.status,
                "protocol": "TCP"
            }

            events.append(event)

    except psutil.AccessDenied:
        print("[!] Permission denied while collecting connections.")

    except OSError as error:
        print(f"[!] Network collection error: {error}")

    return events


if __name__ == "__main__":
    network_events = collect_network_connections()

    print(f"\n[+] Collected {len(network_events)} established TCP connections\n")

    for event in network_events:
        print(event)
