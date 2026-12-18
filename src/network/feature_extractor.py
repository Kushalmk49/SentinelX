
import pandas as pd


def extract_network_features(events):
    """
    Convert observed network connections into numerical
    features grouped by source IP.
    """

    if not events:
        return pd.DataFrame(
            columns=[
                "connection_count",
                "unique_ports",
                "unique_destinations"
            ]
        )

    records = {}

    for event in events:
        src_ip = event.get("src_ip")
        dst_ip = event.get("dst_ip")
        dst_port = event.get("dst_port")

        if not src_ip or not dst_ip or dst_port is None:
            continue

        if src_ip not in records:
            records[src_ip] = {
                "connection_count": 0,
                "ports": set(),
                "destinations": set()
            }

        records[src_ip]["connection_count"] += 1
        records[src_ip]["ports"].add(dst_port)
        records[src_ip]["destinations"].add(dst_ip)

    features = []

    for src_ip, data in records.items():
        features.append({
            "src_ip": src_ip,
            "connection_count": data["connection_count"],
            "unique_ports": len(data["ports"]),
            "unique_destinations": len(data["destinations"])
        })

    if not features:
        return pd.DataFrame(
            columns=[
                "connection_count",
                "unique_ports",
                "unique_destinations"
            ]
        )

    return pd.DataFrame(features).set_index("src_ip")
