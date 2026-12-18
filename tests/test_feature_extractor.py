
from src.network.feature_extractor import extract_network_features


def test_extracts_network_features():
    events = [
        {
            "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8",
            "dst_port": 443
        },
        {
            "src_ip": "192.168.1.10",
            "dst_ip": "1.1.1.1",
            "dst_port": 80
        },
        {
            "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8",
            "dst_port": 53
        }
    ]

    result = extract_network_features(events)

    assert result.loc["192.168.1.10", "connection_count"] == 3
    assert result.loc["192.168.1.10", "unique_ports"] == 3
    assert result.loc["192.168.1.10", "unique_destinations"] == 2


def test_groups_connections_by_source_ip():
    events = [
        {
            "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8",
            "dst_port": 443
        },
        {
            "src_ip": "192.168.1.20",
            "dst_ip": "1.1.1.1",
            "dst_port": 80
        }
    ]

    result = extract_network_features(events)

    assert len(result) == 2
    assert result.loc["192.168.1.10", "connection_count"] == 1
    assert result.loc["192.168.1.20", "connection_count"] == 1


def test_handles_empty_events():
    result = extract_network_features([])

    assert result.empty


def test_ignores_invalid_events():
    events = [
        {
            "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8",
            "dst_port": 443
        },
        {
            "src_ip": None,
            "dst_ip": "1.1.1.1",
            "dst_port": 80
        }
    ]

    result = extract_network_features(events)

    assert len(result) == 1
    assert result.loc["192.168.1.10", "connection_count"] == 1
