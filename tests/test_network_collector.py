from unittest.mock import patch, MagicMock

import psutil

from src.network.network_collector import collect_network_connections


def test_collects_established_tcp_connections():
    connection = MagicMock()
    connection.laddr.ip = "192.168.1.10"
    connection.laddr.port = 50000
    connection.raddr.ip = "93.184.216.34"
    connection.raddr.port = 443
    connection.status = psutil.CONN_ESTABLISHED

    with patch(
        "src.network.network_collector.psutil.net_connections",
        return_value=[connection]
    ):
        events = collect_network_connections()

    assert len(events) == 1
    assert events[0]["src_ip"] == "192.168.1.10"
    assert events[0]["dst_ip"] == "93.184.216.34"
    assert events[0]["dst_port"] == 443
    assert events[0]["protocol"] == "TCP"


def test_ignores_listening_connections():
    connection = MagicMock()
    connection.laddr.ip = "0.0.0.0"
    connection.laddr.port = 22
    connection.raddr = ()
    connection.status = psutil.CONN_LISTEN

    with patch(
        "src.network.network_collector.psutil.net_connections",
        return_value=[connection]
    ):
        events = collect_network_connections()

    assert events == []


def test_handles_permission_error():
    with patch(
        "src.network.network_collector.psutil.net_connections",
        side_effect=psutil.AccessDenied
    ):
        events = collect_network_connections()

    assert events == []
