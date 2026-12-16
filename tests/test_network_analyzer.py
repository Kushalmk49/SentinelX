
from unittest.mock import patch

from src.network.network_analyzer import analyze_network


@patch("src.network.network_analyzer.time.sleep", side_effect=KeyboardInterrupt)
@patch("src.network.network_analyzer.collect_network_connections")
def test_analyzer_starts_and_stops(mock_collector, mock_sleep, capsys):
    mock_collector.return_value = []

    analyze_network()

    captured = capsys.readouterr()

    assert "SentinelX Network Analyzer started" in captured.out
    assert "SentinelX Network Analyzer stopped" in captured.out
    mock_collector.assert_called_once()


@patch("src.network.network_analyzer.time.sleep", side_effect=KeyboardInterrupt)
@patch("src.network.network_analyzer.collect_network_connections")
def test_analyzer_processes_network_events(mock_collector, mock_sleep, capsys):
    mock_collector.return_value = [
        {
            "src_ip": "192.168.1.20",
            "src_port": 50000,
            "dst_ip": "192.168.1.1",
            "dst_port": 443,
            "timestamp": "2026-12-16T10:00:00",
            "status": "ESTABLISHED",
            "protocol": "TCP"
        }
    ]

    analyze_network()

    mock_collector.assert_called_once()


@patch("src.network.network_analyzer.time.sleep", side_effect=KeyboardInterrupt)
@patch("src.network.network_analyzer.collect_network_connections")
def test_analyzer_detects_port_scan(mock_collector, mock_sleep, capsys):
    mock_collector.return_value = [
        {
            "src_ip": "192.168.1.20",
            "src_port": 50000 + i,
            "dst_ip": "192.168.1.1",
            "dst_port": 20 + i,
            "timestamp": f"2026-12-16T10:00:{i:02d}",
            "status": "ESTABLISHED",
            "protocol": "TCP"
        }
        for i in range(10)
    ]

    analyze_network()

    captured = capsys.readouterr()

    assert "PORT_SCAN" in captured.out
    assert "192.168.1.20" in captured.out
