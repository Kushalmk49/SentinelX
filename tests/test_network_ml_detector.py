
import pytest

from src.ml.anomaly_detector import NetworkAnomalyDetector
from src.ml.dataset_generator import generate_normal_network_data
from src.ml import network_ml_detector


@pytest.fixture
def ml_detector(monkeypatch):
    training_data = generate_normal_network_data(samples=1000)

    detector = NetworkAnomalyDetector(
        contamination=0.05,
        random_state=42
    )
    detector.train(training_data)

    monkeypatch.setattr(
        network_ml_detector,
        "load_network_model",
        lambda: detector
    )

    return network_ml_detector.NetworkMLDetector()


def test_detects_anomalous_network_activity(ml_detector):
    events = [
        {
            "src_ip": "192.168.1.50",
            "dst_ip": f"10.0.0.{i}",
            "dst_port": 1000 + i
        }
        for i in range(500)
    ]

    results = ml_detector.analyze(events)

    assert len(results) == 1
    assert results[0]["source_ip"] == "192.168.1.50"
    assert results[0]["classification"] == "ANOMALY"


def test_handles_empty_network_events(ml_detector):
    results = ml_detector.analyze([])

    assert results == []
