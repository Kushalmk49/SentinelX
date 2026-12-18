
import pandas as pd
import pytest

from src.ml.anomaly_detector import NetworkAnomalyDetector
from src.ml.dataset_generator import generate_normal_network_data


@pytest.fixture
def trained_detector():
    training_data = generate_normal_network_data(samples=1000)

    detector = NetworkAnomalyDetector(contamination=0.05)
    detector.train(training_data)

    return detector


def test_model_trains_successfully(trained_detector):
    assert trained_detector.is_trained is True


def test_detects_extreme_network_activity(trained_detector):
    unusual_data = pd.DataFrame([{
        "connection_count": 500,
        "unique_ports": 100,
        "unique_destinations": 200,
        "failed_connections": 50,
        "bytes_sent": 5000000
    }])

    prediction = trained_detector.predict(unusual_data)

    assert prediction == ["ANOMALY"]


def test_predicts_normal_network_activity(trained_detector):
    normal_data = pd.DataFrame([{
        "connection_count": 8,
        "unique_ports": 3,
        "unique_destinations": 4,
        "failed_connections": 1,
        "bytes_sent": 9000
    }])

    prediction = trained_detector.predict(normal_data)

    assert prediction == ["NORMAL"]


def test_prediction_requires_training():
    detector = NetworkAnomalyDetector()

    data = pd.DataFrame([{
        "connection_count": 8,
        "unique_ports": 3,
        "unique_destinations": 4,
        "failed_connections": 1,
        "bytes_sent": 9000
    }])

    with pytest.raises(RuntimeError):
        detector.predict(data)


def test_rejects_empty_training_data():
    detector = NetworkAnomalyDetector()

    with pytest.raises(ValueError):
        detector.train(pd.DataFrame())


def test_rejects_invalid_contamination():
    with pytest.raises(ValueError):
        NetworkAnomalyDetector(contamination=0.8)
