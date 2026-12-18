
import joblib
import pytest

from src.ml.anomaly_detector import NetworkAnomalyDetector
from src.ml.dataset_generator import generate_normal_network_data
from src.ml.model_loader import load_network_model


def test_saved_model_loads_successfully(tmp_path):
    model_path = tmp_path / "test_model.joblib"

    training_data = generate_normal_network_data(samples=1000)

    detector = NetworkAnomalyDetector(
        contamination=0.05,
        random_state=42
    )
    detector.train(training_data)

    joblib.dump(detector, model_path)

    loaded_detector = load_network_model(model_path)

    assert loaded_detector.is_trained is True


def test_missing_model_raises_error(tmp_path):
    missing_path = tmp_path / "missing_model.joblib"

    with pytest.raises(FileNotFoundError):
        load_network_model(missing_path)
