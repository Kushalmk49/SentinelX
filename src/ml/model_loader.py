
import joblib
from pathlib import Path


MODEL_PATH = Path("models/isolation_forest.joblib")


def load_network_model(model_path=MODEL_PATH):
    """Load a previously trained network anomaly detection model."""

    model_path = Path(model_path)

    if not model_path.exists():
        raise FileNotFoundError(
            f"Trained model not found: {model_path}"
        )

    detector = joblib.load(model_path)

    if not getattr(detector, "is_trained", False):
        raise ValueError("Loaded model is not trained")

    return detector
