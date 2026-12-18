
from src.ml.anomaly_detector import NetworkAnomalyDetector
from src.ml.dataset_generator import generate_normal_network_data

import joblib
from pathlib import Path

from src.ml.anomaly_detector import NetworkAnomalyDetector
from src.ml.dataset_generator import generate_normal_network_data


MODEL_PATH = Path("models/isolation_forest.joblib")


def train_network_model():
    # Generate normal network training data
    training_data = generate_normal_network_data(samples=1000)

    print("[+] Training dataset generated")
    print(f"[+] Training samples: {len(training_data)}")

    # Initialize the Isolation Forest detector
    detector = NetworkAnomalyDetector(
        contamination=0.05,
        random_state=42
    )

    # Train the model
    detector.train(training_data)

    print("[+] Isolation Forest model trained successfully")

    # Save the trained model
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(detector, MODEL_PATH)

    print(f"[+] Model saved successfully: {MODEL_PATH}")

    return detector


if __name__ == "__main__":
    train_network_model()


def train_network_model():
    # Generate normal network training data
    training_data = generate_normal_network_data(samples=1000)

    print("[+] Training dataset generated")
    print(f"[+] Training samples: {len(training_data)}")

    # Initialize the Isolation Forest detector
    detector = NetworkAnomalyDetector(
        contamination=0.05,
        random_state=42
    )

    # Train the model
    detector.train(training_data)

    print("[+] Isolation Forest model trained successfully")

    return detector


if __name__ == "__main__":
    train_network_model()
