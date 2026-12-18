
import pandas as pd

from src.ml.model_loader import load_network_model


# Load the previously trained model
detector = load_network_model()

print("[+] Saved model loaded successfully")


# Create test network observations
test_data = pd.DataFrame([
    {
        "connection_count": 8,
        "unique_ports": 3,
        "unique_destinations": 4,
        "failed_connections": 1,
        "bytes_sent": 9000
    },
    {
        "connection_count": 500,
        "unique_ports": 100,
        "unique_destinations": 200,
        "failed_connections": 50,
        "bytes_sent": 5000000
    }
])


# Predict network activity
predictions = detector.predict(test_data)
scores = detector.anomaly_scores(test_data)


print("\n========== SENTINELX SAVED MODEL TEST ==========\n")

for index, prediction in enumerate(predictions):
    print(f"Observation {index + 1}")
    print(f"Classification: {prediction}")
    print(f"Anomaly Score: {scores[index]:.4f}")
    print("-" * 40)
