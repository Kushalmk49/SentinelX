
import pandas as pd

from src.ml.anomaly_detector import NetworkAnomalyDetector
from src.ml.dataset_generator import generate_normal_network_data


# Generate normal training data
training_data = generate_normal_network_data(samples=1000)

# Initialize and train the model
detector = NetworkAnomalyDetector(contamination=0.05)
detector.train(training_data)

# Create test observations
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
    },
    {
        "connection_count": 10,
        "unique_ports": 4,
        "unique_destinations": 5,
        "failed_connections": 2,
        "bytes_sent": 12000
    },
    {
        "connection_count": 300,
        "unique_ports": 80,
        "unique_destinations": 150,
        "failed_connections": 100,
        "bytes_sent": 3000000
    }
])

# Predict anomalies
predictions = detector.predict(test_data)

# Calculate anomaly scores
scores = detector.anomaly_scores(test_data)

# Display results
print("\n========== SENTINELX ML DETECTION ==========\n")

for index, prediction in enumerate(predictions):
    print(f"Observation {index + 1}")
    print(f"Classification: {prediction}")
    print(f"Anomaly Score: {scores[index]:.4f}")
    print("-" * 40)
