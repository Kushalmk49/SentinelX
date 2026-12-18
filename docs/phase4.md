
# Phase 4 – Machine Learning Anomaly Detection

## Overview

Phase 4 introduces machine learning-based network anomaly detection
to SentinelX using the Isolation Forest algorithm from Scikit-learn.

## Implemented Features

- Synthetic network dataset generation using NumPy and Pandas.
- Isolation Forest model training.
- Network activity classification as NORMAL or ANOMALY.
- Anomaly scoring using the model's decision function.
- Model persistence using Joblib.
- Loading previously trained models without retraining.
- Automated tests for model training, prediction, and persistence.

## Network Features

The model currently uses five numerical features:

1. connection_count
2. unique_ports
3. unique_destinations
4. failed_connections
5. bytes_sent

## Model Configuration

- Algorithm: Isolation Forest
- Estimators: 100
- Contamination: 0.05
- Random State: 42
- Training samples: 1000

## Testing

The complete project test suite currently passes 43 tests.

## Current Limitations

- Training data is synthetic.
- The ML model is not yet connected to live network monitoring.
- Detection performance has not been evaluated against a labelled real-world dataset.
- The generated Joblib model is excluded from Git and must be regenerated locally.

## Future Improvements

- Extract network features from live monitoring data.
- Integrate ML predictions into the SentinelX detection pipeline.
- Evaluate detection performance using labelled datasets.
- Integrate ML alerts with incident management.
