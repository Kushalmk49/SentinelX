
import pandas as pd
from sklearn.ensemble import IsolationForest


class NetworkAnomalyDetector:
    def __init__(self, contamination=0.05, random_state=42):
        """
        Initialize the Isolation Forest anomaly detector.

        contamination: Expected proportion of anomalies in training data.
        random_state: Ensures reproducible results.
        """

        if not 0 < contamination <= 0.5:
            raise ValueError("Contamination must be between 0 and 0.5")

        self.model = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=random_state
        )

        self.is_trained = False

    def train(self, training_data):
        """Train the model using numerical network features."""

        if not isinstance(training_data, pd.DataFrame):
            raise TypeError("Training data must be a pandas DataFrame")

        if training_data.empty:
            raise ValueError("Training data cannot be empty")

        if training_data.isnull().values.any():
            raise ValueError("Training data contains missing values")

        if not all(
            pd.api.types.is_numeric_dtype(dtype)
            for dtype in training_data.dtypes
        ):
            raise ValueError("All training features must be numeric")

        self.feature_names = list(training_data.columns)

        self.model.fit(training_data)

        self.is_trained = True

    def predict(self, network_data):
        """Classify network observations as normal or anomalous."""

        if not self.is_trained:
            raise RuntimeError("Model must be trained before prediction")

        if not isinstance(network_data, pd.DataFrame):
            raise TypeError("Network data must be a pandas DataFrame")

        if list(network_data.columns) != self.feature_names:
            raise ValueError("Network features do not match training features")

        if network_data.empty:
            raise ValueError("Network data cannot be empty")

        if network_data.isnull().values.any():
            raise ValueError("Network data contains missing values")

        if not all(
            pd.api.types.is_numeric_dtype(dtype)
            for dtype in network_data.dtypes
        ):
            raise ValueError("All network features must be numeric")

        predictions = self.model.predict(network_data)

        return [
            "ANOMALY" if prediction == -1 else "NORMAL"
            for prediction in predictions
        ]

    def anomaly_scores(self, network_data):
        """Return anomaly scores for network observations."""

        if not self.is_trained:
            raise RuntimeError("Model must be trained before scoring")

        if not isinstance(network_data, pd.DataFrame):
            raise TypeError("Network data must be a pandas DataFrame")

        if list(network_data.columns) != self.feature_names:
            raise ValueError("Network features do not match training features")

        if network_data.empty:
            raise ValueError("Network data cannot be empty")

        if network_data.isnull().values.any():
            raise ValueError("Network data contains missing values")

        if not all(
            pd.api.types.is_numeric_dtype(dtype)
            for dtype in network_data.dtypes
        ):
            raise ValueError("All network features must be numeric")

        return self.model.decision_function(network_data)
