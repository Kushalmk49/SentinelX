
from src.ml.model_loader import load_network_model
from src.network.feature_extractor import extract_network_features


class NetworkMLDetector:
    def __init__(self):
        self.detector = load_network_model()

    def analyze(self, events):
        """
        Extract network features and classify each source IP.
        """

        features = extract_network_features(events)

        if features.empty:
            return []

        predictions = self.detector.predict(features)

        scores = self.detector.anomaly_scores(features)

        results = []

        for index, source_ip in enumerate(features.index):
            results.append({
                "source_ip": source_ip,
                "classification": predictions[index],
                "anomaly_score": float(scores[index]),
                "features": features.loc[source_ip].to_dict()
            })

        return results
