
import numpy as np
import pandas as pd


def generate_normal_network_data(samples=1000, random_state=42):
    """
    Generate synthetic network observations representing
    relatively normal activity.
    """

    if samples < 1:
        raise ValueError("Samples must be at least 1")

    rng = np.random.default_rng(random_state)

    data = {
        "connection_count": rng.poisson(8, samples),
        "unique_ports": rng.poisson(3, samples),
        "unique_destinations": rng.poisson(4, samples),
        "failed_connections": rng.poisson(1, samples),
        "bytes_sent": rng.lognormal(9, 1, samples).astype(int)
    }

    return pd.DataFrame(data)


if __name__ == "__main__":
    dataset = generate_normal_network_data()

    print("\n[+] Generated network training dataset")
    print(f"Total samples: {len(dataset)}")

    print("\nDataset preview:")
    print(dataset.head())

    print("\nDataset statistics:")
    print(dataset.describe())
