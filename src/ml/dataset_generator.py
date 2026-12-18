
import numpy as np
import pandas as pd


def generate_normal_network_data(samples=1000, random_state=42):
    """
    Generate synthetic normal network observations.

    Includes low, moderate, and higher-volume normal
    connection patterns to improve model coverage.
    """

    if samples < 1:
        raise ValueError("Samples must be at least 1")

    rng = np.random.default_rng(random_state)

    # Generate a range of normal connection volumes.
    connection_count = rng.poisson(4, samples) + 1

    unique_ports = []
    unique_destinations = []

    for count in connection_count:
        # Unique ports and destinations cannot exceed
        # the total number of observed connections.
        max_ports = min(count, 5)
        max_destinations = min(count, 6)

        unique_ports.append(
            rng.integers(1, max_ports + 1)
        )

        unique_destinations.append(
            rng.integers(1, max_destinations + 1)
        )

    data = {
        "connection_count": connection_count,
        "unique_ports": unique_ports,
        "unique_destinations": unique_destinations
    }

    return pd.DataFrame(data)


if __name__ == "__main__":
    dataset = generate_normal_network_data()

    print("\n[+] Generated synthetic normal network dataset")
    print(f"Total samples: {len(dataset)}")

    print("\nDataset preview:")
    print(dataset.head())

    print("\nDataset statistics:")
    print(dataset.describe())
