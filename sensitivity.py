"""Plot break-even replica counts under full-batch and timeout policies."""
from pathlib import Path
import argparse

import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import poisson

from mtc import SUITES


def occupancy(capacity, rate, timeout):
    """E[min(capacity, 1 + Poisson(rate * timeout))]."""
    remaining = capacity - 1
    if remaining == 0:
        return np.ones_like(rate, dtype=float)
    mu = rate * timeout
    return 1 + mu * poisson.cdf(remaining - 2, mu) + remaining * poisson.sf(remaining - 1, mu)


def frontier(signature, rates, timeout_policy, budget=512, seconds=600):
    limit = np.zeros_like(rates, dtype=float)
    for depth in range(min(20, (budget - 64) // 32) + 1):
        capacity = 2**depth
        chip = 64 + 32 * depth
        if timeout_policy:
            count = occupancy(capacity, rates, seconds)
        else:
            count = np.where((capacity - 1) / (2 * rates) <= seconds, capacity, 0)
        limit = np.maximum(limit, count * (signature - chip) / (signature + 80))
    return limit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("batching_sensitivity.pdf"))
    args = parser.parse_args()
    rates = np.geomspace(0.1, 60, 1800)
    fig, grid = plt.subplots(2, 2, figsize=(8.0, 5.5), sharex=True, sharey=True,
                             layout="constrained")
    for row, (name, signature) in enumerate(SUITES.values()):
        for col, policy in enumerate(("Full only", "600 s timeout")):
            ax = grid[row, col]
            limit = frontier(signature, rates, bool(col))
            ax.fill_between(rates, 10, limit, where=limit >= 10, color="#d5eeea")
            ax.plot(rates, limit, color="#006e68", linewidth=1.6)
            ax.scatter([1, 20], [1000, 1000], c="#343946", s=16, zorder=3)
            ax.set(xscale="log", yscale="log", ylim=(10, 20000), xlim=(0.1, 60),
                   title=f"{name} | {policy}")
            ax.grid(which="major", alpha=.2)
            if row == 1:
                ax.set_xlabel("Approved documents per second")
            if col == 0:
                ax.set_ylabel("Root replicas")
    fig.savefig(args.output)
    rate = np.array([1.0])
    print(f"Mean occupancy at 1/s, depth 10: {occupancy(1024, rate, 600)[0]:.4f}")
    for name, signature in SUITES.values():
        for replicas in (500, 1000):
            depth = min(range(15), key=lambda d: 64 + 32*d +
                        replicas*(signature+80)/occupancy(2**d, rate, 600)[0])
            count = occupancy(2**depth, rate, 600)[0]
            total = 64+32*depth+replicas*(signature+80)/count
            print(f"{name} r={replicas} d={depth} E[m]={count:.3f} T={total:.2f}")


if __name__ == "__main__":
    main()
