#!/usr/bin/env python3
"""Generate a synthetic labeled dataset for keylogger-behavior classifiers."""

from __future__ import annotations

import argparse
import csv

import numpy as np  # documented, standard numerical library


# Column order is fixed and shared with train_model.py / detect.py.
FEATURE_NAMES = [
    "io_write_rate",
    "hidden_file_writes",
    "hook_handles",
    "cpu",
    "mem_mb",
    "new_processes",
    "keystroke_capture_events",
    "net_connections",
    "staging_dir_writes",
]


def _clean_sample(rng: np.random.Generator) -> list[float]:
    """Draw one benign (clean host) feature vector.

    Clean hosts have low disk-write noise, essentially no hidden-file writes, no
    keyboard-hook handles, and no keystroke-capture callbacks.
    """
    return [
        float(max(0.0, rng.normal(2.0, 1.0))),     # io_write_rate
        float(rng.poisson(0.05)),                   # hidden_file_writes
        float(rng.poisson(0.1)),                    # hook_handles
        float(max(0.0, rng.normal(3.0, 2.0))),      # cpu
        float(max(5.0, rng.normal(40.0, 15.0))),    # mem_mb
        float(rng.poisson(0.3)),                    # new_processes
        0.0,                                        # keystroke_capture_events
        float(rng.poisson(0.5)),                    # net_connections
        float(rng.poisson(0.1)),                    # staging_dir_writes
    ]


def _infected_sample(rng: np.random.Generator) -> list[float]:
    """Draw one infected (keylogger-active) feature vector.

    The keylogger steadily flushes keystrokes to a hidden staging file, so
    io_write_rate, hidden_file_writes, hook_handles, keystroke_capture_events and
    staging_dir_writes all shift upward (with overlap vs. clean to stay
    realistic).
    """
    return [
        float(max(0.0, rng.normal(6.0, 2.5))),      # io_write_rate (higher)
        float(rng.poisson(4.0)),                     # hidden_file_writes (higher)
        float(rng.poisson(3.0) + 1),                 # hook_handles (present)
        float(max(0.0, rng.normal(6.0, 3.0))),       # cpu (slightly higher)
        float(max(5.0, rng.normal(55.0, 18.0))),     # mem_mb
        float(rng.poisson(0.6)),                      # new_processes
        float(rng.poisson(25.0) + 1),                 # keystroke_capture_events
        float(rng.poisson(0.8)),                      # net_connections
        float(rng.poisson(3.0)),                      # staging_dir_writes (higher)
    ]


def generate(rows: int, seed: int, infected_ratio: float = 0.4) -> tuple[list[list[float]], list[int]]:
    """Generate ``rows`` samples. Returns (X, y)."""
    rng = np.random.default_rng(seed)
    X: list[list[float]] = []
    y: list[int] = []
    for _ in range(rows):
        if rng.random() < infected_ratio:
            X.append(_infected_sample(rng))
            y.append(1)
        else:
            X.append(_clean_sample(rng))
            y.append(0)
    return X, y


def write_csv(X: list[list[float]], y: list[int], out_path: str) -> None:
    """Write the dataset to CSV with a header and a trailing 'label' column."""
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(FEATURE_NAMES + ["label"])
        for row, lab in zip(X, y):
            w.writerow([round(v, 4) for v in row] + [lab])


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate synthetic IT359 training data.")
    p.add_argument("--rows", type=int, default=2000, help="Number of samples (default 2000).")
    p.add_argument("--infected-ratio", type=float, default=0.4,
                   help="Fraction of infected samples (default 0.4).")
    p.add_argument("--seed", type=int, default=42, help="RNG seed for reproducibility.")
    p.add_argument("--out", default="dataset.csv", help="Output CSV path.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    X, y = generate(args.rows, args.seed, args.infected_ratio)
    write_csv(X, y, args.out)
    n_inf = sum(y)
    print(f"[+] Wrote {len(y)} synthetic samples -> {args.out} "
          f"({n_inf} infected / {len(y) - n_inf} clean)")
    print("[i] NOTE: dataset is 100% synthetic lab data; no real user input.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
