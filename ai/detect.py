#!/usr/bin/env python3
"""Score a feature vector or metrics snapshot with the trained model bundle."""

from __future__ import annotations

import argparse
import json
import sys

import numpy as np
import pandas as pd

try:
    import joblib
    _JOBLIB_AVAILABLE = True
except Exception as _exc:  # pragma: no cover
    _JOBLIB_AVAILABLE = False
    _JOBLIB_IMPORT_ERROR = _exc


# Keep in lockstep with generate_dataset.FEATURE_NAMES.
FEATURE_NAMES = [
    "io_write_rate", "hidden_file_writes", "hook_handles", "cpu", "mem_mb",
    "new_processes", "keystroke_capture_events", "net_connections",
    "staging_dir_writes",
]

KEYLOGGER_FILENAME = "sys_input_cache.dat"


def load_bundle(path: str) -> dict:
    """Load the joblib model bundle saved by train_model.py."""
    if not _JOBLIB_AVAILABLE:
        raise RuntimeError(
            f"joblib not installed ({_JOBLIB_IMPORT_ERROR!r}). "
            "`pip install joblib scikit-learn`."
        )
    return joblib.load(path)


def features_from_metrics(snapshot: dict) -> list[float]:
    """Derive an approximate feature vector from a metrics_capture snapshot.

    This is a heuristic bridge: a single JSON snapshot does not contain true
    per-window rates, so we approximate each feature from what the snapshot
    does expose (watched files, loaded modules, process cmdlines, etc.). The
    mapping is intentionally explicit and documented for the report.
    """
    watched = snapshot.get("watched_files", {})
    modules = snapshot.get("loaded_modules", [])
    procs = snapshot.get("processes", [])

    hidden_writes = sum(1 for m in watched.values() if m.get("hidden"))
    staging_writes = sum(
        1 for p in watched
        if any(h in p.lower() for h in ("appdata\\local", "appdata/local", "temp", "/tmp"))
    )
    keylogger_present = any(KEYLOGGER_FILENAME.lower() in p.lower() for p in watched)
    hook_handles = sum(
        1 for m in modules if any(h in m.lower() for h in ("pynput", "keyboard", "pyhook"))
    )
    suspicious_py = sum(
        1 for p in procs
        if "keylogger" in (p.get("cmdline") or "").lower()
        or "pynput" in (p.get("cmdline") or "").lower()
    )

    return [
        float(hidden_writes * 2.0),                        # io_write_rate (approx)
        float(hidden_writes),                              # hidden_file_writes
        float(hook_handles),                               # hook_handles
        float(snapshot.get("cpu_percent") or 0.0),         # cpu
        float(snapshot.get("memory_percent") or 0.0),      # mem_mb (proxy)
        float(max(0, snapshot.get("process_count", 0) - 50)),  # new_processes (rough)
        float(50 if keylogger_present else 0),             # keystroke_capture_events
        float(0),                                          # net_connections (unknown)
        float(staging_writes + suspicious_py),             # staging_dir_writes
    ]


def score_vector(bundle: dict, vector: list[float]) -> dict:
    """Run both models on one feature vector and return a verdict dict."""
    scaler = bundle["scaler"]
    clf = bundle["classifier"]
    iso = bundle["anomaly_detector"]

    # Build a single-row DataFrame with proper feature names so the fitted
    # StandardScaler/model receive the same columns they were trained on.
    x = pd.DataFrame([vector], columns=bundle.get("feature_names", FEATURE_NAMES))
    x_scaled = scaler.transform(x)

    # Supervised probability of the "infected" class (label 1).
    proba = float(clf.predict_proba(x_scaled)[0][list(clf.classes_).index(1)]) \
        if 1 in clf.classes_ else 0.0
    clf_label = int(proba >= 0.5)

    # Unsupervised anomaly: predict() gives 1 (inlier) / -1 (outlier).
    iso_outlier = int(iso.predict(x_scaled)[0] == -1)
    iso_score = float(iso.decision_function(x_scaled)[0])  # lower = more anomalous

    # Combined verdict: infected if either model is confident.
    infected = bool(clf_label == 1 or (iso_outlier and proba >= 0.3))

    return {
        "classifier_infected_probability": round(proba, 4),
        "classifier_label": clf_label,
        "anomaly_outlier": iso_outlier,
        "anomaly_score": round(iso_score, 4),
        "verdict": "INFECTED (keylogger-like behavior)" if infected else "CLEAN",
        "infected": infected,
    }


def _print_verdict(vector: list[float], result: dict) -> None:
    """Pretty-print a single scoring result."""
    print("-" * 60)
    print("features:")
    for name, val in zip(FEATURE_NAMES, vector):
        print(f"   {name:28s} {val}")
    print("result:")
    for k, v in result.items():
        print(f"   {k:34s} {v}")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="IT359 AI keylogger detector (scoring).")
    p.add_argument("--model", default="model.joblib", help="Trained model bundle.")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--features", help="Nine comma-separated feature values.")
    src.add_argument("--metrics", help="metrics_capture.py JSON snapshot to derive features from.")
    src.add_argument("--demo", action="store_true", help="Score built-in clean and infected example vectors.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        bundle = load_bundle(args.model)
    except Exception as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    vectors: list[list[float]] = []
    if args.demo:
        # Example clean and infected vectors (match FEATURE_NAMES order).
        vectors.append([2.0, 0, 0, 3.0, 40, 0, 0, 0, 0])            # clean
        vectors.append([6.5, 4, 3, 7.0, 55, 1, 26, 1, 3])          # infected
    elif args.features:
        parts = [float(x) for x in args.features.split(",")]
        if len(parts) != len(FEATURE_NAMES):
            print(f"[!] expected {len(FEATURE_NAMES)} features, got {len(parts)}",
                  file=sys.stderr)
            return 1
        vectors.append(parts)
    elif args.metrics:
        try:
            with open(args.metrics, "r", encoding="utf-8") as fh:
                snap = json.load(fh)
        except Exception as exc:
            print(f"[!] could not read metrics JSON: {exc}", file=sys.stderr)
            return 1
        vectors.append(features_from_metrics(snap))
    else:
        print("[!] provide one of --demo, --features, or --metrics", file=sys.stderr)
        return 1

    any_infected = False
    for vec in vectors:
        result = score_vector(bundle, vec)
        _print_verdict(vec, result)
        any_infected = any_infected or result["infected"]
    print("-" * 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
