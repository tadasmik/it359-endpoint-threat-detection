#!/usr/bin/env python3
"""Train IsolationForest and RandomForest models; save a joblib bundle."""

from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd

# scikit-learn components. Imported at module top so a missing dependency is an
# obvious, early failure with a clear message (handled in main()).
try:
    import joblib
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.metrics import (
        accuracy_score,
        classification_report,
        confusion_matrix,
        precision_score,
        recall_score,
    )
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler
    _SKLEARN_AVAILABLE = True
except Exception as _exc:  # pragma: no cover
    _SKLEARN_AVAILABLE = False
    _SKLEARN_IMPORT_ERROR = _exc


def load_data(path: str) -> tuple[pd.DataFrame, pd.Series, list[str]]:
    """Load the dataset CSV into (X, y, feature_names)."""
    df = pd.read_csv(path)
    if "label" not in df.columns:
        raise ValueError("dataset is missing the required 'label' column")
    feature_names = [c for c in df.columns if c != "label"]
    X = df[feature_names]
    y = df["label"].astype(int)
    return X, y, feature_names


def train(X: pd.DataFrame, y: pd.Series, feature_names: list[str], seed: int = 42) -> dict:
    """Train both models and print evaluation metrics. Returns a model bundle."""
    # Standardize features (helps IsolationForest; harmless for trees).
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=0.25, random_state=seed, stratify=y
    )

    # -- Supervised: RandomForest -----------------------------------------
    clf = RandomForestClassifier(
        n_estimators=200, max_depth=None, random_state=seed, n_jobs=-1
    )
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)

    print("\n=== SUPERVISED: RandomForestClassifier ===")
    print(f"accuracy : {accuracy_score(y_test, y_pred):.4f}")
    print(f"precision: {precision_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"recall   : {recall_score(y_test, y_pred, zero_division=0):.4f}")
    print("confusion matrix [rows=true 0/1, cols=pred 0/1]:")
    print(confusion_matrix(y_test, y_pred))
    print(classification_report(y_test, y_pred, zero_division=0))

    # Feature importances help explain WHY the model flags something.
    importances = sorted(
        zip(feature_names, clf.feature_importances_), key=lambda t: t[1], reverse=True
    )
    print("top feature importances:")
    for name, imp in importances:
        print(f"   {name:28s} {imp:.4f}")

    # -- Unsupervised: IsolationForest ------------------------------------
    # Train on CLEAN samples only, so it models "normal" and flags the rest.
    X_train_clean = X_train[y_train.values == 0]
    contamination = float(np.clip(y.mean(), 0.01, 0.5))
    iso = IsolationForest(
        n_estimators=200, contamination=contamination, random_state=seed, n_jobs=-1
    )
    iso.fit(X_train_clean)

    # IsolationForest.predict: 1 = inlier (normal), -1 = outlier (anomaly).
    iso_pred_raw = iso.predict(X_test)
    iso_pred = (iso_pred_raw == -1).astype(int)  # map to 1=anomaly/infected
    print("\n=== UNSUPERVISED: IsolationForest (evaluated vs. labels) ===")
    print(f"accuracy : {accuracy_score(y_test, iso_pred):.4f}")
    print(f"precision: {precision_score(y_test, iso_pred, zero_division=0):.4f}")
    print(f"recall   : {recall_score(y_test, iso_pred, zero_division=0):.4f}")
    print("confusion matrix [rows=true 0/1, cols=pred 0/1]:")
    print(confusion_matrix(y_test, iso_pred))

    return {
        "scaler": scaler,
        "classifier": clf,
        "anomaly_detector": iso,
        "feature_names": feature_names,
        "metadata": {
            "model_type": "IT359 keylogger detector",
            "contamination": contamination,
            "seed": seed,
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Train IT359 AI threat-detection models.")
    p.add_argument("--data", default="dataset.csv", help="Input dataset CSV.")
    p.add_argument("--out", default="model.joblib", help="Output model bundle path.")
    p.add_argument("--seed", type=int, default=42, help="Random seed.")
    return p


def main(argv: list[str] | None = None) -> int:
    if not _SKLEARN_AVAILABLE:
        print(f"[!] scikit-learn/joblib not installed ({_SKLEARN_IMPORT_ERROR!r}). "
              "`pip install scikit-learn joblib pandas numpy`.", file=sys.stderr)
        return 1
    args = _build_parser().parse_args(argv)
    try:
        X, y, feature_names = load_data(args.data)
    except Exception as exc:
        print(f"[!] Could not load data: {exc}", file=sys.stderr)
        return 1
    bundle = train(X, y, feature_names, seed=args.seed)
    joblib.dump(bundle, args.out)
    print(f"\n[+] Saved model bundle -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
