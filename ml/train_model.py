"""Train the Random Forest model.

Run from the project folder:
    python -m ml.train_model
"""
import argparse
import json
import platform
from datetime import datetime, timezone
from pathlib import Path

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier

from config import Config
from ml.dataset_utils import prepare_data
from ml.evaluate_model import evaluate
from ml.feature_extraction import FEATURE_NAMES


def run_training(dataset_path, model_path, metrics_path, n_estimators=150,
                 test_size=0.2, seed=42, sample=None, verbose=True):
    """Full pipeline: load -> clean -> features -> split -> train -> evaluate -> save."""
    def log(message):
        if verbose:
            print(message, flush=True)

    log("1/5 Loading and cleaning the dataset...")
    log("2/5 Extracting URL features (this can take a minute for large datasets)...")
    data = prepare_data(dataset_path, test_size=test_size, seed=seed, sample=sample)
    log(f"    Train rows: {data.report['train_rows']}  |  Test rows: {data.report['test_rows']}  "
        f"({data.split_method})")

    log("3/5 Training the Random Forest...")
    model = RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=seed,
    )
    model.fit(data.X_train, data.y_train)

    log("4/5 Evaluating on the held-out test set...")
    result = evaluate(model, data.X_test, data.y_test)

    importance = sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda p: p[1], reverse=True)
    trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    log("5/5 Saving the model and metrics...")
    bundle = {
        "model": model,
        "feature_names": list(FEATURE_NAMES),
        "trained_at": trained_at,
        "sklearn_version": sklearn.__version__,
        "data_config": {"test_size": test_size, "seed": seed, "sample": sample},
    }
    model_path = Path(model_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, model_path, compress=3)

    report = {
        "trained_at": trained_at,
        "environment": {"python": platform.python_version(), "scikit_learn": sklearn.__version__},
        "dataset": {"file": Path(dataset_path).name, "split_method": data.split_method, **data.report},
        "model": {"type": "RandomForestClassifier", "n_estimators": n_estimators,
                  "min_samples_leaf": 2, "class_weight": "balanced", "random_seed": seed,
                  "num_features": len(FEATURE_NAMES)},
        "metrics": result["metrics"],
        "confusion_matrix": result["confusion_matrix"],
        "feature_importance": [{"feature": name, "importance": round(float(value), 4)}
                               for name, value in importance[:10]],
    }
    metrics_path = Path(metrics_path)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    with open(metrics_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)

    if verbose:
        print("\n" + result["classification_report"])
        print("Confusion matrix:", result["confusion_matrix"])
        print("Metrics:", result["metrics"])
        print(f"\nModel saved to   {model_path}")
        print(f"Metrics saved to {metrics_path}")
    return report


def main():
    parser = argparse.ArgumentParser(description="Train the phishing URL Random Forest model.")
    parser.add_argument("--dataset", default=str(Config.DATASET_PATH))
    parser.add_argument("--model-out", default=str(Config.MODEL_PATH))
    parser.add_argument("--metrics-out", default=str(Config.METRICS_PATH))
    parser.add_argument("--n-estimators", type=int, default=Config.N_ESTIMATORS)
    parser.add_argument("--test-size", type=float, default=Config.TEST_SIZE)
    parser.add_argument("--seed", type=int, default=Config.RANDOM_SEED)
    parser.add_argument("--sample", type=int, default=None,
                        help="Use only N random rows (quick trial runs).")
    args = parser.parse_args()
    try:
        run_training(args.dataset, args.model_out, args.metrics_out, args.n_estimators,
                     args.test_size, args.seed, args.sample)
    except (FileNotFoundError, ValueError) as exc:
        raise SystemExit(f"\nTraining stopped: {exc}")


if __name__ == "__main__":
    main()
