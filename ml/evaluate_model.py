"""Model evaluation.

Run on its own to re-evaluate the saved model on the same held-out test set:
    python -m ml.evaluate_model
"""
import argparse
import json
from datetime import datetime, timezone

import joblib
from sklearn.metrics import (accuracy_score, brier_score_loss, classification_report,
                             confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)

from config import Config
from ml.dataset_utils import prepare_data


def evaluate(model, X_test, y_test):
    """Compute real metrics on held-out data. Positive class = phishing (1)."""
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, list(model.classes_).index(1)]
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    return {
        "metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_proba)), 4),
            "brier_score": round(float(brier_score_loss(y_test, y_proba)), 4),
        },
        "confusion_matrix": {"true_negative": int(tn), "false_positive": int(fp),
                             "false_negative": int(fn), "true_positive": int(tp)},
        "classification_report": classification_report(
            y_test, y_pred, target_names=["Legitimate", "Phishing"], zero_division=0),
    }


def main():
    parser = argparse.ArgumentParser(description="Re-evaluate the saved model on the held-out test set.")
    parser.add_argument("--dataset", default=str(Config.DATASET_PATH))
    parser.add_argument("--model", default=str(Config.MODEL_PATH))
    parser.add_argument("--metrics-out", default=str(Config.METRICS_PATH))
    args = parser.parse_args()

    try:
        bundle = joblib.load(args.model)
        cfg = bundle["data_config"]
        data = prepare_data(args.dataset, cfg["test_size"], cfg["seed"], cfg.get("sample"))
    except (OSError, FileNotFoundError, ValueError, KeyError) as exc:
        raise SystemExit(f"\nEvaluation stopped: {exc}\nTrain the model first with:  python -m ml.train_model")
    result = evaluate(bundle["model"], data.X_test, data.y_test)

    print(result["classification_report"])
    print("Confusion matrix:", result["confusion_matrix"])
    print("Metrics:", result["metrics"])

    try:
        with open(args.metrics_out, encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, ValueError):
        report = {}
    report.update({"metrics": result["metrics"], "confusion_matrix": result["confusion_matrix"],
                   "evaluated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    with open(args.metrics_out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print(f"Saved metrics to {args.metrics_out}")


if __name__ == "__main__":
    main()
