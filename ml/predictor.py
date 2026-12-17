"""Load the trained model and classify one URL at a time."""
import json
from pathlib import Path

import joblib
import pandas as pd

from ml.explanations import explain
from ml.feature_extraction import FEATURE_NAMES, extract_features

LEGITIMATE = "Legitimate"
PHISHING = "Potentially Phishing"


class ModelNotAvailableError(RuntimeError):
    """Raised when the model file is missing or cannot be used."""


def risk_level_for(probability, low_max=0.35, medium_max=0.65):
    if probability < low_max:
        return "Low"
    if probability < medium_max:
        return "Medium"
    return "High"


def load_metrics(path):
    """Return the saved evaluation report as a dict, or None if it does not exist."""
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


class PhishingPredictor:
    def __init__(self, model, threshold=0.5, risk_low_max=0.35, risk_medium_max=0.65,
                 trained_at=None, use_brand_rule=True):
        self.model = model
        self.use_brand_rule = use_brand_rule
        self.threshold = threshold
        self.risk_low_max = risk_low_max
        self.risk_medium_max = risk_medium_max
        self.trained_at = trained_at
        self._phishing_col = list(model.classes_).index(1)

    @classmethod
    def load(cls, model_path, **options):
        path = Path(model_path)
        if not path.exists():
            raise ModelNotAvailableError(
                "The model has not been trained yet. Run:  python -m ml.train_model")
        try:
            bundle = joblib.load(path)
            model = bundle["model"]
            names = bundle["feature_names"]
        except Exception as exc:  # corrupt or incompatible file
            raise ModelNotAvailableError(
                "The saved model could not be loaded. Train it again with:  python -m ml.train_model"
            ) from exc
        if list(names) != list(FEATURE_NAMES):
            raise ModelNotAvailableError(
                "The saved model uses a different feature set. Train it again with:  python -m ml.train_model")
        return cls(model, trained_at=bundle.get("trained_at"), **options)

    def predict(self, url):
        """Classify a (validated) URL string. The URL is never opened."""
        features = extract_features(url)
        frame = pd.DataFrame([features], columns=FEATURE_NAMES)
        probability = float(self.model.predict_proba(frame)[0][self._phishing_col])
        model_says_phishing = probability >= self.threshold
        rule_hit = self.use_brand_rule and bool(features["is_brand_lookalike"])
        is_phishing = model_says_phishing or rule_hit

        risk = risk_level_for(probability, self.risk_low_max, self.risk_medium_max)
        note = None
        if rule_hit:
            if risk == "Low":
                risk = "Medium"
            note = ("A brand look-alike rule matched this domain, so it is treated as potentially phishing."
                    if not model_says_phishing else
                    "A brand look-alike rule also matched this domain.")
            if not model_says_phishing:
                note += " The model score alone was below the phishing threshold."
        return {
            "classification": PHISHING if is_phishing else LEGITIMATE,
            "phishing_probability": round(probability, 4),
            "risk_level": risk,
            "decision_note": note,
            "indicators": explain(url, features),
            "features": features,
        }
