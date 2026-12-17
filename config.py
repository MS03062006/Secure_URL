"""Central settings for the Phishing URL Detection System.

Every path and threshold lives here so that nothing is hard-coded elsewhere.
Environment variables can override the file locations (useful for testing).
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    # Flask
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-before-deploying")
    MAX_CONTENT_LENGTH = 8 * 1024  # reject request bodies larger than 8 KB

    # Files
    DATASET_PATH = Path(os.environ.get("DATASET_PATH", BASE_DIR / "dataset" / "phishing_dataset.csv"))
    MODEL_PATH = Path(os.environ.get("MODEL_PATH", BASE_DIR / "models" / "phishing_model.pkl"))
    METRICS_PATH = Path(os.environ.get("METRICS_PATH", BASE_DIR / "models" / "metrics.json"))

    # URL validation
    MAX_URL_LENGTH = 2048

    # Machine learning (training)
    RANDOM_SEED = 42
    TEST_SIZE = 0.2
    N_ESTIMATORS = 150

    # Prediction rules
    PHISHING_THRESHOLD = 0.5   # probability >= this -> "Potentially Phishing"
    RISK_LOW_MAX = 0.35        # probability below this -> Low risk
    RISK_MEDIUM_MAX = 0.65     # below this -> Medium risk, otherwise High
    USE_BRAND_RULE = True      # also flag domains that imitate well-known brands (see ml/feature_extraction.py)

    # In-memory scan list (temporary, resets when the server restarts)
    MAX_STORED_SCANS = 500
