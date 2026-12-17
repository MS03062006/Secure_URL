"""Shared test fixtures.

The tests train a tiny model on SYNTHETIC URLs generated here. This data exists
only to check that the code works. It is never used for the real model.
"""
import random
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ml.train_model import run_training  # noqa: E402


def make_synthetic_rows(n_each=300, seed=7):
    rng = random.Random(seed)
    words = ["maple", "river", "stone", "cloud", "lemon", "tiger", "orbit", "pixel", "amber", "delta"]
    rows = []
    for i in range(n_each):
        site = f"{rng.choice(words)}{rng.choice(words)}{i}"
        rows.append((f"https://www.{site}.com/{rng.choice(['about', 'blog/post', 'products/item'])}", 0))
        keyword = rng.choice(["login", "verify", "secure", "update", "account"])
        host = rng.choice([
            f"{keyword}-{site}-secure.xyz",
            f"{rng.randint(10, 250)}.{rng.randint(0, 250)}.{rng.randint(0, 250)}.{rng.randint(1, 250)}",
            f"{site}.{keyword}.verify-account.top",
        ])
        rows.append((f"http://{host}/{keyword}/confirm.php?id={rng.randint(1000, 99999)}&session={i}", 1))
    return rows


@pytest.fixture(scope="session")
def synthetic_csv(tmp_path_factory):
    path = tmp_path_factory.mktemp("data") / "synthetic.csv"
    pd.DataFrame(make_synthetic_rows(), columns=["url", "label"]).to_csv(path, index=False)
    return path


@pytest.fixture(scope="session")
def trained_paths(tmp_path_factory, synthetic_csv):
    folder = tmp_path_factory.mktemp("model")
    model_path, metrics_path = folder / "model.pkl", folder / "metrics.json"
    report = run_training(synthetic_csv, model_path, metrics_path, n_estimators=30, seed=42, verbose=False)
    return {"model": model_path, "metrics": metrics_path, "report": report}


@pytest.fixture()
def client(trained_paths):
    from app import create_app
    app = create_app({"TESTING": True, "MODEL_PATH": trained_paths["model"],
                      "METRICS_PATH": trained_paths["metrics"]})
    return app.test_client()
