import json

import joblib
import pytest

from ml.feature_extraction import FEATURE_NAMES
from ml.predictor import ModelNotAvailableError, PhishingPredictor, risk_level_for


def test_training_saved_model_and_metrics(trained_paths):
    assert trained_paths["model"].exists()
    saved = json.loads(trained_paths["metrics"].read_text())
    for key in ("accuracy", "precision", "recall", "f1_score", "roc_auc"):
        assert 0.0 <= saved["metrics"][key] <= 1.0
    cm = saved["confusion_matrix"]
    assert cm["true_negative"] + cm["false_positive"] + cm["false_negative"] + cm["true_positive"] == saved["dataset"]["test_rows"]


def test_no_leakage_between_train_and_test(trained_paths):
    d = trained_paths["report"]["dataset"]
    assert d["train_rows"] + d["test_rows"] == d["rows_used"]
    assert d["split_method"] == "group split by hostname"


def test_training_is_reproducible(synthetic_csv, tmp_path):
    from ml.train_model import run_training
    a = run_training(synthetic_csv, tmp_path / "a.pkl", tmp_path / "a.json", n_estimators=20, seed=1, verbose=False)
    b = run_training(synthetic_csv, tmp_path / "b.pkl", tmp_path / "b.json", n_estimators=20, seed=1, verbose=False)
    assert a["metrics"] == b["metrics"]


def test_model_loads_and_stores_feature_names(trained_paths):
    bundle = joblib.load(trained_paths["model"])
    assert bundle["feature_names"] == FEATURE_NAMES


def test_prediction_output_structure_and_direction(trained_paths):
    predictor = PhishingPredictor.load(trained_paths["model"])
    phishy = predictor.predict("http://secure-login-verify.account-update.xyz/login/confirm.php?id=4821&session=3")
    clean = predictor.predict("https://www.mapleriver12.com/about")
    for result in (phishy, clean):
        assert 0.0 <= result["phishing_probability"] <= 1.0
        assert result["risk_level"] in ("Low", "Medium", "High")
        assert result["classification"] in ("Legitimate", "Potentially Phishing")
        assert result["indicators"]
    assert phishy["phishing_probability"] > clean["phishing_probability"]


def test_missing_model_raises_clear_error(tmp_path):
    with pytest.raises(ModelNotAvailableError):
        PhishingPredictor.load(tmp_path / "nope.pkl")


def test_corrupt_model_raises_clear_error(tmp_path):
    bad = tmp_path / "bad.pkl"
    bad.write_bytes(b"not a model")
    with pytest.raises(ModelNotAvailableError):
        PhishingPredictor.load(bad)


@pytest.mark.parametrize("p,level", [(0.0, "Low"), (0.34, "Low"), (0.35, "Medium"), (0.64, "Medium"), (0.65, "High"), (1.0, "High")])
def test_risk_levels(p, level):
    assert risk_level_for(p) == level


def test_dataset_cleaning(tmp_path):
    from ml.dataset_utils import load_dataset
    csv = tmp_path / "d.csv"
    csv.write_text("url,label\nhttps://a.com,0\nhttps://a.com/,0\n,1\nhttps://b.com,1\nhttps://b.com,0\nhttps://c.com,7\nhttps://d.com,1\n")
    df, report = load_dataset(csv)
    assert sorted(df["url"]) == ["https://a.com", "https://d.com"]
    assert report["rows_conflicting_labels_removed"] == 2
    assert report["rows_duplicates_removed"] == 1


def test_dataset_missing_columns_and_file(tmp_path):
    from ml.dataset_utils import load_dataset
    (tmp_path / "x.csv").write_text("link,kind\na,b\n")
    with pytest.raises(ValueError):
        load_dataset(tmp_path / "x.csv")
    with pytest.raises(FileNotFoundError):
        load_dataset(tmp_path / "missing.csv")


def test_brand_rule_raises_lookalike_even_if_model_says_legitimate(trained_paths):
    with_rule = PhishingPredictor.load(trained_paths["model"], use_brand_rule=True)
    without_rule = PhishingPredictor.load(trained_paths["model"], use_brand_rule=False)
    url = "https://www.flipkart.cm"
    plain, final = without_rule.predict(url), with_rule.predict(url)
    assert plain["phishing_probability"] == final["phishing_probability"]  # model score unchanged
    assert final["classification"] == "Potentially Phishing"
    assert final["risk_level"] in ("Medium", "High")
    assert final["decision_note"]
    assert any("brand" in item["title"].lower() for item in final["indicators"])
    assert without_rule.predict("https://www.flipkart.com")["decision_note"] is None
