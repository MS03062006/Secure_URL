"""Inspect the dataset for hidden shortcuts before (or after) training.

    python -m ml.check_dataset

A model can score very high by learning a shortcut, for example "legitimate URLs
almost always start with https://www." instead of learning real phishing patterns.
This script compares the two classes on simple URL properties and warns when they
differ strongly. It also tests a few example links with the saved model, if one exists.
"""
import argparse
from urllib.parse import urlsplit

import pandas as pd

from config import Config
from ml.dataset_utils import build_feature_frame, load_dataset
from ml.predictor import ModelNotAvailableError, PhishingPredictor

PROBE_URLS = [
    "https://www.flipkart.com",
    "https://www.flipkart.cm",
    "https://www.wikipedia.org",
    "http://paypa1-secure-login.xyz/verify/account.php",
    "https://www.google.com",
    "https://www.g00gle-support.top",
]


def _host(url):
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def main():
    parser = argparse.ArgumentParser(description="Check the dataset for shortcuts and class differences.")
    parser.add_argument("--dataset", default=str(Config.DATASET_PATH))
    parser.add_argument("--sample", type=int, default=60000, help="Rows to inspect (default 60000).")
    args = parser.parse_args()

    try:
        df, report = load_dataset(args.dataset)
    except (FileNotFoundError, ValueError) as exc:
        raise SystemExit(f"\nDataset check stopped: {exc}")

    print("\nCleaning report:")
    for key, value in report.items():
        print(f"  {key}: {value}")

    if args.sample and args.sample < len(df):
        df = df.sample(n=args.sample, random_state=Config.RANDOM_SEED).reset_index(drop=True)
    X, y, _, _ = build_feature_frame(df)
    hosts = df["url"].map(_host).iloc[: len(X)].reset_index(drop=True)
    names = {0: "legitimate", 1: "phishing"}

    rows = {}
    for label in (0, 1):
        mask = y == label
        rows[names[label]] = {
            "URLs inspected": int(mask.sum()),
            "% using https": round(100 * X.loc[mask, "is_https"].mean(), 1),
            "% host starts with www.": round(100 * hosts[mask].str.startswith("www.").mean(), 1),
            "% with a path (/...)": round(100 * (X.loc[mask, "num_path_segments"] > 0).mean(), 1),
            "% with a query (?...)": round(100 * (X.loc[mask, "num_query_params"] > 0).mean(), 1),
            "% IP-address host": round(100 * X.loc[mask, "has_ip_address"].mean(), 1),
            "% brand look-alike": round(100 * X.loc[mask, "is_brand_lookalike"].mean(), 2),
            "average URL length": round(X.loc[mask, "url_length"].mean(), 1),
        }
    table = pd.DataFrame(rows)
    print("\nClass comparison (sample):\n")
    print(table.to_string())

    print("\nMost common domain endings:")
    for label in (0, 1):
        tlds = hosts[y == label].str.rsplit(".", n=1).str[-1].value_counts(normalize=True).head(6)
        print(f"  {names[label]}: " + ", ".join(f".{t} {100 * v:.1f}%" for t, v in tlds.items()))

    print("\nWarnings:")
    warned = False
    for key in ("% using https", "% host starts with www.", "% with a path (/...)", "% with a query (?...)"):
        gap = abs(table.loc[key, "legitimate"] - table.loc[key, "phishing"])
        if gap >= 40:
            warned = True
            print(f"  - '{key}' differs by {gap:.0f} points between the classes. The model may use this as a "
                  "shortcut, so test scores can look better than real-world performance.")
    if not warned:
        print("  none of the simple checks showed a very large gap.")

    print("\nExample links with the saved model:")
    try:
        predictor = PhishingPredictor.load(Config.MODEL_PATH, use_brand_rule=False)
        ruled = PhishingPredictor.load(Config.MODEL_PATH, use_brand_rule=True)
    except ModelNotAvailableError as exc:
        print(f"  (skipped) {exc}")
        return
    print(f"  {'URL':50} {'model score':>12}   {'final result (with brand rule)'}")
    for url in PROBE_URLS:
        plain, final = predictor.predict(url), ruled.predict(url)
        print(f"  {url:50} {plain['phishing_probability']:>12.3f}   {final['classification']} / {final['risk_level']}")


if __name__ == "__main__":
    main()
