"""Create dataset/phishing_dataset.csv (columns: url,label) from a public dataset.

Default dataset: PhiUSIIL Phishing URL Dataset (UCI Machine Learning Repository)
    Prasad, A. & Chandra, S. (2024). doi:10.1016/j.cose.2023.103545
    License: CC BY 4.0
    Page: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

Usage:
    python -m ml.prepare_dataset                      # download from UCI, then convert
    python -m ml.prepare_dataset --input some.csv     # convert a CSV you downloaded yourself

Only the URL *text* and the label are kept. No website is visited.
Output label convention: 1 = phishing, 0 = legitimate.
"""
import argparse
import io
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pandas as pd

from config import BASE_DIR, Config

RAW_DIR = BASE_DIR / "dataset" / "raw"
DOWNLOAD_URLS = [
    "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
    "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+website.zip",
]
USER_AGENT = {"User-Agent": "Mozilla/5.0 (college-project dataset download)"}


def download_phiusiil():
    """Download and unzip the dataset into dataset/raw/. Returns the CSV path."""
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for url in DOWNLOAD_URLS:
        print(f"Trying {url}")
        try:
            request = urllib.request.Request(url, headers=USER_AGENT)
            with urllib.request.urlopen(request, timeout=120) as response:
                payload = response.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"  failed: {exc}")
            continue
        if not zipfile.is_zipfile(io.BytesIO(payload)):
            print("  the response was not a zip file")
            continue
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            csv_names = [n for n in archive.namelist() if n.lower().endswith(".csv")]
            if not csv_names:
                print("  no CSV inside the zip")
                continue
            archive.extract(csv_names[0], RAW_DIR)
            return RAW_DIR / csv_names[0]
    return None


def convert(input_path, output_path):
    """Read a raw CSV and write a clean url,label CSV."""
    header = pd.read_csv(input_path, nrows=0)
    columns = {str(c).strip().lower(): c for c in header.columns}
    if "url" not in columns:
        sys.exit("The CSV has no 'URL' column, so it cannot be used.")

    if "label" in columns:
        # PhiUSIIL format: label 1 = legitimate, 0 = phishing
        df = pd.read_csv(input_path, usecols=[columns["url"], columns["label"]])
        df.columns = ["url", "raw_label"]
        df["label"] = 1 - pd.to_numeric(df["raw_label"], errors="coerce")
    elif "type" in columns:
        # Kaggle 'malicious_phish' format: keep only benign and phishing rows
        df = pd.read_csv(input_path, usecols=[columns["url"], columns["type"]])
        df.columns = ["url", "raw_label"]
        kind = df["raw_label"].astype(str).str.strip().str.lower()
        df = df[kind.isin(["benign", "phishing"])].copy()
        df["label"] = (kind[df.index] == "phishing").astype(int)
    else:
        sys.exit("Expected a 'label' column (PhiUSIIL) or a 'type' column (benign/phishing).")

    df = df[["url", "label"]].dropna()
    df["label"] = df["label"].astype(int)
    df = df[df["label"].isin([0, 1])]
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)

    print(f"\nSaved {len(df)} rows to {output_path}")
    print(df["label"].map({0: "legitimate", 1: "phishing"}).value_counts().to_string())


def main():
    parser = argparse.ArgumentParser(description="Prepare dataset/phishing_dataset.csv")
    parser.add_argument("--input", help="Path to a CSV you downloaded yourself.")
    parser.add_argument("--output", default=str(Config.DATASET_PATH))
    args = parser.parse_args()

    source = Path(args.input) if args.input else download_phiusiil()
    if source is None or not Path(source).exists():
        print(
            "\nAutomatic download did not work. Download the dataset manually:\n"
            "  1. Open https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset\n"
            "  2. Click 'Download', unzip it\n"
            "  3. Run:  python -m ml.prepare_dataset --input path\\to\\PhiUSIIL_Phishing_URL_Dataset.csv"
        )
        sys.exit(1)
    convert(source, args.output)


if __name__ == "__main__":
    main()
