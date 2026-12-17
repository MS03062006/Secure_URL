"""Dataset loading, cleaning, feature building and train/test splitting.

Used by train_model.py and evaluate_model.py so both see exactly the same data.
Label convention everywhere in this project: 1 = phishing, 0 = legitimate.
"""
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, train_test_split

from ml.feature_extraction import FEATURE_NAMES, extract_features, get_hostname


@dataclass
class PreparedData:
    X_train: pd.DataFrame
    X_test: pd.DataFrame
    y_train: pd.Series
    y_test: pd.Series
    split_method: str
    report: dict


def load_dataset(path):
    """Read the CSV (columns: url,label) and clean it.

    Cleaning steps: drop missing/empty URLs, keep only labels 0/1, remove
    duplicate URLs, and remove URLs that appear with conflicting labels.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {path}\n"
            "Create it first with:  python -m ml.prepare_dataset"
        )
    df = pd.read_csv(path)
    df.columns = [str(c).strip().lower() for c in df.columns]
    missing = {"url", "label"} - set(df.columns)
    if missing:
        raise ValueError(f"The dataset must have the columns 'url' and 'label' (missing: {sorted(missing)}).")

    report = {"rows_loaded": int(len(df))}
    df = df[["url", "label"]].dropna()
    report["rows_dropped_missing"] = report["rows_loaded"] - int(len(df))

    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df[df["label"].isin([0, 1])].copy()
    df["label"] = df["label"].astype(int)

    df["_key"] = df["url"].str.lower().str.rstrip("/")
    label_count = df.groupby("_key")["label"].transform("nunique")
    report["rows_conflicting_labels_removed"] = int((label_count > 1).sum())
    df = df[label_count == 1]

    before = len(df)
    df = df.drop_duplicates("_key")
    report["rows_duplicates_removed"] = int(before - len(df))

    df = df[["url", "label"]].reset_index(drop=True)
    report["rows_after_cleaning"] = int(len(df))
    return df, report


def build_feature_frame(df):
    """Turn every URL into a row of numeric features."""
    rows, labels, groups = [], [], []
    unparseable = 0
    for url, label in zip(df["url"], df["label"]):
        try:
            rows.append(extract_features(url))
            groups.append(get_hostname(url))
        except ValueError:
            unparseable += 1
            continue
        labels.append(label)

    X = pd.DataFrame(rows, columns=FEATURE_NAMES)
    missing_values = int(X.isna().sum().sum())
    X = X.fillna(0)  # safety net; extract_features never returns NaN
    y = pd.Series(labels, name="label")
    return X, y, np.asarray(groups), {"rows_unparseable_removed": unparseable,
                                     "missing_feature_values_filled": missing_values}


def split_data(X, y, groups, test_size, seed):
    """Split into train and test sets without leaking information.

    URLs from the same website (hostname) always land on the same side, so the
    test score measures performance on *unseen websites*. If there are too few
    distinct websites, a normal stratified split is used instead.
    """
    if len(np.unique(groups)) >= 20:
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        train_idx, test_idx = next(splitter.split(X, y, groups))
        method = "group split by hostname"
    else:
        train_idx, test_idx = train_test_split(
            np.arange(len(X)), test_size=test_size, random_state=seed, stratify=y)
        method = "stratified split"
    return (X.iloc[train_idx], X.iloc[test_idx],
            y.iloc[train_idx].reset_index(drop=True), y.iloc[test_idx].reset_index(drop=True), method)


def prepare_data(dataset_path, test_size=0.2, seed=42, sample=None):
    df, report = load_dataset(dataset_path)
    if sample and sample < len(df):
        df = df.sample(n=int(sample), random_state=seed).reset_index(drop=True)
        report["sampled_rows"] = int(sample)

    X, y, groups, feature_report = build_feature_frame(df)
    report.update(feature_report)

    if y.nunique() < 2:
        raise ValueError("The dataset needs both phishing (1) and legitimate (0) URLs.")

    X_train, X_test, y_train, y_test, method = split_data(X, y, groups, test_size, seed)
    if y_train.nunique() < 2 or y_test.nunique() < 2:
        raise ValueError("Train or test split has only one class. Use a larger dataset.")

    report.update({
        "rows_used": int(len(X)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "phishing_share_train": round(float(y_train.mean()), 4),
        "phishing_share_test": round(float(y_test.mean()), 4),
    })
    return PreparedData(X_train, X_test, y_train, y_test, method, report)
