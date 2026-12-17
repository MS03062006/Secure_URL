# Phishing URL Detection System Using Machine Learning

A Flask web application that estimates whether a URL looks like phishing. A Random Forest
model reads **only the text of the URL** (length, domain, subdomains, keywords, symbols...).
The submitted link is never opened, visited, scraped or executed.

> **Important:** no URL can be guaranteed safe. The app reports an estimate ("Legitimate" or
> "Potentially Phishing") plus a risk level, never a promise of safety.

**Current status:** core system complete (frontend, backend, ML, dashboard with temporary
in-memory data, tests). **No database yet.** Scan history, login and stored statistics are a
planned later phase (see [Adding a database later](#adding-a-database-later)).

---

## 1. Abstract
Phishing websites imitate trusted services to steal credentials and personal data. This
project builds a web-based detector that classifies a URL using a Random Forest model trained
on a public labelled dataset. Features are extracted from the URL string alone, so analysis
is fast and safe. The application shows the classification, the model's phishing probability,
a risk level and a plain-language list of the URL characteristics that were observed.
Evaluation uses a held-out test set in which URLs from the same website never appear in both
training and testing.

## 2. Problem statement
Fake login links are easy to create and hard for ordinary users to recognise. Blocklists miss
new sites and hand-written rules are easy to bypass. Users need a quick, safe way to judge a
link before opening it.

## 3. Objectives
- Classify a URL as Legitimate or Potentially Phishing with a trained ML model.
- Analyze the URL text only, without contacting the address.
- Show a risk level and the reasons behind each result.
- Report real evaluation metrics (accuracy, precision, recall, F1-score, confusion matrix).

## 4. Existing system and proposed system
**Existing approaches:** blocklists (only known sites), fixed hand-written rules (easy to evade),
manual inspection (needs expertise).
**Proposed system:** validate the URL, extract 28 numeric features, score it with a Random
Forest, and explain the result. The model learns patterns from data rather than relying on a list.

## 5. System architecture
```
Browser (HTML / CSS / JS / Bootstrap / Chart.js)
   |  POST /api/analyze  {"url": "..."}
   v
Flask app (app.py)
   |-- services/url_validator.py     validate + normalize (text only)
   |-- ml/predictor.py               load model, predict
   |      |-- ml/feature_extraction.py   URL text -> 28 numbers
   |      |-- ml/explanations.py         observed characteristics in plain language
   |      '-- models/phishing_model.pkl  trained Random Forest (Joblib)
   '-- services/scan_store.py        temporary in-memory scan list (dashboard)
```

## 6. Technology stack
Python 3.12, Flask, scikit-learn (Random Forest), Pandas, NumPy, Joblib, pytest,
HTML5, CSS3, JavaScript, Bootstrap 5.3, Chart.js 4.

## 7. Project structure
```
phishing-url-detection/
├── app.py                    Flask app: pages + JSON APIs
├── config.py                 paths, thresholds, random seed
├── requirements.txt
├── dataset/                  phishing_dataset.csv is created by you (step 4)
├── models/                   phishing_model.pkl + metrics.json are created by training
├── ml/
│   ├── feature_extraction.py   28 URL features (same code for training and prediction)
│   ├── dataset_utils.py        load, clean, build features, leak-free split
│   ├── prepare_dataset.py      download/convert the public dataset
│   ├── check_dataset.py        look for shortcuts/bias in the dataset, probe example links
│   ├── train_model.py          train Random Forest, save model + metrics
│   ├── evaluate_model.py       metrics (accuracy, precision, recall, F1, confusion matrix)
│   ├── predictor.py            load model and predict one URL
│   └── explanations.py         plain-language reasons
├── services/
│   ├── url_validator.py        validation + normalization
│   └── scan_store.py           in-memory store behind a replaceable interface
├── templates/                  base, index, dashboard, about, error
├── static/                     css/style.css, js/main.js, js/dashboard.js
└── tests/                      validator, features, model, store, routes (pytest)
```

## 8. Installation (Windows 11 + VS Code)
Open the project folder in VS Code and use its terminal (PowerShell):
```powershell
py -3.12 -m venv venv
venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```
If activation is blocked, run once:
`Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned`

## 9. Execution
Run every command from the project folder with `(venv)` active.

**Step 4. Create the dataset** (needs internet, about 50 MB download):
```powershell
python -m ml.prepare_dataset
```
If the automatic download fails, the script prints manual steps: download the CSV from the UCI
page, then run `python -m ml.prepare_dataset --input path\to\PhiUSIIL_Phishing_URL_Dataset.csv`.

**Step 5. Train the model** (a few minutes for the full dataset):
```powershell
python -m ml.train_model
```
For a quick trial first: `python -m ml.train_model --sample 20000`.
This prints the real metrics and writes `models/phishing_model.pkl` and `models/metrics.json`.

**Step 6. Start the web app:**
```powershell
python app.py
```
Open http://127.0.0.1:5000. (The page loads Bootstrap, Chart.js and fonts from CDNs, so
internet access is needed in the browser.)

**Step 7. Run the tests:**
```powershell
python -m pytest -q
```
The tests train a tiny model on synthetic URLs generated during the test run. That data is
only for checking the code and is never used for the real model.

Optional: `python -m ml.evaluate_model` re-evaluates the saved model on the same test split.
Optional: `python -m ml.check_dataset` compares phishing and legitimate URLs in your dataset
(https share, `www.` share, paths...) and warns about shortcuts the model could learn. It also
shows how the saved model treats a few example links.

**Retrain after updating the code.** If you replaced an older copy of this project, run
`python -m ml.train_model` again. The app refuses to load a model trained with a different feature list.

## 10. Machine learning methodology
1. **Load** `dataset/phishing_dataset.csv` (`url`, `label`; 1 = phishing, 0 = legitimate).
2. **Clean:** drop missing/empty URLs, keep labels 0/1, remove duplicate URLs, remove URLs that
   appear with conflicting labels. Unparseable URLs are dropped and counted.
3. **Features:** 28 numbers per URL (see `FEATURE_NAMES` in `ml/feature_extraction.py`), for example
   URL length, hostname length, dots, subdomains, HTTPS, IP-address host, special characters,
   path segments, query parameters, shortening service, suspicious keywords, entropy.
4. **Split:** 80/20 with seed 42. URLs from the same hostname stay on the same side
   (group split), which prevents the model from being tested on websites it trained on.
5. **Train:** `RandomForestClassifier(n_estimators=150, min_samples_leaf=2, class_weight="balanced", random_state=42)`.
   No hyperparameter tuning on the test set.
6. **Evaluate on the test set only:** accuracy, precision, recall, F1-score, ROC AUC,
   confusion matrix. Phishing is the positive class.
7. **Save** with Joblib. The saved file records the feature list; the app refuses to load a model
   trained with a different feature set.

**Pasting defanged links:** links written the safe way for sharing, such as `hxxps://example[.]com`,
are converted to normal URLs before analysis (still never opened).

**Brand look-alike rule (hybrid decision):** a pure URL-shape model can miss typosquats such as
`flipkart.cm`, because that URL looks "normal" (https, www, short). So the app also has a transparent
rule: if the domain imitates a well-known brand name (list in `BRANDS` in `ml/feature_extraction.py`)
but is not one of that brand's official domains, the result is raised to *Potentially Phishing* with at
least Medium risk, and the result page says the rule did it. The model's own score is always shown
unchanged. The rule covers only the brands in the list, and can be switched off with
`USE_BRAND_RULE = False` in `config.py`. It can also flag a genuine but unlisted country domain of a brand.
The same check is also one of the model's 28 input features (`is_brand_lookalike`).

**About the probability:** the "phishing probability" is the Random Forest's vote share. It is
shown as a model score, not as a calibrated guarantee.

**Risk levels** (set in `config.py`): below 0.35 Low, 0.35 to 0.65 Medium, 0.65 and above High.
A URL is labelled Potentially Phishing when the probability is 0.5 or higher.

## 11. Dataset information
PhiUSIIL Phishing URL Dataset, UCI Machine Learning Repository: 235,795 URLs
(134,850 legitimate, 100,945 phishing), CC BY 4.0.
Prasad, A. & Chandra, S. (2024). doi:10.1016/j.cose.2023.103545
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
Only the URL text and the label are used.

**Be honest about scores in your report.** URL-only models on this dataset can score very high
because legitimate and phishing URLs in public datasets differ in style from each other.
Report the numbers you actually obtain from `models/metrics.json` and mention this limitation.
Real-world performance on new links is likely lower.

## 12. Security and safety measures
- The URL string is parsed, never fetched. No DNS lookups, no HTTP requests, no scraping.
- Only `http://` and `https://` URLs are accepted; `javascript:`, `file:`, `ftp:` etc. are rejected.
- Length limits (2048 characters per URL, 8 KB per request); control characters and spaces rejected.
- Results are written to the page with `textContent`, not as HTML, which prevents script injection.
- Content-Security-Policy and other security headers on every response.
- Errors are returned as safe messages; internal details are only written to the server log.
- Scans are kept in memory only (long URLs shortened) and are lost on restart. No personal data is stored.
- Model files are loaded with Joblib (pickle). Only load model files you trained yourself.

## 13. Screenshots
Add your own screenshots here after you run the app (Home, Result, Dashboard, About).

## 14. Adding a database later
The app talks to a `ScanStore` interface (`services/scan_store.py`), not to a list. To add storage:
1. Write a class such as `SQLiteScanStore(ScanStore)` implementing `add_scan`, `get_recent`,
   `get_stats` and `clear`.
2. In `app.py`, change the single line `app.extensions["scan_store"] = InMemoryScanStore(...)`.
3. Add the new History page, delete/clear actions and login in that phase.

## 15. Future enhancements
Persistent scan history; user accounts; probability calibration; comparison with other
classifiers; additional features such as domain age (would require network lookups, so it
needs a careful safety design); retraining on fresh data; browser extension.

## 16. Conclusion
The system shows an end-to-end machine learning application: data cleaning, feature
engineering, leak-free evaluation, model persistence, a validated web API and a clear user
interface, while staying safe by analyzing URL text only.

---
*Author: add your name, college and guide details here.*
