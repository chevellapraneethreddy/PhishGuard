# PhishGuard — Day 1 Setup, Dataset, Architecture & Baseline Metrics

## 1. Day 1 Architecture

Day 1 establishes the offline-safe, explainable URL phishing detection backend:

```text
Client Request (POST /api/v1/check)
   │
   ▼
FastAPI Route (backend/app/api/routes.py)
   │
   ├─► Safe URL Validator & Normalizer (backend/app/ml/url_validator.py)
   │      - Lexical checks only (http/https, <=2048 chars, valid host/port, IDNA Punycode)
   │      - Canonicalizes standard IPv4, bracketed IPv6, and obfuscated decimal/hex/octal IPv4
   │      - Zero DNS lookups, zero outbound HTTP requests
   │
   ├─► Lexical & Structural Feature Extractor (backend/app/ml/features.py)
   │      - 12 deterministic URL features
   │
   ├─► ML Predictor & Independent IP Policy (backend/app/ml/predictor.py, explainer.py)
   │      - scikit-learn GradientBoostingClassifier (models/phishing_rf_v1.joblib)
   │      - Thresholds: >= 0.70 phishing | 0.40–0.69 suspicious | < 0.40 legitimate
   │      - Independent IP-host risk floor (>= 0.55 bare IP, >= 0.75 HTTP path/keyword IP)
   │      - Explanations clearly tagged [Heuristic] vs [Model Feature]
   │
   └─► SQLite Persistence (backend/app/database/db.py, models.py)
          - Stores scan history (verdict, score, model version, reasons, features)
```

## 2. Dataset Provenance & Quality Correction

- **Collection Date (UTC):** `2026-12-16T08:57:09.729190+00:00`
- **Random Seed:** `42`
- **Phishing Sources (`10,000` sampled from `788,320` valid unique URLs):**
  - **OpenPhish Community Feed** (`https://openphish.com/feed.txt`): `300` valid unique URLs.
  - **Phishing.Database Active Links** (`https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt`): `788,020` valid unique URLs (`955` malformed/invalid and `79` duplicates dropped).
- **Benign Sources (`10,000` sampled across diverse public sources; `7,554` with deep paths, `825` with query parameters):**
  - **Wikipedia External Links API** (`https://en.wikipedia.org/w/api.php`): `5,150` real-world external URLs spanning news, government, education, libraries, and businesses.
  - **Public Documentation & Business XML Sitemaps**: `1,941` URLs across `fastapi.tiangolo.com`, `kubernetes.io`, `pytorch.org`, `docs.docker.com`, `www.postgresql.org`, `www.cloudflare.com`, `www.shopify.com`, `www.elastic.co`, `www.mongodb.com`, and `www.redhat.com`.
  - **Developer & Academic APIs** (Hacker News Firebase API, StackExchange API, arXiv API): `650` real developer, Q&A, business, and academic URLs.
  - **Tranco Top-1M** (`https://tranco-list.eu/top-1m.csv.zip`): `2,259` ranked root domains formatted as `https://<domain>/`.
- **Leakage Prevention & Out-of-Sample Evaluation:**
  - `1,727` benign candidates overlapping with the full phishing domain/group set (or excluded evaluation domains `python.org`, `github.com`, `mozilla.org`) were removed.
  - Split using `StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)` grouped by registrable domain (or IP literal):
    - **Train:** `16,000` rows (`8,000` phishing, `8,000` benign; `7,934` unique domain groups).
    - **Held-out Test:** `4,000` rows (`2,000` phishing, `2,000` benign; `1,983` unique domain groups).
    - **Group overlap between train and test:** `0`.

## 3. Investigation of Deep-URL False Positives

- **Initial Issue (`rf-baseline-v1.0.0`):** When benign training data consisted 100% of bare Tranco root domains (`https://<domain>/`), benign training `url_length` had median `21.0` and 95th percentile `29.0`, and `is_https` had mean `1.0`. The initial Random Forest relied heavily on `url_length` (`0.3598`), `url_entropy` (`0.2060`), and `dot_count` (`0.1281`), causing deep legitimate URLs such as `https://docs.python.org/3/library/urllib.parse.html` (`1.0`, phishing) and `https://developer.mozilla.org/en-US/docs/Web/JavaScript` (`0.9999`, phishing) to fail completely.
- **After Dataset Improvement (`gb-baseline-v1.1.0`):** Incorporating `7,554` real deep-path benign URLs and `825` query-parameter benign URLs raised benign training `url_length` p95 from `29.0` to `105.0` and `url_entropy` p95 from `4.01` to `4.76`. On unseen evaluation domains:
  - `https://docs.python.org/3/library/urllib.parse.html`: `1.0` (`phishing`) -> `0.1861` (`legitimate`)
  - `https://developer.mozilla.org/en-US/docs/Web/JavaScript`: `0.9999` (`phishing`) -> `0.2867` (`legitimate`)
  - `https://github.com/`: `0.0264` (`legitimate`) -> `0.0913` (`legitimate`)
  - `https://www.python.org/`: `0.3061` (`legitimate`) -> `0.5132` (`suspicious`) — investigated and traced to Tranco domains lacking `www.` prefixes (`subdomain_count=1` & `url_length<30` had `99` benign vs `341` phishing rows in training).

## 4. Before-and-After Held-Out Test Metrics

| Metric | Initial Baseline (`rf-baseline-v1.0.0`) | Updated Baseline (`gb-baseline-v1.1.0`) |
| --- | --- | --- |
| Benign Corpus | 10,000 Tranco root domains | 10,000 mixed (7,554 deep paths, 825 queries) |
| Test Samples | 4,000 (0 group overlap) | 4,000 (0 group overlap) |
| Accuracy | `0.9667` | `0.8357` |
| Precision | `0.9859` | `0.8400` |
| Recall | `0.9470` | `0.8295` |
| F1 Score | `0.9661` | `0.8347` |
| ROC-AUC | `0.9897` | `0.9244` |
| Confusion Matrix `[[TN, FP], [FN, TP]]` | `[[1973, 27], [106, 1894]]` | `[[1684, 316], [341, 1659]]` |

*(Note: Initial metrics were artificially elevated because root-only benign URLs made path length a trivial class separator. The updated metrics reflect genuine generalization difficulty when both benign and phishing URLs contain deep paths and query parameters.)*

## 5. Known Limitations & Release Audit (`v1.1.0-day1`)

### Release Audit Verification
- **Dataset provenance & zero leakage:** Verified `16,000` training rows (`7,934` domain groups) and `4,000` held-out test rows (`1,983` domain groups) with **`0` shared URLs, `0` shared hostnames, and `0` shared registrable domain groups**. No separate validation split file is created because standard default hyperparameters (`GradientBoostingClassifier(n_estimators=100, learning_rate=0.1, max_depth=3, random_state=42)`) were used without validation/test hyperparameter search.
- **No test-set threshold tuning:** Classification thresholds (`0.40` suspicious, `0.70` phishing) and IP-host policy floors (`0.55` bare IP, `0.75` HTTP path/keyword IP) are fixed policy constants defined in `backend/app/config.py`, `backend/app/ml/train.py`, and `backend/app/ml/predictor.py`; they were never tuned against `test.csv`.
- **Reproducibility:** Re-running `train_and_evaluate()` against `datasets/processed/train.csv` and `test.csv` produces bit-for-bit identical evaluation metrics and feature importances (`accuracy=0.8357`, `precision=0.8400`, `recall=0.8295`, `f1_score=0.8347`, `roc_auc=0.9244`, confusion matrix `[[1684, 316], [341, 1659]]`).
- **F1 Benchmark Gap (Unresolved):** The current realistic held-out F1 score of **`0.8347`** does **not** achieve a `0.92` F1 target. Lexical-only URL features on mixed deep-path/query benign and phishing corpora incur both false positives (`316`) and false negatives (`341`) that require Day 2+ signals (e.g., WHOIS/domain age, DNS/TLS metadata, and `www.` homepage crawl coverage).

### Known Limitations
1. **Short `www.` homepage elevation (`https://www.python.org/` -> `suspicious`, `0.5132`):** Tranco strips `www.` from domains, while public phishing feeds include short `www.`/subdomained URLs (`99` benign vs `341` phishing for `subdomain_count=1, url_length<30`). Documented and covered by `test_www_python_org_suspicious_regression`.
2. **Low IP-host prevalence in feeds:** Because sampled feeds contain few raw IP-literal URLs, IP detection enforces an explicit heuristic policy floor (`0.55` bare IP, `0.75` HTTP path/keyword IP) independently of ML feature importance.
3. **Shared hosting & network-free scope:** Day 1 uses lexical features only (no DNS, WHOIS, TLS, or page content) and excludes abused shared-hosting domains from the benign pool.

## 6. Local Setup & Usage

```bash
pip install -r requirements.txt
pytest -v
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
