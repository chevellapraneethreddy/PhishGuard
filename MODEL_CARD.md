# PhishGuard Model Card — `gb-day2-v2.0.0`

## Model Overview

- **Model Version:** `gb-day2-v2.0.0`
- **Algorithm:** `GradientBoostingClassifier` (`n_estimators=300`, `learning_rate=0.08`, `max_depth=4`, `min_samples_leaf=5`, `subsample=0.85`, `random_state=42`)
- **Artifact Paths:** `models/phishing_rf_v1.joblib`, `models/model_config.json`
- **Intended Use:** Real-time, offline lexical scoring of HTTP/HTTPS URLs (`legitimate` `< 0.40`, `suspicious` `0.40–0.69`, `phishing` `>= 0.70`) paired with explicit allow/block lists and heuristic IP-host safeguards.

## Dataset & Split Provenance

- **Total Processed Samples:** `20,000` (`10,000` phishing / `10,000` benign), `random_seed = 42`
  - **Train Split:** `16,000` (`8,000` phishing, `8,000` benign; `7,934` unique registrable domain groups)
  - **Held-Out Test Split:** `4,000` (`2,000` phishing, `2,000` benign; `1,983` unique registrable domain groups)
  - **Leakage Controls:** `0` shared URLs, `0` shared hostnames, and `0` shared registrable domain groups between train and test (`StratifiedGroupKFold`).
- **Phishing Sources:** OpenPhish Community Feed (`300` valid unique) + Phishing.Database Active Links (`788,020` valid unique, sampled cleanly).
- **Benign Sources:** Wikipedia External Links (`5,150`), Public Documentation & Business XML Sitemaps (`1,941`), Hacker News / StackExchange / arXiv (`650`), and Tranco Top-1M (`2,259`). `7,554` benign URLs include deep paths and `825` include query parameters.

## Feature Set (`25` Features)

- **Day 1 Lexical Features (`12`):** `url_length`, `hostname_length`, `dot_count`, `hyphen_count`, `digit_count`, `is_https`, `has_ip_hostname`, `has_punycode`, `suspicious_keyword_count`, `url_entropy`, `has_suspicious_tld`, `subdomain_count`.
- **Day 2 Structural, Hosting & Brand Features (`13`):** `hostname_digit_count`, `hostname_hyphen_count`, `hostname_entropy`, `path_length`, `query_length`, `query_param_count`, `has_at_symbol`, `is_abused_hosting`, `is_institutional_tld`, `brand_impersonation_host`, `brand_impersonation_path`, `typosquatting_score`, `hostname_vowel_ratio`.

### Top Learned Feature Importances (`gb-day2-v2.0.0`)

1. `hostname_entropy` (`0.2803`)
2. `suspicious_keyword_count` (`0.1017`)
3. `hostname_length` (`0.0933`)
4. `path_length` (`0.0843`)
5. `hyphen_count` (`0.0662`)
6. `digit_count` (`0.0458`)
7. `has_suspicious_tld` (`0.0441`)
8. `subdomain_count` (`0.0383`)

## Evaluation Results

During Day 2 development, all feature engineering and hyperparameter selection used **5-fold `StratifiedGroupKFold` cross-validation on `train.csv` only**. The `4,000`-row `test.csv` split was evaluated once after finalizing the model.

### 5-Fold Group Cross-Validation (Training Split Only)

- **Accuracy:** `0.8929`
- **Precision:** `0.8702`
- **Recall:** `0.9238`
- **F1 Score:** `0.8961` (`± 0.0110`)
- **ROC-AUC:** `0.9636`

### Before-and-After Held-Out Test Comparison (`4,000` Untouched Samples)

| Metric | Day 1 (`gb-baseline-v1.1.0`) | Day 2 (`gb-day2-v2.0.0`) | Change |
| --- | --- | --- | --- |
| Accuracy | `0.8357` | `0.9240` | `+0.0883` |
| Precision | `0.8400` | `0.9253` | `+0.0853` |
| Recall | `0.8295` | `0.9225` | `+0.0930` |
| F1 Score | `0.8347` | `0.9239` | `+0.0892` |
| ROC-AUC | `0.9244` | `0.9758` | `+0.0514` |
| Confusion Matrix `[[TN, FP], [FN, TP]]` | `[[1684, 316], [341, 1659]]` | `[[1851, 149], [155, 1845]]` | `-167 FP`, `-186 FN` |

## Retraining & Promotion Governance (Day 4)

- **Active Production Model:** Remains `gb-day2-v2.0.0` (no automatic retraining has replaced the production artifact; metrics above are unchanged).
- **Safe Retraining CLI (`python -m backend.app.ml.retrain`):**
  - Incorporates only administrator-confirmed false positives (`false_positive_reports.status == "resolved_allowlisted"`); pending, reviewed, and dismissed reports are ignored.
  - Excludes any feedback domain overlapping the held-out `test.csv` domain groups to prevent leakage.
  - Saves candidate artifacts separately in `models/candidates/<version>/` and compares held-out F1 and ROC-AUC against the active production model.
  - Promotion (`--promote <version> --approve`) requires explicit operator approval and blocks any candidate whose held-out F1 is lower than the active model.

## Known Limitations

1. **Short official authentication pages without allow-listing:** Because lexical-only analysis has no live domain reputation or TLS/WHOIS context, short login URLs on legitimate brands (e.g., `https://www.paypal.com/signin`, scoring `0.7785`) can trigger false positives unless added to the database-backed allow list.
2. **Short `www.` homepage bias:** Tranco domains lack `www.` prefixes while phishing feeds include short `www.` URLs, causing `https://www.python.org/` to score `0.5017` (`suspicious`).
3. **Curated brand scope:** Brand impersonation and typosquatting heuristics cover the curated 44-brand registry in `brand_analysis.py`; regional or niche brands outside that list rely on general lexical features unless allow/block listed.
4. **Offline scope:** No DNS, WHOIS, TLS certificate inspection, or page content fetching is performed.
