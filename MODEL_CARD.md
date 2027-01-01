# PhishGuard Model Card — `gb-ensemble-v2.2.0`

## Model Overview

- **Model Version:** `gb-ensemble-v2.2.0`
- **Algorithm:** `VotingClassifier` (`voting="soft"`, `weights=[3, 2, 2]`) combining `GradientBoostingClassifier` (`n_estimators=500`, `learning_rate=0.05`, `max_depth=5`, `min_samples_leaf=5`, `subsample=0.85`), `HistGradientBoostingClassifier` (`max_iter=550`, `learning_rate=0.045`, `max_leaf_nodes=63`, `min_samples_leaf=15`, `l2_regularization=2.0`), and `ExtraTreesClassifier` (`n_estimators=250`, `max_depth=24`, `min_samples_leaf=1`, `max_features="sqrt"`), `random_state=42`
- **Artifact Paths:** `models/phishing_rf_v1.joblib`, `models/model_config.json`
- **Intended Use:** Real-time, offline lexical scoring of HTTP/HTTPS URLs (`legitimate` `< 0.42`, `suspicious` `0.42–0.6199`, `phishing` `>= 0.62`) paired with explicit allow/block lists, weak-signal root guardrails, and heuristic IP-host safeguards.

## Dataset & Split Provenance

- **Training Split (`18,734` rows, `1:1` balanced):** `9,367` phishing (`OpenPhish` + `Phishing.Database`), `9,367` benign (`Wikipedia External Links`, `Public Sitemaps`, `Hacker News / StackExchange / arXiv`, `Tranco Top-1M`, plus `800` `tranco_www_root`, `400` `observed_benign_root` homepages, and `167` `sphinx_dotted_docs` verified technical reference URLs).
- **Held-Out Test Split (`4,000` rows, untouched):** `2,000` phishing, `2,000` benign (`1,983` unique registrable domain groups).
- **Leakage Controls:** `0` shared URLs, `0` shared hostnames, and `0` shared registrable domain groups between `train.csv` and `test.csv`; `python.org`, `github.com`, `mozilla.org`, and `wikipedia.org` remain excluded from training.

## Feature Set (`25` Features)

- **Day 1 Lexical Features (`12`):** `url_length`, `hostname_length`, `dot_count`, `hyphen_count`, `digit_count`, `is_https`, `has_ip_hostname`, `has_punycode`, `suspicious_keyword_count`, `url_entropy`, `has_suspicious_tld`, `subdomain_count`.
- **Day 2 Structural, Hosting & Brand Features (`13`):** `hostname_digit_count`, `hostname_hyphen_count`, `hostname_entropy`, `path_length`, `query_length`, `query_param_count`, `has_at_symbol`, `is_abused_hosting`, `is_institutional_tld`, `brand_impersonation_host`, `brand_impersonation_path`, `typosquatting_score`, `hostname_vowel_ratio`.

### Top Learned Feature Importances (`gb-ensemble-v2.2.0`)

*(Weighted average normalized importances across `GradientBoostingClassifier` and `ExtraTreesClassifier` base estimators.)*

1. `hostname_entropy` (`0.2341`)
2. `suspicious_keyword_count` (`0.0971`)
3. `hostname_length` (`0.0792`)
4. `is_abused_hosting` (`0.0705`)
5. `subdomain_count` (`0.0546`)
6. `has_suspicious_tld` (`0.0501`)
7. `hyphen_count` (`0.0474`)
8. `path_length` (`0.0457`)

## Evaluation Results

All model selection, benign-root balancing, and threshold tuning (`suspicious = 0.42`, `phishing = 0.62`) used **5-fold `StratifiedGroupKFold` out-of-fold validation on `train.csv` only**. The `4,000`-row `test.csv` split remained untouched during tuning and was evaluated once after finalizing `gb-ensemble-v2.2.0`.

### 5-Fold Group Cross-Validation (Training Split Only)

- **Accuracy (`0.50` default):** `0.8911`
- **Precision (`0.50` / tuned `0.62`):** `0.8718` / `0.9030`
- **Recall (`0.50` / tuned `0.62`):** `0.9181` / `0.8849`
- **F1 Score (`0.50` / tuned `0.62`):** `0.8941` (`± 0.0185`) / `0.8939`
- **False-Positive Rate (`0.50` / tuned `0.62`):** `0.1360` / `0.0950`
- **ROC-AUC:** `0.9606`

### Before-and-After Held-Out Test Comparison (`4,000` Untouched Samples)

| Metric | Day 1 (`gb-baseline-v1.1.0`) | Day 2 (`gb-day2-v2.0.0`) | v2.1.0 (`thr=0.65`) | Current (`gb-ensemble-v2.2.0`, `thr=0.62`) |
| --- | --- | --- | --- | --- |
| Accuracy | `0.8357` | `0.9240` | `0.9180` | `0.9233` |
| Precision | `0.8400` | `0.9253` | `0.9524` | `0.9539` |
| Recall | `0.8295` | `0.9225` | `0.8800` | `0.8895` |
| F1 Score | `0.8347` | `0.9239` | `0.9148` | `0.9206` |
| False-Positive Rate | `0.1580` | `0.0745` | `0.0440` | `0.0430` |
| ROC-AUC | `0.9244` | `0.9758` | `0.9725` | `0.9736` |
| Confusion Matrix `[[TN, FP], [FN, TP]]` | `[[1684, 316], [341, 1659]]` | `[[1851, 149], [155, 1845]]` | `[[1912, 88], [240, 1760]]` | `[[1914, 86], [221, 1779]]` |

## Retraining & Promotion Governance (Day 4)

- **Active Production Model:** `gb-ensemble-v2.2.0` (`phishing_threshold=0.62`, `suspicious_threshold=0.42`).
- **Safe Retraining CLI (`python -m backend.app.ml.retrain`):**
  - Incorporates only administrator-confirmed false positives (`false_positive_reports.status == "resolved_allowlisted"`); pending, reviewed, and dismissed reports are ignored.
  - Excludes any feedback domain overlapping the held-out `test.csv` domain groups to prevent leakage.
  - Saves candidate artifacts separately in `models/candidates/<version>/` and compares held-out F1 and ROC-AUC against the active production model.
  - Promotion (`--promote <version> --approve`) requires explicit operator approval and blocks any candidate whose held-out F1 is lower than the active model.

## Known Limitations

1. **Short official authentication pages without allow-listing:** Because lexical-only analysis has no live domain reputation or TLS/WHOIS context, short login URLs on legitimate brands (e.g., `https://www.paypal.com/signin`) can trigger brand-impersonation + keyword false positives unless added to the database-backed allow list.
2. **Curated brand scope:** Brand impersonation and typosquatting heuristics cover the curated 44-brand registry in `brand_analysis.py`; regional or niche brands outside that list rely on general lexical features unless allow/block listed.
3. **Offline scope:** No DNS, WHOIS, TLS certificate inspection, or page content fetching is performed.
