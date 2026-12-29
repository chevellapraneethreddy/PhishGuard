# PhishGuard — Explainable AI-Powered Phishing Link Detection

PhishGuard is an offline-safe, explainable URL phishing detection backend built with **FastAPI**, **scikit-learn**, and **SQLite**. It inspects URLs using lexical, structural, brand-impersonation, and typosquatting features without ever visiting suspicious links or making outbound network requests.

## Current Scope (Day 1 + Day 2)

- **Safe URL Validation & Normalization** ([url_validator.py](backend/app/ml/url_validator.py)): Enforces `http`/`https` schemes, strips default ports, converts IDNs to `xn--` Punycode, and canonicalizes IPv4, IPv6, and obfuscated decimal/hex/octal IPv4 literals.
- **25 Lexical, Structural & Brand Features** ([features.py](backend/app/ml/features.py), [brand_analysis.py](backend/app/ml/brand_analysis.py)): Combines URL/hostname length, entropy, digits, hyphens, subdomains, institutional TLDs, abused shared hosting detection, curated brand impersonation checks, Damerau-Levenshtein typosquatting, and leet/homoglyph normalization.
- **Explainable ML Classifier & Policy Guards** ([predictor.py](backend/app/ml/predictor.py), [explainer.py](backend/app/ml/explainer.py)): `GradientBoostingClassifier` (`gb-day2-v2.0.0`) with an independent IP-host risk floor (`0.55` bare IP, `0.75` HTTP path/keyword IP) and local per-feature probability attribution distinguishing `[Heuristic]` warnings from `[Model Contribution]` impacts.
- **Database-Backed Allow/Block Lists** ([lists.py](backend/app/database/lists.py)): Supports `url` and `domain` rules with strict allow-precedence (explicitly allow-listed entries are never blocked, even when conflicting block rules exist). All list decisions are recorded in SQLite `scan_history`.
- **TTL Scan Cache** ([cache.py](backend/app/cache.py)): Caches repeated scan predictions per normalized URL and model version (`PHISHGUARD_CACHE_TTL_SECONDS=300`), automatically invalidating affected URLs or domains when allow/block list entries are added or deleted.

*(Browser extension, React admin console, and Docker Compose deployment are planned for subsequent days.)*

## Setup & Running Locally

```bash
pip install -r requirements.txt
pytest -v
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Rebuild Dataset & Retrain Model (Optional)

```bash
python -m backend.app.ml.dataset
python -m backend.app.ml.train
```

## API Endpoints

- `GET /health` — Reports API, model version, and SQLite health.
- `POST /api/v1/check` — Validates a URL, applies allow/block lists, checks the TTL cache, scores via ML + IP policy, records `scan_history`, and returns verdict, risk score, model version, reasons, features, `decision_source`, and `cached`.
- `GET /api/v1/lists` — View allow/block list entries (optional `?list_type=allow|block&entry_type=url|domain`).
- `POST /api/v1/lists` — Add a normalized `url` or `domain` allow/block rule and invalidate matching cache entries.
- `DELETE /api/v1/lists/{entry_id}` — Delete a list rule by ID and invalidate matching cache entries.

### List Precedence Order

1. **Allow List** (`url` match, then `domain` match) → `legitimate` (`0.0`). Overrides any conflicting block rule.
2. **Block List** (`url` match, then `domain` match) → `phishing` (`1.0`).
3. **Cache** → Returns prior ML prediction if unexpired and not invalidated.
4. **ML Model + IP Policy** → Evaluates features and persists result to cache and SQLite.

## Baseline Metrics Summary

See [MODEL_CARD.md](MODEL_CARD.md) for full training provenance, CV validation, confusion matrices, and known limitations.

| Version | Features | Test F1 | Test Precision | Test Recall | Test ROC-AUC |
| --- | --- | --- | --- | --- | --- |
| Day 1 (`gb-baseline-v1.1.0`) | 12 lexical | `0.8347` | `0.8400` | `0.8295` | `0.9244` |
| **Day 2 (`gb-day2-v2.0.0`)** | **25 lexical + brand/typo** | **`0.9239`** | **`0.9253`** | **`0.9225`** | **`0.9758`** |
