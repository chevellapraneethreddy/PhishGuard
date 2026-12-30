# PhishGuard — Explainable AI-Powered Phishing Link Detection

PhishGuard is an offline-safe, explainable URL phishing detection platform consisting of:

1. **FastAPI + scikit-learn + SQLite Backend** (`backend/`)
2. **Chromium Manifest V3 Browser Extension** (`extension/`)
3. **React + TypeScript Admin Dashboard** (`frontend/`)

*(Docker Compose deployment is planned for Day 4.)*

---

## Implemented Capabilities (Day 1 – Day 3)

- **Safe URL Validation & Normalization** ([url_validator.py](backend/app/ml/url_validator.py)): Enforces `http`/`https` schemes, strips default ports, converts IDNs to `xn--` Punycode, and canonicalizes IPv4, IPv6, and obfuscated decimal/hex/octal IPv4 literals without outbound network calls.
- **25 Lexical, Structural & Brand Features** ([features.py](backend/app/ml/features.py), [brand_analysis.py](backend/app/ml/brand_analysis.py)): Combines URL/hostname length, entropy, digits, hyphens, subdomains, institutional TLDs, abused shared hosting detection, curated brand impersonation, Damerau-Levenshtein typosquatting, and leet/homoglyph normalization.
- **Explainable ML Classifier & Policy Guards** ([predictor.py](backend/app/ml/predictor.py), [explainer.py](backend/app/ml/explainer.py)): `GradientBoostingClassifier` (`gb-day2-v2.0.0`) with an independent IP-host risk floor (`0.55` bare IP, `0.75` HTTP path/keyword IP) and local per-feature probability attribution distinguishing `[Heuristic]` warnings from `[Model Contribution]` impacts.
- **Database-Backed Allow/Block Lists & False-Positive Workflow** ([lists.py](backend/app/database/lists.py), [models.py](backend/app/database/models.py)): Supports `url` and `domain` rules with strict allow-precedence (`allow` always overrides `block`) plus user-submitted false-positive reports with administrator review and one-click allow-listing.
- **TTL Scan Cache** ([cache.py](backend/app/cache.py)): Caches repeated scan predictions per normalized URL and model version (`PHISHGUARD_CACHE_TTL_SECONDS=300`) and invalidates matching entries when allow/block rules change.
- **Chromium Manifest V3 Extension** (`extension/`): Intercepts clicked `<a>` links before navigation, displays a blocking warning interstitial for phishing links, prompts before suspicious links, checks the active tab or manual URLs from the popup, and never transmits browsing history.
- **React + TypeScript Admin Dashboard** (`frontend/`): Live security console backed directly by SQLite records and FastAPI endpoints.

---

## 1. Start the Backend

```bash
pip install -r requirements.txt
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Verify health:

```bash
curl http://127.0.0.1:8000/health
```

Optional dataset rebuild & model retraining:

```bash
python -m backend.app.ml.dataset
python -m backend.app.ml.train
```

---

## 2. Start the Admin Dashboard

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173` (or build and preview via `npm run build && npm run preview`).

### Dashboard Features

- **Overview:** Database-computed totals (total scans, legitimate, suspicious, phishing, allow/block counts, pending FP reports), verdict distribution bar, live URL check tool, and recent scan activity.
- **Scan History:** Paginated scan table with search by URL/hostname, verdict filter, detection reasons, model version, and quick actions (`Report FP`, `Allow Domain`, `Block Domain`).
- **Top Flagged Domains:** Aggregated phishing counts, suspicious counts, average risk scores, and one-click domain blocking.
- **Allow / Block Lists:** View, add, and delete `url` or `domain` rules with explicit allow-over-block precedence.
- **False-Positive Reports:** Submit new reports and review pending reports (`pending`, `reviewed`, `resolved_allowlisted`, `dismissed`) with admin notes and one-click allow-listing.
- **Model Information:** Active model version, status, algorithm, thresholds, held-out test metrics, confusion matrix, 5-fold CV metrics, feature list, and cache telemetry.

### Configuring the API Address (Dashboard)

- Use the **Backend API URL** input in the top bar (defaults to `http://127.0.0.1:8000` or `VITE_API_BASE_URL`) and click **Connect**.

---

## 3. Install & Load the Chromium Extension (Unpacked)

1. Ensure the FastAPI backend is running (`http://127.0.0.1:8000`).
2. Open Chrome or Microsoft Edge and navigate to `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `extension/` directory inside this repository (`.../phishguard/extension`).
5. Pin **PhishGuard Link Protection** to your toolbar.

### Configuring the API Address (Extension)

1. Click the PhishGuard extension icon to open the popup.
2. Expand **Backend & Protection Settings**.
3. Enter your **PhishGuard API Base URL** (default: `http://127.0.0.1:8000`) and click **Save**.
   *(For non-localhost URLs, Chromium will prompt you to grant optional host permission for that API origin.)*

### Testing Phishing Warnings Safely

Never visit real phishing links. Use safe RFC 2606 / RFC 5737 test URLs:

1. **Manual Popup Check:** Open the extension popup, paste `http://paypa1-secure.example.com/login`, and click **Check** → displays `PHISHING`, risk score (`~99%`), `[Heuristic]` homoglyph warning, and `[Model Contribution]` details.
2. **Click Interception Warning Page:** On any local test HTML page containing `<a href="http://paypa1-secure.example.com/login">Test Link</a>`, clicking the link holds navigation, checks the backend, blocks the navigation, and opens `warning.html` showing the verdict, risk score, detection reasons, blocked original URL, **Go Back to Safety**, and **Report False Positive**.
3. **Legitimate Check:** Checking or clicking `https://docs.python.org/3/library/urllib.parse.html` classifies as `LEGITIMATE` and navigates normally.
4. **Offline/Failure Test:** Stop the backend server and click a link or run a popup check → displays a clear unavailable/error prompt instead of silently claiming the link is safe.

---

## 4. API Endpoints

- `GET /health` — Backend, model, and SQLite health.
- `POST /api/v1/check` — Validate URL, evaluate allow/block lists, check cache, score via ML + IP policy, persist to SQLite.
- `GET /api/v1/lists`, `POST /api/v1/lists`, `DELETE /api/v1/lists/{entry_id}` — Allow/block list CRUD.
- `GET /api/v1/stats/overview` — Real-time overview metrics from SQLite.
- `GET /api/v1/scans` — Paginated, searchable, filterable scan history.
- `GET /api/v1/stats/top-flagged-domains` — Aggregated top flagged hostnames.
- `POST /api/v1/reports`, `GET /api/v1/reports`, `PATCH /api/v1/reports/{report_id}` — False-positive report submission and admin review.
- `GET /api/v1/model/info` — Active model version, evaluation metrics, feature names, and cache counters.

---

## 5. Running Tests

```bash
pytest -v
node --test tests/extension.test.mjs
cd frontend && npm run build
```

---

## 6. Baseline Metrics & Known Limitations

See [MODEL_CARD.md](MODEL_CARD.md) for full dataset provenance and metrics (`gb-day2-v2.0.0`: Held-out Test F1 `0.9239`, Precision `0.9253`, Recall `0.9225`, ROC-AUC `0.9758`).

### Known Limitations

1. **Extension navigation coverage:** Click interception protects `<a>` link clicks on `http://` and `https://` pages. It does **not** intercept URLs typed directly into the address bar, bookmarks, JavaScript `window.location` redirects, or form submissions.
2. **Short official authentication URLs without allow-listing:** Without live DNS/WHOIS/TLS reputation, short login URLs on legitimate brands (e.g., `https://www.paypal.com/signin`) can be flagged unless allow-listed.
3. **Short `www.` homepage bias:** Tranco strips `www.` prefixes while phishing feeds include short `www.` URLs, causing `https://www.python.org/` to score `0.5017` (`suspicious`).
4. **Local authentication:** Day 3 admin endpoints are intended for local/private network use and do not yet implement user authentication (planned for deployment hardening).
