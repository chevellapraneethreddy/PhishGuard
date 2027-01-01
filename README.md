# PhishGuard — Explainable AI-Powered Phishing Link Detection

PhishGuard is a production-hardened, offline-safe, explainable URL phishing detection platform consisting of:

1. **FastAPI + scikit-learn + SQLite Backend** (`backend/`)
2. **Chromium Manifest V3 Browser Extension** (`extension/`)
3. **React + TypeScript Admin Dashboard** (`frontend/`)
4. **Docker & Docker Compose Deployment** (`docker-compose.yml`, `Dockerfile.backend`, `frontend/Dockerfile`)

---

## 1. Prerequisites

- **Docker Deployment:** Docker Engine + Docker Compose v2 (`docker compose version`)
- **Local Development:** Python `3.12+` (`pip install -r requirements.txt`), Node.js `20+` (`npm`)
- **Browser Extension:** Google Chrome or Microsoft Edge (Manifest V3)

---

## 2. Docker Deployment (Recommended)

1. Copy the environment template and set strong, unique API keys (never commit `.env`):

   ```bash
   cp .env.example .env
   ```

   Edit `.env` and replace `PHISHGUARD_API_KEY` and `PHISHGUARD_ADMIN_API_KEY` with strong random secrets.

2. Build and start the stack:

   ```bash
   docker compose up --build
   ```

3. Services exposed (using default Docker Compose ports, overridable via `PHISHGUARD_FRONTEND_PORT` and `PHISHGUARD_BACKEND_PORT`):
   - **Admin Dashboard (Nginx + React SPA):** `http://127.0.0.1:8081` (proxies `/api/`, `/health`, and `/ready` to the backend container)
   - **FastAPI Backend:** `http://127.0.0.1:8001`
   - **Persistent SQLite Volume:** `phishguard_data` mounted at `/app/data/phishguard.db` so scan history, allow/block rules, and false-positive reports survive container restarts.

4. Verify container health & readiness:

   ```bash
   curl http://127.0.0.1:8001/health
   curl http://127.0.0.1:8001/ready
   curl http://127.0.0.1:8081/health
   ```

---

## 3. Environment Configuration

See [.env.example](.env.example) for the complete template:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHGUARD_AUTH_ENABLED` | `true` (when keys set) | Enforce API-key auth (`true` in Docker Compose) |
| `PHISHGUARD_API_KEY` | *(unset)* | API key for scan & FP report submission (`POST /api/v1/check`, `POST /api/v1/reports`) |
| `PHISHGUARD_ADMIN_API_KEY` | *(unset)* | Admin key for dashboard stats, scan history, lists, and report review |
| `PHISHGUARD_RATE_LIMIT_ENABLED` | `true` | Enable sliding-window IP rate limiting |
| `PHISHGUARD_RATE_LIMIT_REQUESTS` | `60` | Max requests per client IP per window |
| `PHISHGUARD_RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit sliding window duration |
| `PHISHGUARD_CORS_ORIGINS` | `8081`, `5173`, `4173`, `3000` local origins | Comma-separated trusted dashboard origins |
| `PHISHGUARD_BACKEND_PORT` | `8001` (Docker Compose) | Host port mapped to container port `8000` |
| `PHISHGUARD_FRONTEND_PORT` | `8081` (Docker Compose) | Host port mapped to container port `80` |
| `PHISHGUARD_CACHE_TTL_SECONDS` | `300` | Scan result TTL cache duration |
| `PHISHGUARD_DATABASE_URL` | `sqlite:///.../phishguard.db` | SQLAlchemy database connection URL |
| `PHISHGUARD_LOG_LEVEL` | `INFO` | Structured JSON logging level |

---

## 4. API Authentication & Security

- **Public Probes:** `GET /health` (liveness) and `GET /ready` (readiness returning `503` if DB or ML model is unavailable) require no credentials and are exempt from rate limiting.
- **Scan Endpoints (`POST /api/v1/check`, `POST /api/v1/reports`):** Accept either `PHISHGUARD_API_KEY` or `PHISHGUARD_ADMIN_API_KEY` via `X-API-Key: <key>` or `Authorization: Bearer <key>`. Missing/invalid keys return `401 Unauthorized`.
- **Admin Endpoints (`/api/v1/stats/*`, `/api/v1/scans`, `/api/v1/lists*`, `GET/PATCH /api/v1/reports*`, `/api/v1/model/info`):** Require `PHISHGUARD_ADMIN_API_KEY`. Supplying a scan-only key returns `403 Forbidden`.
- **Fail-Closed Behavior:** When `PHISHGUARD_AUTH_ENABLED=true` and required keys are unset, protected endpoints return `503 Service Unavailable`.
- **Rate Limiting:** Exceeding `PHISHGUARD_RATE_LIMIT_REQUESTS` returns `429 Too Many Requests` with a `Retry-After` header.

---

## 5. Local Development Setup (Without Docker)

### Start Backend

```bash
pip install -r requirements.txt
uvicorn backend.app.main:app --host 127.0.0.1 --port 8001
```

*(If running Vite on `http://127.0.0.1:5173`, set `VITE_API_BASE_URL=http://127.0.0.1:8001` when needed, or run `uvicorn` on port `8000` to match the frontend default.)*

### Start Dashboard

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. If backend authentication is enabled, enter your `PHISHGUARD_ADMIN_API_KEY` in the **Admin API Key** field in the top bar and click **Unlock** (stored only in browser `sessionStorage` for the current tab, never bundled in source code).

---

## 6. Chromium Extension Setup & Configuration

1. Open Chrome or Edge → `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode** → **Load unpacked** → select `extension/`.
3. Open the extension popup → expand **Backend & Protection Settings**:
   - **PhishGuard API Base URL:** Set to `http://127.0.0.1:8001` for the Docker backend (default input value is `http://127.0.0.1:8000`; remote destinations must use `https://`).
   - **API Key:** Enter your `PHISHGUARD_API_KEY` (if authentication is enabled on the backend) and click **Save**.
4. Test safely using RFC 2606 / RFC 5737 test URLs:
   - `http://paypa1-secure.example.com/login` → blocked with `warning.html` interstitial.
   - `https://docs.python.org/3/library/urllib.parse.html` → `LEGITIMATE`.

---

## 6A. Production Deployment on Render (Free Tier)

PhishGuard includes a [`render.yaml`](render.yaml) Blueprint and [`.python-version`](.python-version) (`3.12.8`) for deploying two separate Free-tier services from `main`:

1. **`phishguard-api` (Render Web Service — Python, Free):**
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/ready`
   - **Database:** `PHISHGUARD_DATABASE_URL=sqlite:////tmp/phishguard.db` *(ephemeral)*
   - **Trusted Proxies:** `PHISHGUARD_TRUSTED_PROXIES=""` *(fail-safe default because Render does not publish static inbound reverse-proxy IP ranges; ignores untrusted `X-Forwarded-For` headers)*
   - **Manual Secrets (`sync: false`):** Set strong random `PHISHGUARD_API_KEY` and `PHISHGUARD_ADMIN_API_KEY` in the Render Dashboard.

2. **`phishguard-dashboard` (Render Static Site — Free):**
   - **Root Directory:** `frontend`
   - **Build Command:** `npm ci && npm run build`
   - **Publish Directory:** `dist`
   - **SPA Rewrite:** `/*` → `/index.html`

### Post-Creation Wiring Steps (Render Free)

1. Deploy `phishguard-api` first and set `PHISHGUARD_API_KEY` and `PHISHGUARD_ADMIN_API_KEY`.
2. Copy the assigned HTTPS backend URL (e.g., `https://<your-api>.onrender.com`) into `phishguard-dashboard` → **Environment** → `VITE_API_BASE_URL`, then trigger **Manual Deploy / Rebuild** on the Static Site so Vite bundles the hosted backend URL.
3. Copy the assigned HTTPS Static Site origin (e.g., `https://<your-dashboard>.onrender.com`) into `phishguard-api` → **Environment** → `PHISHGUARD_CORS_ORIGINS` (exact origin only, no trailing slash).
4. *(Optional)* Set `PHISHGUARD_EXTENSION_ID` on `phishguard-api` to restrict extension CORS to your exact published Chrome extension ID.
5. Verify `/health` and `/ready` over HTTPS (`curl https://<your-api>.onrender.com/ready`).
6. In the Chrome extension popup → **Backend & Protection Settings**, set **PhishGuard API Base URL** to `https://<your-api>.onrender.com`, enter `PHISHGUARD_API_KEY`, click **Save**, and approve Chrome's optional `https://<your-api>.onrender.com/*` host permission prompt.

### Render Free-Tier Limitations

- **Ephemeral SQLite Storage:** Render Free has no persistent disk. `sqlite:////tmp/phishguard.db` is wiped whenever the service restarts, redeploys, or spins down.
- **Cold-Start Sleep:** Free Web Services spin down after ~15 minutes without traffic; the first request after sleep can take ~30–60 seconds while Python and the ML model start (extension link clicks time out after 5s and fail open with an offline prompt until awake).
- **Rate-Limiting Trade-Off with `PHISHGUARD_TRUSTED_PROXIES=""`:** Because Render does not publish static incoming reverse-proxy CIDRs, keeping `PHISHGUARD_TRUSTED_PROXIES` empty prevents `X-Forwarded-For` spoofing completely, at the cost that external visitors sharing the same Render edge proxy IP share one rate-limit bucket (increase `PHISHGUARD_RATE_LIMIT_REQUESTS` if shared-edge `429` throttling occurs under legitimate traffic).
- **Troubleshooting Render CORS / Auth:** Never put backend secrets in `VITE_*` variables. If the dashboard shows a CORS or `503` error, confirm `PHISHGUARD_CORS_ORIGINS` matches the exact `https://...` dashboard origin and placeholder API keys have been replaced.

---

## 7. Safe Model Retraining & Promotion Workflow

Retraining incorporates **only** administrator-confirmed false positives (`status == "resolved_allowlisted"`) from SQLite, excludes any domain overlapping `test.csv`, validates with 5-fold `StratifiedGroupKFold`, and saves candidates separately without overwriting production artifacts:

1. **Train & evaluate a candidate model:**

   ```bash
   python -m backend.app.ml.retrain --candidate-version gb-candidate-v2.1.0
   ```

   Artifacts are saved to `models/candidates/gb-candidate-v2.1.0/` alongside a full comparison against the active model (`f1_delta`, `eligible_for_promotion`, and feedback audit counts).

2. **Promote only after explicit review & non-regression check:**

   ```bash
   python -m backend.app.ml.retrain --promote gb-candidate-v2.1.0 --approve
   ```

   - Requires `--approve`.
   - Blocks promotion if candidate held-out `f1_score` is lower than the active model or `roc_auc` regresses beyond `0.005`.
   - Archives the previous active model under `models/archive/<version>/` before replacing `models/phishing_rf_v1.joblib`.

---

## 8. Running Tests

```bash
pytest -v
node --test tests/extension.test.mjs
node --test tests/dashboard_auth.test.mjs
cd frontend && npm run build
```

---

## 9. Troubleshooting

- **`401 Unauthorized` / `403 Forbidden` in Dashboard or Extension:** Verify `PHISHGUARD_ADMIN_API_KEY` (dashboard) or `PHISHGUARD_API_KEY` (extension) matches the backend `.env` configuration.
- **Dashboard shows CORS error locally:** Ensure `PHISHGUARD_CORS_ORIGINS` includes your frontend origin (for example `http://127.0.0.1:8081` for Docker or `http://127.0.0.1:5173` for Vite dev).
- **`503 Service Unavailable` on `/ready`:** Check that `models/phishing_rf_v1.joblib` and `models/model_config.json` exist and `/app/data` is writable by the container user.
- **Docker Compose fails to connect to daemon:** Start Docker Desktop / Docker Engine on the host before running `docker compose up --build`.

---

## 10. Security Limitations

1. **Static API keys without per-user accounts/RBAC:** Day 4 secures scan and admin APIs with shared `PHISHGUARD_API_KEY` / `PHISHGUARD_ADMIN_API_KEY` secrets. Production multi-operator deployments should add user identity (OIDC/JWT) and audit trails.
2. **In-memory rate limiter & scan cache:** Rate-limit windows and TTL caches live in process memory per backend worker; multi-replica horizontal scaling would require a shared store such as Redis.
3. **Plaintext HTTP on localhost:** Local development defaults to HTTP on loopback (`127.0.0.1` / `localhost`); terminate TLS at a reverse proxy before exposing PhishGuard on a network.
4. **Extension navigation scope:** Click interception protects `<a>` link clicks on HTTP/HTTPS pages and does not intercept address-bar typing, bookmarks, form submissions, or script-driven `window.location` redirects.
