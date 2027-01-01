"""FastAPI application factory and entrypoint for PhishGuard."""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.routes import router
from backend.app.cache import URLScanCache
from backend.app.config import Settings, get_settings
from backend.app.database.db import check_db_health, create_db_engine, create_session_factory, init_db
from backend.app.logging_config import configure_structured_logging
from backend.app.ml.predictor import PhishingPredictor
from backend.app.security import SlidingWindowRateLimiter, get_client_ip, is_placeholder_api_key

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    cache: URLScanCache | None = None,
) -> FastAPI:
    """Build and configure the FastAPI application instance."""
    runtime_settings = settings or get_settings()
    configure_structured_logging(runtime_settings.log_level)

    engine = create_db_engine(runtime_settings.database_url)
    session_factory = create_session_factory(engine)
    scan_cache = cache or URLScanCache(
        ttl_seconds=runtime_settings.cache_ttl_seconds,
        max_size=runtime_settings.cache_max_size,
    )
    rate_limiter = SlidingWindowRateLimiter(
        max_requests=runtime_settings.rate_limit_requests,
        window_seconds=runtime_settings.rate_limit_window_seconds,
        enabled=runtime_settings.rate_limit_enabled,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        init_db(engine)
        db_ok = check_db_health(engine)
        if not db_ok:
            logger.error("Startup database connectivity check failed.")
        try:
            application.state.predictor = PhishingPredictor(
                model_path=runtime_settings.model_path,
                config_path=runtime_settings.model_config_path,
                phishing_threshold=runtime_settings.phishing_threshold,
                suspicious_threshold=runtime_settings.suspicious_threshold,
            )
        except FileNotFoundError as exc:
            logger.warning("Starting in degraded mode without loaded model: %s", exc)
            application.state.predictor = None

        if runtime_settings.auth_enabled and (
            not runtime_settings.api_key or not runtime_settings.admin_api_key
        ):
            logger.warning(
                "Authentication is enabled but one or more API keys are missing; protected endpoints will fail closed."
            )
        elif runtime_settings.auth_enabled and (
            is_placeholder_api_key(runtime_settings.api_key)
            or is_placeholder_api_key(runtime_settings.admin_api_key)
        ):
            logger.warning(
                "Authentication is enabled with placeholder API keys; protected endpoints will fail closed until replaced."
            )
        yield
        engine.dispose()

    app = FastAPI(
        title=runtime_settings.app_name,
        version=runtime_settings.app_version,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def structured_request_logging(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
        start = time.perf_counter()
        client_ip = get_client_ip(request)
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.exception(
                "Unhandled request error",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": 500,
                    "duration_ms": duration_ms,
                    "client_ip": client_ip,
                },
            )
            return JSONResponse(
                status_code=500,
                content={"detail": "Internal server error."},
                headers={"X-Request-ID": request_id},
            )

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        logger.info(
            "Request completed",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "client_ip": client_ip,
            },
        )
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(runtime_settings.cors_origins),
        allow_origin_regex=runtime_settings.extension_origin_regex,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "X-API-Key", "Authorization"],
    )
    app.state.settings = runtime_settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.cache = scan_cache
    app.state.rate_limiter = rate_limiter
    app.include_router(router)
    return app


app = create_app()
