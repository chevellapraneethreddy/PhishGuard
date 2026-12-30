"""FastAPI application factory and entrypoint for PhishGuard."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes import router
from backend.app.cache import URLScanCache
from backend.app.config import Settings, get_settings
from backend.app.database.db import create_db_engine, create_session_factory, init_db
from backend.app.ml.predictor import PhishingPredictor

logger = logging.getLogger(__name__)


def _configure_logging(level: str) -> None:
    """Configure root logging cleanly if no handlers are attached."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )


def create_app(
    settings: Settings | None = None,
    cache: URLScanCache | None = None,
) -> FastAPI:
    """Build and configure the FastAPI application instance."""
    runtime_settings = settings or get_settings()
    _configure_logging(runtime_settings.log_level)

    engine = create_db_engine(runtime_settings.database_url)
    session_factory = create_session_factory(engine)
    scan_cache = cache or URLScanCache(
        ttl_seconds=runtime_settings.cache_ttl_seconds,
        max_size=runtime_settings.cache_max_size,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        init_db(engine)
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
        yield
        engine.dispose()

    app = FastAPI(
        title=runtime_settings.app_name,
        version=runtime_settings.app_version,
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(runtime_settings.cors_origins),
        allow_origin_regex=r"^chrome-extension://[a-z0-9-]+$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )
    app.state.settings = runtime_settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.cache = scan_cache
    app.include_router(router)
    return app


app = create_app()
