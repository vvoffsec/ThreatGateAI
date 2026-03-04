"""ThreatGateAI FastAPI application entry point."""

from __future__ import annotations

import structlog
from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from apps.api.config import get_settings
from apps.api.middleware.audit_log import AuditLogMiddleware
from apps.api.middleware.signature_verify import SignatureVerificationMiddleware
from apps.api.routers import health, webhooks

# Configure structlog
structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.dev.ConsoleRenderer()
        if get_settings().app_env == "development"
        else structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(
        __import__("logging").getLevelName(get_settings().log_level)
    ),
    logger_factory=structlog.PrintLoggerFactory(),
)

logger = structlog.get_logger(__name__)


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="ThreatGateAI",
        description="Agentic AI PR Security Reviewer — MAESTRO + OWASP Agentic AI Top 10",
        version="0.1.0",
        docs_url="/docs" if settings.app_env == "development" else None,
        redoc_url="/redoc" if settings.app_env == "development" else None,
        openapi_url="/openapi.json" if settings.app_env == "development" else None,
    )

    # ── Middleware stack (applied in reverse order — last added = outermost) ──
    # 1. TrustedHost — must be first security layer
    if settings.app_env == "production":
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["api.threatgateai.com"])

    # 2. Audit log — wraps everything
    app.add_middleware(AuditLogMiddleware)

    # 3. Signature verification — applied to /webhooks/*
    app.add_middleware(
        SignatureVerificationMiddleware,
        webhook_path_prefix="/webhooks",
    )

    # ── Routers ──────────────────────────────────────────────────────
    app.include_router(health.router)
    app.include_router(webhooks.router)

    # ── Lifespan: connect Redis + DB on startup ───────────────────────
    @app.on_event("startup")
    async def startup() -> None:
        import redis.asyncio as aioredis
        from arq import create_pool
        from arq.connections import RedisSettings
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

        logger.info("starting_up", env=settings.app_env)

        # Redis
        redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
        await redis_client.ping()
        app.state.redis = redis_client
        app.state.settings = settings
        logger.info("redis_connected", url=settings.redis_url.split("@")[-1])  # mask auth

        # ARQ pool (for enqueuing jobs from the API process)
        redis_settings = RedisSettings.from_dsn(settings.redis_url)
        arq_pool = await create_pool(redis_settings)
        app.state.arq_pool = arq_pool
        logger.info("arq_pool_created")

        # SQLAlchemy async engine
        engine = create_async_engine(
            settings.database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            echo=settings.app_env == "development",
        )
        async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        app.state.engine = engine
        app.state.async_session = async_session
        logger.info("database_connected")

    @app.on_event("shutdown")
    async def shutdown() -> None:
        logger.info("shutting_down")
        await app.state.redis.aclose()
        await app.state.arq_pool.aclose()
        await app.state.engine.dispose()

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "apps.api.main:app",
        host="0.0.0.0",  # noqa: S104
        port=8000,
        reload=settings.app_env == "development",
        log_level=settings.log_level.lower(),
    )
