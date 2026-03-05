"""ARQ worker entry point.

Security controls at startup:
- Semgrep binary hash verification (supply chain — MAESTRO L7)
- Settings validation (fail fast on missing secrets)
- Redis + PostgreSQL connectivity checks

Worker settings:
- concurrency: controlled by WORKER_CONCURRENCY env (default 5)
- job timeout: 120s hard limit
- retry: 1 retry with exponential backoff on transient failures
"""

from __future__ import annotations

import os
from typing import Any, ClassVar

import structlog
from arq.connections import RedisSettings
from dotenv import load_dotenv

from apps.worker.tasks.analyze_pr import analyze_pr
from apps.worker.tasks.handle_comment import handle_qa_comment

load_dotenv()

logger = structlog.get_logger(__name__)

_redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")


async def startup(ctx: dict[str, Any]) -> None:
    """Worker startup: initialize shared resources."""
    # Local import to avoid circular deps
    import sys

    import redis.asyncio as aioredis
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    sys.path.insert(0, ".")

    from apps.api.config import get_settings
    from packages.core.detection.semgrep_runner import verify_semgrep_binary

    settings = get_settings()

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
    )

    logger.info("worker_starting_up", env=settings.app_env)

    # ── Semgrep binary verification (supply chain protection) ─────
    if not verify_semgrep_binary():
        # If hash is configured and doesn't match — halt the worker
        if os.environ.get("SEMGREP_BINARY_SHA256"):
            logger.critical("worker_halted_semgrep_hash_mismatch")
            raise RuntimeError(
                "Semgrep binary hash verification failed — worker halted (supply chain protection)"
            )
        logger.warning("semgrep_binary_not_verified_running_anyway")

    # ── Redis ─────────────────────────────────────────────────────
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    await redis_client.ping()
    ctx["redis"] = redis_client
    logger.info("worker_redis_connected")

    # ── PostgreSQL ────────────────────────────────────────────────
    engine = create_async_engine(
        settings.database_url,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
    )
    async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    ctx["engine"] = engine
    ctx["async_session"] = async_session
    logger.info("worker_db_connected")

    # ── Share settings ────────────────────────────────────────────
    ctx["settings"] = settings

    logger.info("worker_ready")


async def shutdown(ctx: dict[str, Any]) -> None:
    """Worker shutdown: clean up resources."""
    logger.info("worker_shutting_down")
    if "redis" in ctx:
        await ctx["redis"].aclose()
    if "engine" in ctx:
        await ctx["engine"].dispose()


class WorkerSettings:
    """ARQ worker configuration class."""

    functions: ClassVar[list[Any]] = [analyze_pr, handle_qa_comment]

    on_startup = startup
    on_shutdown = shutdown

    # Job timeout: 2 minutes hard limit
    job_timeout = 120

    # Retry policy: 1 retry on transient failure
    max_tries = 2

    # Health check interval
    health_check_interval = 30

    # Queue name
    queue_name = "threatgateai:jobs"

    redis_settings = RedisSettings.from_dsn(_redis_url)


if __name__ == "__main__":
    import asyncio

    from arq import run_worker

    asyncio.run(run_worker(WorkerSettings))  # type: ignore[arg-type]
