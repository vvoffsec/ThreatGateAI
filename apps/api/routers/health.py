"""Health check endpoints."""

from __future__ import annotations

from typing import Any

import structlog
from fastapi import APIRouter, Request

logger = structlog.get_logger(__name__)

router = APIRouter()


@router.get("/health", tags=["ops"])
async def health_check(request: Request) -> dict[str, Any]:
    """Liveness probe — returns 200 when server is up."""
    return {"status": "ok", "service": "threatgateai-api"}


@router.get("/health/ready", tags=["ops"])
async def readiness_check(request: Request) -> dict[str, Any]:
    """Readiness probe — checks Redis and DB connectivity."""
    checks: dict[str, str] = {}

    # Redis check
    try:
        redis = request.app.state.redis
        await redis.ping()
        checks["redis"] = "ok"
    except Exception as exc:
        logger.warning("readiness_redis_fail", error=str(exc))
        checks["redis"] = "fail"

    # DB check
    try:
        from sqlalchemy import text

        async_session = request.app.state.async_session
        async with async_session() as session:
            await session.execute(text("SELECT 1"))
        checks["db"] = "ok"
    except Exception as exc:
        logger.warning("readiness_db_fail", error=str(exc))
        checks["db"] = "fail"

    overall = "ok" if all(v == "ok" for v in checks.values()) else "degraded"
    status_code = 200 if overall == "ok" else 503
    return {"status": overall, "checks": checks, "_status_code": status_code}
