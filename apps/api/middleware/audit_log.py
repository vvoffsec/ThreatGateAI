"""Request-level audit logging middleware.

Logs every webhook delivery and API call to the structured audit log.
Rules:
- Never log raw PR content (only SHAs and IDs)
- Never log tokens, keys, or secrets
- Never log code snippets in request middleware (only in finding records)
"""

from __future__ import annotations

import time
import uuid

import structlog
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

logger = structlog.get_logger(__name__)


class AuditLogMiddleware(BaseHTTPMiddleware):
    """Log every request with correlation ID, timing, and safe metadata."""

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        correlation_id = str(uuid.uuid4())
        start_time = time.monotonic()

        # Bind correlation_id to all log statements in this request
        with structlog.contextvars.bound_contextvars(
            correlation_id=correlation_id,
            method=request.method,
            path=request.url.path,
            client_ip=request.client.host if request.client else "unknown",
        ):
            response = await call_next(request)
            duration_ms = int((time.monotonic() - start_time) * 1000)

            logger.info(
                "request_completed",
                status_code=response.status_code,
                duration_ms=duration_ms,
                delivery_id=getattr(request.state, "delivery_id", None),
                github_event=request.headers.get("X-GitHub-Event"),
            )

            # Propagate correlation ID in response header for tracing
            response.headers["X-Correlation-ID"] = correlation_id
            return response
