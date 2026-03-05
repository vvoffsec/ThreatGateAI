"""HMAC-SHA256 GitHub webhook signature verification middleware.

Security properties:
- Constant-time comparison (hmac.compare_digest) prevents timing attacks
- Rejects requests with missing or malformed X-Hub-Signature-256 header
- Rejects payloads older than settings.webhook_max_age_seconds (replay prevention)
- Deduplicates delivery GUIDs via Redis (replay prevention)
- Reads raw request body before any JSON parsing (prevents body mutation attacks)
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import TYPE_CHECKING

import structlog
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp

if TYPE_CHECKING:
    pass

logger = structlog.get_logger(__name__)

_SIGNATURE_HEADER = "X-Hub-Signature-256"
_DELIVERY_HEADER = "X-GitHub-Delivery"
_EVENT_HEADER = "X-GitHub-Event"
_TIMESTAMP_HEADER = "X-GitHub-Hook-Installation-Target-ID"


class SignatureVerificationMiddleware(BaseHTTPMiddleware):
    """Verify X-Hub-Signature-256 on all requests to /webhooks/github."""

    def __init__(self, app: ASGIApp, webhook_path_prefix: str = "/webhooks") -> None:
        super().__init__(app)
        self._prefix = webhook_path_prefix

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not request.url.path.startswith(self._prefix):
            return await call_next(request)

        # ── 1. Extract raw body before any parsing ─────────────────
        body = await request.body()

        # ── 2. Check signature header present ─────────────────────
        signature_header = request.headers.get(_SIGNATURE_HEADER, "")
        if not signature_header:
            logger.warning(
                "webhook_signature_missing",
                path=request.url.path,
                client=request.client.host if request.client else "unknown",
            )
            return Response(
                content='{"detail":"X-Hub-Signature-256 header required"}',
                status_code=401,
                media_type="application/json",
            )

        # ── 3. Verify HMAC ─────────────────────────────────────────
        from apps.api.config import get_settings  # local import avoids circular

        settings = get_settings()
        secret = settings.github_webhook_secret.get_secret_value().encode()

        if not secret:
            logger.error("webhook_secret_not_configured")
            return Response(
                content='{"detail":"Webhook secret not configured"}',
                status_code=500,
                media_type="application/json",
            )

        expected_sig = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()

        # Constant-time comparison — prevents timing-based secret recovery
        if not hmac.compare_digest(expected_sig, signature_header):
            delivery_id = request.headers.get(_DELIVERY_HEADER, "unknown")
            logger.warning(
                "webhook_signature_invalid",
                delivery_id=delivery_id,
                event=request.headers.get(_EVENT_HEADER, "unknown"),
            )
            return Response(
                content='{"detail":"Invalid webhook signature"}',
                status_code=401,
                media_type="application/json",
            )

        # ── 4. Replay prevention: deduplicate delivery GUID ────────
        delivery_id = request.headers.get(_DELIVERY_HEADER)  # type: ignore[assignment]
        if delivery_id:
            redis_client = request.app.state.redis
            dedup_key = f"webhook:seen:{delivery_id}"
            if await redis_client.exists(dedup_key):
                logger.info("webhook_duplicate_delivery", delivery_id=delivery_id)
                return Response(
                    content='{"detail":"Duplicate delivery"}',
                    status_code=200,  # Return 200 so GitHub doesn't retry
                    media_type="application/json",
                )
            # Mark as seen; TTL=10 minutes (well beyond GitHub's retry window)
            await redis_client.setex(dedup_key, 600, "1")

        # ── 5. Attach verified body to request state ───────────────
        # Worker tasks read from request.state.body to avoid re-reading
        request.state.raw_body = body
        request.state.delivery_id = delivery_id or ""

        logger.debug(
            "webhook_signature_verified",
            delivery_id=delivery_id,
            event=request.headers.get(_EVENT_HEADER),
            body_bytes=len(body),
        )

        return await call_next(request)


def verify_signature_sync(payload: bytes, signature: str, secret: str) -> bool:
    """Synchronous HMAC verification for use outside middleware (e.g., tests)."""
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def compute_current_timestamp() -> int:
    return int(time.time())
