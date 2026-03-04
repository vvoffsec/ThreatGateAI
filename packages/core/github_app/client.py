"""GitHub App authentication client.

Handles:
- JWT generation (RS256, App-level auth)
- Installation access token exchange + Redis caching (TTL = 55min)
- Authenticated httpx client factory
- Token redaction from all logs

Security notes (MAESTRO L4):
- Private key loaded from file/env, never logged
- Tokens cached with TTL=55min (GitHub tokens expire at 60min)
- Token revoked-on-demand not implemented (GitHub TTL is sufficient for risk profile)
- All requests use TLS with default CA bundle verification
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt
import structlog

logger = structlog.get_logger(__name__)

_TOKEN_CACHE_TTL_SECONDS = 55 * 60  # 55 minutes
_JWT_EXPIRY_SECONDS = 600  # 10 minutes (GitHub max is 10min for App JWTs)
_GITHUB_API_BASE = "https://api.github.com"


class GitHubAppClient:
    """GitHub App client: JWT → installation access token → authenticated requests."""

    def __init__(
        self,
        app_id: str,
        private_key_pem: str,
        redis_client: Any,  # redis.asyncio.Redis
        api_base: str = _GITHUB_API_BASE,
    ) -> None:
        self._app_id = app_id
        self._private_key = private_key_pem
        self._redis = redis_client
        self._api_base = api_base.rstrip("/")

    def _generate_jwt(self) -> str:
        """Generate a GitHub App JWT (RS256, 10-minute expiry).

        This JWT authenticates AS the App (not as an installation).
        Used only to exchange for an installation access token.
        """
        now = int(time.time())
        payload = {
            "iat": now - 60,  # issued at: 60s in the past (clock skew tolerance)
            "exp": now + _JWT_EXPIRY_SECONDS,
            "iss": self._app_id,
        }
        return jwt.encode(payload, self._private_key, algorithm="RS256")

    async def get_installation_token(self, installation_id: int | str) -> str:
        """Return a valid installation access token, using Redis cache.

        Cache key: gh:token:{installation_id}
        TTL: 55 minutes (tokens expire at 60 min; 5 min buffer)
        """
        cache_key = f"gh:token:{installation_id}"
        cached = await self._redis.get(cache_key)
        if cached:
            logger.debug("installation_token_cache_hit", installation_id=installation_id)
            return cached

        # Exchange App JWT for installation token
        app_jwt = self._generate_jwt()
        url = f"{self._api_base}/app/installations/{installation_id}/access_tokens"
        headers = {
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(url, headers=headers)
            response.raise_for_status()
            data = response.json()

        token = data["token"]
        # Cache the token — never log the value
        await self._redis.setex(cache_key, _TOKEN_CACHE_TTL_SECONDS, token)
        logger.info(
            "installation_token_refreshed",
            installation_id=installation_id,
            expires_at=data.get("expires_at"),
        )
        return token

    def make_client(self, token: str) -> httpx.AsyncClient:
        """Return an authenticated httpx.AsyncClient for GitHub API calls."""
        return httpx.AsyncClient(
            base_url=self._api_base,
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ThreatGateAI/0.1.0",
            },
            timeout=30.0,
            # TLS: use system CA bundle (verify=True is default)
        )

    async def get_pr_files(
        self,
        token: str,
        repo_full_name: str,
        pr_number: int,
    ) -> list[dict[str, Any]]:
        """Fetch the list of files changed in a PR (paginated)."""
        files: list[dict[str, Any]] = []
        page = 1
        async with self.make_client(token) as client:
            while True:
                resp = await client.get(
                    f"/repos/{repo_full_name}/pulls/{pr_number}/files",
                    params={"per_page": 100, "page": page},
                )
                resp.raise_for_status()
                batch = resp.json()
                if not batch:
                    break
                files.extend(batch)
                page += 1
                if len(batch) < 100:
                    break
        logger.info(
            "pr_files_fetched",
            repo=repo_full_name,
            pr_number=pr_number,
            file_count=len(files),
        )
        return files

    async def get_file_content(
        self,
        token: str,
        repo_full_name: str,
        file_path: str,
        ref: str,
    ) -> str:
        """Fetch raw file content at a specific ref."""
        import base64

        async with self.make_client(token) as client:
            resp = await client.get(
                f"/repos/{repo_full_name}/contents/{file_path}",
                params={"ref": ref},
            )
            resp.raise_for_status()
            data = resp.json()
            content_b64 = data.get("content", "")
            return base64.b64decode(content_b64).decode("utf-8", errors="replace")
