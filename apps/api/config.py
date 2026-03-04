"""Application configuration — Pydantic Settings backed by environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ────────────────────────────────────────────────
    app_env: str = Field(default="development")
    log_level: str = Field(default="INFO")
    secret_key: SecretStr = Field(default=SecretStr("change-me-in-production"))

    # ── GitHub App ─────────────────────────────────────────────────
    github_app_id: str = Field(default="")
    github_app_private_key: SecretStr = Field(default=SecretStr(""))
    github_app_private_key_path: str = Field(default="")
    github_webhook_secret: SecretStr = Field(default=SecretStr(""))
    github_api_base: str = Field(default="https://api.github.com")

    # ── LLM (Ollama) ───────────────────────────────────────────────
    # Ollama exposes an OpenAI-compatible API at /v1 — no API key needed.
    # For remote Ollama instances set OLLAMA_BASE_URL=http://host:11434
    ollama_base_url: str = Field(default="http://localhost:11434")
    llm_primary_model: str = Field(default="qwen2.5-coder:32b")
    llm_fallback_model: str = Field(default="qwen2.5-coder:7b")  # lighter fallback
    llm_timeout_seconds: int = Field(default=120)  # local inference is slower than API

    # ── Database ───────────────────────────────────────────────────
    database_url: str = Field(
        default="postgresql+asyncpg://threatgateai:password@localhost:5432/threatgateai"
    )
    database_pool_size: int = Field(default=10)
    database_max_overflow: int = Field(default=20)

    # ── Redis ──────────────────────────────────────────────────────
    redis_url: str = Field(default="redis://localhost:6379/0")

    # ── Security controls ──────────────────────────────────────────
    webhook_max_age_seconds: int = Field(default=300)
    diff_size_limit_bytes: int = Field(default=512_000)
    max_annotations_per_run: int = Field(default=50)
    semgrep_timeout_seconds: int = Field(default=30)

    # ── Rate limiting ──────────────────────────────────────────────
    rate_limit_per_installation: int = Field(default=50)
    llm_circuit_breaker_threshold: int = Field(default=5)

    # ── Worker ─────────────────────────────────────────────────────
    worker_concurrency: int = Field(default=5)

    # ── Retention ──────────────────────────────────────────────────
    diff_retention_hours: int = Field(default=1)
    finding_code_retention_days: int = Field(default=30)

    @field_validator("app_env")
    @classmethod
    def validate_env(cls, v: str) -> str:
        allowed = {"development", "staging", "production"}
        if v not in allowed:
            msg = f"app_env must be one of {allowed}"
            raise ValueError(msg)
        return v

    def get_private_key(self) -> str:
        """Return PEM private key — from inline env var or from file path."""
        key_str = self.github_app_private_key.get_secret_value()
        if key_str:
            # Inline: unescape \n sequences injected by container secrets
            return key_str.replace("\\n", "\n")
        if self.github_app_private_key_path:
            with open(self.github_app_private_key_path) as f:
                return f.read()
        return ""


@lru_cache
def get_settings() -> Settings:
    """Return cached singleton Settings instance."""
    return Settings()
