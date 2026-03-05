"""PR Analysis ORM model — one row per analysis run."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from packages.core.models.base import Base

if TYPE_CHECKING:
    from packages.core.models.finding import Finding
    from packages.core.models.repo import Repo

if TYPE_CHECKING:
    from packages.core.models.finding import Finding
    from packages.core.models.repo import Repo


class PRAnalysis(Base):
    __tablename__ = "pr_analyses"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    repo_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("repos.id"), nullable=False, index=True
    )
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    head_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    base_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    check_run_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="pending")
    # status: pending | in_progress | completed | failed | partial_analysis

    conclusion: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # conclusion: success | failure | neutral

    merge_gate: Mapped[str | None] = mapped_column(String(10), nullable=True)
    # merge_gate: pass | fail | warn

    pr_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    threat_delta_json: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    llm_model_used: Mapped[str | None] = mapped_column(String(100), nullable=True)
    llm_tokens_used: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    repo: Mapped[Repo] = relationship("Repo", back_populates="analyses")
    findings: Mapped[list[Finding]] = relationship(
        "Finding", back_populates="analysis", cascade="all, delete-orphan"
    )

    __table_args__ = (
        # Unique constraint: one analysis per (repo, PR, SHA)
        # Duplicate deliveries are caught by Redis dedup first
        __import__("sqlalchemy").UniqueConstraint("repo_id", "pr_number", "head_sha"),
    )
