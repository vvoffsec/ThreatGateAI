"""Finding ORM model — one row per finding per analysis.

Critical security properties:
- content_hash (SHA256 of file_path + code_snippet + rule_id) ensures integrity
  and enables cross-analysis deduplication
- No raw SQL: all writes go through SQLAlchemy ORM
- code_snippet is purged after finding_code_retention_days (GDPR compliance)
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from packages.core.models.base import Base

if TYPE_CHECKING:
    from packages.core.models.pr_analysis import PRAnalysis
    from packages.core.models.repo import Repo

if TYPE_CHECKING:
    from packages.core.models.pr_analysis import PRAnalysis
    from packages.core.models.repo import Repo


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("pr_analyses.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    repo_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("repos.id"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)

    # Severity: critical | high | medium | low | informational
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Numeric(3, 2), nullable=False)

    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)

    # Code content — purged after retention period
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    diff_hunk: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Classification
    cwe_id: Mapped[str | None] = mapped_column(String(20), nullable=True)
    owasp_agentic: Mapped[str | None] = mapped_column(String(50), nullable=True)
    maestro_layer: Mapped[str | None] = mapped_column(String(50), nullable=True)
    stride_category: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Detection provenance
    detection_layer: Mapped[str] = mapped_column(
        String(20), nullable=False
    )  # deterministic | semgrep | llm | merged
    source_layers: Mapped[list[str]] = mapped_column(ARRAY(String), nullable=False)

    # Status
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="open"
    )  # open | acknowledged | fixed | false_positive
    false_positive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    patch_pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    suggested_fix: Mapped[str | None] = mapped_column(Text, nullable=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Integrity — SHA256(file_path + code_snippet + rule_id)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    analysis: Mapped[PRAnalysis] = relationship("PRAnalysis", back_populates="findings")
    repo: Mapped[Repo] = relationship("Repo", back_populates="findings")

    @staticmethod
    def compute_content_hash(file_path: str, code_snippet: str, rule_id: str) -> str:
        """Compute SHA256 integrity hash for this finding."""
        raw = f"{file_path}\x00{code_snippet}\x00{rule_id}"
        return hashlib.sha256(raw.encode()).hexdigest()
