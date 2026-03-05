"""Audit log ORM model — INSERT-ONLY append-only table.

Security properties:
- The application DB user has INSERT privilege only (no UPDATE, DELETE, DDL)
- Partitioned by month (see Alembic migration for partition setup)
- Never contains raw code content — only identifiers and event metadata
- IP address stored as INET type in PostgreSQL
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Integer, String, func
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from packages.core.models.base import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)

    # What happened
    event_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # e.g.: webhook_received | check_run_created | finding_suppressed |
    #        analysis_started | analysis_completed | patch_pr_created |
    #        rate_limit_exceeded | signature_invalid | token_refreshed

    # Who/where
    actor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    repo_full_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(INET, nullable=True)

    # References
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)

    # Event payload (no code content, no secrets)
    event_data: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    # Note: REVOKE UPDATE, DELETE ON audit_logs FROM threatgateai_app;
    # enforced in migration SQL — the ORM model itself cannot enforce this.
