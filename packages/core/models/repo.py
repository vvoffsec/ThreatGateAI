"""Repository ORM model."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, Boolean, DateTime, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from packages.core.models.base import Base

if TYPE_CHECKING:
    from packages.core.models.finding import Finding
    from packages.core.models.pr_analysis import PRAnalysis

if TYPE_CHECKING:
    from packages.core.models.finding import Finding
    from packages.core.models.pr_analysis import PRAnalysis


class Repo(Base):
    __tablename__ = "repos"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    github_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    installation_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    default_branch: Mapped[str] = mapped_column(String(100), default="main")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    analyses: Mapped[list[PRAnalysis]] = relationship(
        "PRAnalysis", back_populates="repo", lazy="select"
    )
    findings: Mapped[list[Finding]] = relationship("Finding", back_populates="repo", lazy="select")
