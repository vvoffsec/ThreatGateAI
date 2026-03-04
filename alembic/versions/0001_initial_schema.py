"""Initial schema — repos, pr_analyses, findings, threat_snapshots, audit_logs.

Revision ID: 0001
Revises:
Create Date: 2026-03-03
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── repos ──────────────────────────────────────────────────────
    op.create_table(
        "repos",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("github_id", sa.BigInteger(), nullable=False, unique=True),
        sa.Column("full_name", sa.String(255), nullable=False, unique=True),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column("default_branch", sa.String(100), server_default="main"),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_repos_github_id", "repos", ["github_id"])
    op.create_index("ix_repos_installation_id", "repos", ["installation_id"])

    # ── pr_analyses ────────────────────────────────────────────────
    op.create_table(
        "pr_analyses",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("repo_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("repos.id"), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("head_sha", sa.String(40), nullable=False),
        sa.Column("base_sha", sa.String(40), nullable=False),
        sa.Column("check_run_id", sa.BigInteger(), nullable=True),
        sa.Column("status", sa.String(50), nullable=False, server_default="pending"),
        sa.Column("conclusion", sa.String(20), nullable=True),
        sa.Column("merge_gate", sa.String(10), nullable=True),
        sa.Column("pr_summary", sa.Text(), nullable=True),
        sa.Column("threat_delta_json", postgresql.JSONB(), nullable=True),
        sa.Column("llm_model_used", sa.String(100), nullable=True),
        sa.Column("llm_tokens_used", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("repo_id", "pr_number", "head_sha", name="uq_pr_analyses_repo_pr_sha"),
    )
    op.create_index("ix_pr_analyses_repo_id", "pr_analyses", ["repo_id"])

    # ── findings ───────────────────────────────────────────────────
    op.create_table(
        "findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("pr_analyses.id", ondelete="CASCADE"), nullable=False),
        sa.Column("repo_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("repos.id"), nullable=False),
        sa.Column("rule_id", sa.String(255), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("confidence", sa.Numeric(3, 2), nullable=False),
        sa.Column("file_path", sa.String(1024), nullable=False),
        sa.Column("start_line", sa.Integer(), nullable=False),
        sa.Column("end_line", sa.Integer(), nullable=False),
        sa.Column("code_snippet", sa.Text(), nullable=True),
        sa.Column("diff_hunk", sa.Text(), nullable=True),
        sa.Column("cwe_id", sa.String(20), nullable=True),
        sa.Column("owasp_agentic", sa.String(50), nullable=True),
        sa.Column("maestro_layer", sa.String(50), nullable=True),
        sa.Column("stride_category", sa.String(50), nullable=True),
        sa.Column("detection_layer", sa.String(20), nullable=False),
        sa.Column("source_layers", postgresql.ARRAY(sa.String()), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("false_positive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("patch_pr_number", sa.Integer(), nullable=True),
        sa.Column("suggested_fix", sa.Text(), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_findings_analysis_id", "findings", ["analysis_id"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_content_hash", "findings", ["content_hash"])

    # ── threat_snapshots ───────────────────────────────────────────
    op.create_table(
        "threat_snapshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("repo_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("repos.id"), nullable=False),
        sa.Column("commit_sha", sa.String(40), nullable=False),
        sa.Column("ref", sa.String(255), nullable=False),
        sa.Column("snapshot_json", postgresql.JSONB(), nullable=False),
        sa.Column("node_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edge_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("computed_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("repo_id", "commit_sha", name="uq_threat_snapshots_repo_sha"),
    )
    op.create_index("ix_threat_snapshots_repo_id", "threat_snapshots", ["repo_id"])

    # ── audit_logs (INSERT-ONLY, partitioned) ──────────────────────
    op.execute("""
        CREATE TABLE audit_logs (
            id BIGSERIAL,
            event_type TEXT NOT NULL,
            actor TEXT,
            repo_full_name TEXT,
            pr_number INTEGER,
            analysis_id UUID,
            finding_id UUID,
            event_data JSONB NOT NULL DEFAULT '{}',
            ip_address INET,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        ) PARTITION BY RANGE (created_at)
    """)
    op.execute("""
        CREATE INDEX ix_audit_logs_event_type ON audit_logs (event_type)
    """)
    op.execute("""
        CREATE INDEX ix_audit_logs_repo ON audit_logs (repo_full_name)
    """)
    op.execute("""
        CREATE INDEX ix_audit_logs_created_at ON audit_logs (created_at)
    """)
    # Create initial partitions (current + next 2 months)
    op.execute("""
        CREATE TABLE audit_logs_2026_03
        PARTITION OF audit_logs
        FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')
    """)
    op.execute("""
        CREATE TABLE audit_logs_2026_04
        PARTITION OF audit_logs
        FOR VALUES FROM ('2026-04-01') TO ('2026-05-01')
    """)
    op.execute("""
        CREATE TABLE audit_logs_2026_05
        PARTITION OF audit_logs
        FOR VALUES FROM ('2026-05-01') TO ('2026-06-01')
    """)

    # ── DB role permissions ────────────────────────────────────────
    # NOTE: Run as superuser during initial setup.
    # The app role cannot UPDATE or DELETE audit_logs.
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatgateai_app') THEN
                REVOKE UPDATE, DELETE ON audit_logs FROM threatgateai_app;
            END IF;
        END $$
    """)


def downgrade() -> None:
    op.drop_table("audit_logs_2026_05")
    op.drop_table("audit_logs_2026_04")
    op.drop_table("audit_logs_2026_03")
    op.execute("DROP TABLE IF EXISTS audit_logs")
    op.drop_table("threat_snapshots")
    op.drop_table("findings")
    op.drop_table("pr_analyses")
    op.drop_table("repos")
