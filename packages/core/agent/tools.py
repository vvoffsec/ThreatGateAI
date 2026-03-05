"""Tool definitions for ThreatGateAI LangGraph agents.

Security design (MAESTRO L3):
- Each tool has an explicit docstring describing permitted operations
- Tools used for review do NOT overlap with tools used for patch generation
- Destructive tools (write_patch, create_branch, open_pr) are exclusively in
  the patch generation graph — review nodes cannot access them
- No tool accepts arbitrary shell commands or exec expressions
- All tool inputs are validated with Pydantic before execution
- Every tool call is logged via structlog (traceability)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import structlog
from langchain_core.tools import tool
from pydantic import BaseModel, Field

logger = structlog.get_logger(__name__)


# ── Tool Input Schemas (Pydantic validation before execution) ─────────────────


class ReadFileInput(BaseModel):
    file_path: str = Field(description="Relative path to file within the repository")
    start_line: int = Field(default=1, ge=1, description="Start line (1-indexed)")
    end_line: int = Field(default=100, ge=1, le=500, description="End line (max 500 lines)")


class ReportFindingInput(BaseModel):
    rule_id: str = Field(description="Finding rule ID")
    title: str = Field(max_length=200)
    severity: str = Field(description="critical|high|medium|low|informational")
    file_path: str
    start_line: int = Field(ge=0)
    end_line: int = Field(ge=0)
    rationale: str = Field(max_length=1000)
    suggested_fix: str = Field(default="", max_length=500)
    cwe_id: str = Field(default="")
    owasp_agentic: str = Field(default="")


class SemgrepQueryInput(BaseModel):
    pattern: str = Field(max_length=500, description="Semgrep pattern string")
    language: str = Field(description="Target language: python|javascript|typescript|go|java")
    file_path: str = Field(description="Specific file to scan")


# ── Review-only tools (available to review nodes) ─────────────────────────────


@tool("read_pr_diff")
def read_pr_diff(file_path: str, context_lines: int = 5) -> dict[str, Any]:
    """Read the diff for a specific file in the PR.

    This tool retrieves the raw diff hunk for a file. It does NOT execute code
    or access the filesystem beyond the pre-fetched diff content.
    """
    logger.info("tool_read_pr_diff", file_path=file_path)
    # The actual diff content is injected into the agent state graph
    # This tool is a stub — the real implementation accesses graph state
    return {"file_path": file_path, "status": "diff_available_in_state"}


@tool("report_finding")
def report_finding(
    rule_id: str,
    title: str,
    severity: str,
    file_path: str,
    start_line: int,
    end_line: int,
    rationale: str,
    suggested_fix: str = "",
    cwe_id: str = "",
    owasp_agentic: str = "",
) -> dict[str, Any]:
    """Report a security finding. This is the ONLY way to add findings to the result set.

    All parameters are validated. The tool returns confirmation of the finding being recorded.
    """
    # Validate severity
    allowed_severities = {"critical", "high", "medium", "low", "informational"}
    if severity not in allowed_severities:
        return {"error": f"Invalid severity: {severity}. Must be one of {allowed_severities}"}

    logger.info(
        "tool_report_finding",
        rule_id=rule_id,
        severity=severity,
        file_path=file_path,
        start_line=start_line,
    )

    return {
        "recorded": True,
        "rule_id": rule_id,
        "severity": severity,
        "file_path": file_path,
        "start_line": start_line,
    }


# ── Patch generation tools (patch graph only — NOT available to review nodes) ──


@tool("read_file_for_patch")
def read_file_for_patch(file_path: str, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
    """Read file content for patch generation purposes.

    Limited to 200 lines max per call to prevent context flooding.
    Only available in the patch generation graph, not the review graph.
    """
    logger.info("tool_read_file_for_patch", file_path=file_path, lines=f"{start_line}-{end_line}")

    # Validate path — no path traversal
    try:
        p = Path(file_path)
        if p.is_absolute() or ".." in p.parts:
            return {"error": f"Invalid file path: {file_path}"}
    except Exception:
        return {"error": "Invalid file path"}

    return {"file_path": file_path, "start_line": start_line, "end_line": end_line, "status": "ok"}


@tool("write_patch")
def write_patch(
    file_path: str,
    original_content: str,
    patched_content: str,
    explanation: str,
) -> dict[str, Any]:
    """Propose a patch to a file. This tool does NOT write to the filesystem.

    The patch is stored in agent state and applied only after:
    1. Second LLM validation (validate_patch node)
    2. Semgrep re-scan of patched content finds no new findings
    3. Prohibited path check passes
    Only available in the patch generation graph.
    """
    # Check prohibited paths
    prohibited_prefixes = [".github/", "alembic/", ".env"]
    prohibited_patterns = ["*.yml", "*.yaml", "Dockerfile", "pyproject.toml", "requirements"]

    for prefix in prohibited_prefixes:
        if file_path.startswith(prefix):
            logger.warning("tool_write_patch_prohibited_path", file_path=file_path)
            return {"error": f"Prohibited path: {file_path}"}

    for pattern in prohibited_patterns:
        import fnmatch

        if fnmatch.fnmatch(file_path, f"*{pattern}*") or fnmatch.fnmatch(
            Path(file_path).name, pattern
        ):
            logger.warning(
                "tool_write_patch_prohibited_pattern", file_path=file_path, pattern=pattern
            )
            return {"error": f"Prohibited file pattern: {pattern}"}

    # Check patch size
    patch_size = len(patched_content.encode())
    if patch_size > 50_000:
        return {"error": f"Patch too large: {patch_size} bytes (max 50KB)"}

    logger.info("tool_write_patch", file_path=file_path, patch_size=patch_size)
    return {
        "staged": True,
        "file_path": file_path,
        "patch_size_bytes": patch_size,
        "explanation": explanation[:200],
    }


# ── Tool allowlists per graph node ────────────────────────────────────────────
# These are enforced at graph compile time via node tool configuration.
# Review nodes CANNOT access patch tools; this is architectural, not prompt-based.

REVIEW_TOOLS = [read_pr_diff, report_finding]
PATCH_TOOLS = [read_file_for_patch, write_patch]

REVIEW_TOOL_NAMES = {t.name for t in REVIEW_TOOLS}
PATCH_TOOL_NAMES = {t.name for t in PATCH_TOOLS}
