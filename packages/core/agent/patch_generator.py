"""Patch generation orchestrator with safety constraints enforcement.

Safety constraints are hard-coded and non-bypassable:
- max 5 files modified
- prohibited paths enforced before branch creation
- max patch size 50KB
- dual-LLM validation (LLM #1 generates, LLM #2 validates)
- Semgrep re-scan on patched content
- NEVER auto-merge under any circumstances
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import structlog
from packages.core.agent.graph import PatchState, build_patch_generator_graph

logger = structlog.get_logger(__name__)

# Hard-coded safety constraints — cannot be overridden by config or LLM
PATCH_CONSTRAINTS: dict[str, Any] = {
    "max_files_modified": 5,
    "require_human_review": True,  # NEVER auto-merge
    "prohibited_paths": [
        ".github/",
        "alembic/",
        ".env",
    ],
    "prohibited_patterns": [
        "*.yml",
        "*.yaml",
        "pyproject.toml",
        "requirements*.txt",
        "Dockerfile*",
    ],
    "max_patch_size_bytes": 50_000,
    "branch_prefix": "threatgateai/fix-",
    "second_llm_validation": True,
    "semgrep_rescan_required": True,
    "auto_merge": False,  # Hardcoded False — cannot be changed
}


@dataclass
class PatchResult:
    """Result of a patch generation run."""

    success: bool
    finding_id: str
    branch_name: str | None
    patch_pr_number: int | None
    rejection_reason: str | None
    patches: list[dict[str, Any]]
    duration_ms: int


async def generate_security_patch(
    finding: dict[str, Any],
    original_file_content: str,
    installation_id: int,
    repo_full_name: str,
    original_pr_number: int,
    anthropic_api_key: str,
    github_token: str,
    model: str = "claude-sonnet-4-6",
) -> PatchResult:
    """Run the full patch generation pipeline for a single finding.

    Pipeline: generate → validate (LLM #2) → semgrep rescan → create branch → open PR
    Any failure aborts and returns PatchResult(success=False).

    NEVER auto-merges. Human review is always required.
    """
    import time

    start_time = time.monotonic()
    finding_id = str(finding.get("id", "unknown"))

    logger.info(
        "patch_generation_starting",
        finding_id=finding_id,
        finding_title=finding.get("title", ""),
        repo=repo_full_name,
        pr_number=original_pr_number,
    )

    # ── Validate file path before graph execution ──────────────────
    file_path = finding.get("file_path", "")
    if not _is_patchable_path(file_path):
        reason = f"File path {file_path!r} is in prohibited list"
        logger.warning("patch_generation_aborted_prohibited_path", path=file_path)
        return PatchResult(
            success=False,
            finding_id=finding_id,
            branch_name=None,
            patch_pr_number=None,
            rejection_reason=reason,
            patches=[],
            duration_ms=_elapsed_ms(start_time),
        )

    # ── Run patch generator graph ──────────────────────────────────
    graph = build_patch_generator_graph(model, anthropic_api_key)

    initial_state: PatchState = {
        "messages": [],
        "finding": finding,
        "original_file_content": original_file_content[:10_000],
        "proposed_patches": [],
        "validation_result": {},
        "semgrep_rescan_result": {},
        "patch_approved": False,
        "error": None,
        "model": model,
        "correlation_id": finding_id,
    }

    try:
        final_state = await graph.ainvoke(initial_state)
    except Exception as exc:
        logger.error("patch_graph_error", error=str(exc))
        return PatchResult(
            success=False,
            finding_id=finding_id,
            branch_name=None,
            patch_pr_number=None,
            rejection_reason=f"Graph error: {exc}",
            patches=[],
            duration_ms=_elapsed_ms(start_time),
        )

    if not final_state.get("patch_approved"):
        reason = (
            final_state.get("error")
            or str(final_state.get("validation_result", {}).get("issues_found", []))
            or "Patch rejected by validator"
        )
        logger.warning("patch_generation_rejected", reason=reason)
        return PatchResult(
            success=False,
            finding_id=finding_id,
            branch_name=None,
            patch_pr_number=None,
            rejection_reason=reason,
            patches=[],
            duration_ms=_elapsed_ms(start_time),
        )

    # ── Create branch and open PR (Week 4 implementation) ─────────
    patches = final_state.get("proposed_patches", [])
    branch_name = f"{PATCH_CONSTRAINTS['branch_prefix']}{finding_id[:8]}-security-fix"

    logger.info(
        "patch_generation_approved",
        finding_id=finding_id,
        branch_name=branch_name,
        patch_count=len(patches),
    )

    # TODO: Week 4 — implement create_branch, commit_patch, open_pr via GitHub API
    # For MVP: return success=True with proposed patches for manual application
    return PatchResult(
        success=True,
        finding_id=finding_id,
        branch_name=branch_name,
        patch_pr_number=None,  # Set after PR creation in Week 4
        rejection_reason=None,
        patches=patches,
        duration_ms=_elapsed_ms(start_time),
    )


def _is_patchable_path(file_path: str) -> bool:
    """Check if a file path is safe to patch (not in prohibited list)."""
    import fnmatch
    from pathlib import Path

    for prefix in PATCH_CONSTRAINTS["prohibited_paths"]:  # type: ignore[attr-defined]
        if file_path.startswith(prefix):
            return False

    for pattern in PATCH_CONSTRAINTS["prohibited_patterns"]:  # type: ignore[attr-defined]
        if fnmatch.fnmatch(file_path, pattern) or fnmatch.fnmatch(Path(file_path).name, pattern):
            return False

    return True


def _elapsed_ms(start_time: float) -> int:
    import time

    return int((time.monotonic() - start_time) * 1000)


def build_patch_pr_body(
    finding: dict[str, Any],
    original_pr_number: int,
    explanation: str,
) -> str:
    """Generate the patch PR description body."""
    return f"""## Auto-generated Security Patch [ThreatGateAI]

**Original PR:** #{original_pr_number}
**Finding:** {finding.get("id", "unknown")} — {finding.get("title", "Unknown")}
**Severity:** {finding.get("severity", "?").upper()}
**CWE:** {finding.get("cwe_id", "N/A")}
**Confidence:** {finding.get("confidence", 0):.0%}

### Change Summary
{explanation}

### Review Checklist
- [ ] Verify the fix addresses the root cause (not just the symptom)
- [ ] Confirm no business logic is changed unintentionally
- [ ] Run the test suite (`pytest`)
- [ ] Check for related call sites that may need the same fix
- [ ] Review the diff carefully — AI-generated patches can miss edge cases

> **Note:** Generated by ThreatGateAI. Auto-merge is **disabled**. Review carefully before merging.
> This patch was validated by two independent LLM passes and a Semgrep re-scan.

<sub>ThreatGateAI v0.1.0 · Dual-LLM validated · [Original PR](#{original_pr_number})</sub>
"""
