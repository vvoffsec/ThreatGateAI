"""Hybrid detection engine orchestrator.

Runs all three detection layers and produces a unified, deduplicated finding list
with a fail-closed merge gate decision.

Architecture:
    PR Diff
      ├── Layer 1: Deterministic (detect-secrets + regex)        < 5s
      ├── Layer 2: Semgrep (community + 7 custom agentic rules)  < 30s
      └── Layer 3: LLM via Instructor (concurrent with Layer 2)  < 60s
                      │
                Aggregator (merge + deduplicate)
                Cross-layer confirmation → confidence boost
                Severity normalization (LLM-only Critical → High)
                      │
                FAIL-CLOSED GATE
                Critical/High → conclusion=failure

Security properties (MAESTRO L3, L5):
- Layer 1 runs independently of LLM (injection-resistant)
- If LLM times out → Semgrep-only results, status=partial_analysis
- If Semgrep finds Critical/High but LLM finds zero → REVIEWER_ANOMALY → neutral
- All tool calls logged with structlog (traceability)
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import structlog

from packages.core.detection.llm_analyzer import (
    PRSecurityAnalysis,
    analyze_pr_with_llm,
    check_for_discrepancy,
    convert_llm_findings,
)
from packages.core.detection.secret_scanner import scan_diff_for_secrets
from packages.core.detection.semgrep_runner import run_semgrep_on_files
from packages.core.detection.severity import (
    NormalizedFinding,
    RawFinding,
    apply_severity_rules,
    compute_merge_gate,
    normalize_and_deduplicate,
)

logger = structlog.get_logger(__name__)


@dataclass
class EngineResult:
    """Result of the full detection engine run."""

    findings: list[NormalizedFinding]
    conclusion: str  # success | failure | neutral
    status: str  # completed | partial_analysis | failed
    pr_summary: str
    threat_delta: list[dict]
    llm_available: bool
    llm_timed_out: bool
    reviewer_anomaly: bool
    duration_ms: int
    finding_counts: dict[str, int]
    llm_model: str
    redacted_diff: str  # diff with secrets replaced (for LLM context; not stored)


async def run_detection_engine(
    diff_content: str,
    changed_files: list[dict[str, Any]],
    ollama_base_url: str = "http://localhost:11434",
    model: str = "qwen2.5-coder:32b",
    semgrep_timeout: int = 30,
    llm_timeout: int = 120,
    repo_dir: Path | None = None,
    diff_size_limit: int = 512_000,
) -> EngineResult:
    """Run the full three-layer detection engine.

    Args:
        diff_content:    Full unified diff string
        changed_files:   GitHub PR file objects (list of dicts with 'filename', 'patch', etc.)
        ollama_base_url: Ollama server base URL (default: http://localhost:11434)
        model:           Ollama model name (default: qwen2.5-coder:32b)
        semgrep_timeout: Max seconds for Semgrep scan
        llm_timeout:     Max seconds for LLM analysis (local inference is slower)
        repo_dir:        Optional local repo dir (for Semgrep file access)
        diff_size_limit: Max diff bytes; larger diffs are truncated before LLM

    Returns:
        EngineResult with all findings, conclusion, and metadata
    """
    start_time = time.monotonic()
    all_raw_findings: list[RawFinding] = []

    logger.info(
        "detection_engine_starting",
        file_count=len(changed_files),
        diff_size=len(diff_content),
    )

    # ── Layer 1: Deterministic secret scanning ─────────────────────
    # Runs first — must complete before LLM receives any content
    logger.info("detection_layer1_starting", layer="deterministic")
    layer1_findings: list[RawFinding] = []
    redacted_diff = diff_content

    try:
        for file_info in changed_files:
            filename = file_info.get("filename", "")
            patch = file_info.get("patch", "")
            if patch:
                file_findings, redacted_patch = scan_diff_for_secrets(patch, filename)
                layer1_findings.extend(file_findings)
                # Replace patch with redacted version in our working copy
                file_info["_redacted_patch"] = redacted_patch

        # Build redacted full diff for LLM
        redacted_diff = _rebuild_redacted_diff(changed_files, diff_content)
        all_raw_findings.extend(layer1_findings)
        logger.info("detection_layer1_complete", findings=len(layer1_findings))
    except Exception as exc:
        logger.error("detection_layer1_error", error=str(exc))

    # ── Layers 2 + 3: Run Semgrep and LLM concurrently ────────────
    logger.info("detection_layers23_starting")

    semgrep_task = asyncio.create_task(
        run_semgrep_on_files(
            changed_files,
            repo_dir or Path("/tmp/threatgate-scan"),  # noqa: S108
            semgrep_timeout,
        )
    )

    llm_task = asyncio.create_task(
        analyze_pr_with_llm(
            redacted_diff[:diff_size_limit],
            changed_files,
            ollama_base_url,
            model,
            llm_timeout,
        )
    )

    # Await both — neither failure should crash the other
    semgrep_findings: list[RawFinding] = []
    llm_analysis: PRSecurityAnalysis | None = None
    llm_timed_out = False
    llm_available = True

    try:
        semgrep_findings = await semgrep_task
        logger.info("detection_layer2_complete", findings=len(semgrep_findings))
    except Exception as exc:
        logger.error("detection_layer2_error", error=str(exc))
        semgrep_task.cancel()

    try:
        llm_analysis, llm_timed_out = await llm_task
        if llm_analysis is None:
            llm_available = not llm_timed_out
        logger.info(
            "detection_layer3_complete",
            available=llm_available,
            timed_out=llm_timed_out,
            findings=len(llm_analysis.findings) if llm_analysis else 0,
        )
    except Exception as exc:
        logger.error("detection_layer3_error", error=str(exc))
        llm_available = False
        llm_task.cancel()

    # ── Aggregate raw findings ─────────────────────────────────────
    all_raw_findings.extend(semgrep_findings)
    if llm_analysis:
        all_raw_findings.extend(convert_llm_findings(llm_analysis))

    # ── Normalize, deduplicate, and apply severity rules ───────────
    normalized = normalize_and_deduplicate(all_raw_findings)
    normalized = apply_severity_rules(normalized)

    # ── Check for reviewer anomaly (Chain B mitigation) ────────────
    reviewer_anomaly = check_for_discrepancy(
        semgrep_findings,
        convert_llm_findings(llm_analysis) if llm_analysis else [],
    )

    # ── Fail-closed gate ───────────────────────────────────────────
    gate_conclusion = compute_merge_gate(normalized, llm_available, llm_timed_out)

    # If reviewer anomaly detected → override to neutral
    if reviewer_anomaly and gate_conclusion == "success":
        gate_conclusion = "neutral"

    # ── Finding counts ─────────────────────────────────────────────
    counts: dict[str, int] = {}
    for f in normalized:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    # ── Status ─────────────────────────────────────────────────────
    if llm_timed_out or not llm_available:
        status = "partial_analysis"
    elif reviewer_anomaly:
        status = "requires_human_review"
    else:
        status = "completed"

    duration_ms = int((time.monotonic() - start_time) * 1000)

    logger.info(
        "detection_engine_complete",
        status=status,
        conclusion=gate_conclusion,
        total_findings=len(normalized),
        finding_counts=counts,
        duration_ms=duration_ms,
        reviewer_anomaly=reviewer_anomaly,
    )

    return EngineResult(
        findings=normalized,
        conclusion=gate_conclusion,
        status=status,
        pr_summary=llm_analysis.pr_summary if llm_analysis else _fallback_summary(changed_files),
        threat_delta=llm_analysis.threat_delta if llm_analysis else [],
        llm_available=llm_available,
        llm_timed_out=llm_timed_out,
        reviewer_anomaly=reviewer_anomaly,
        duration_ms=duration_ms,
        finding_counts=counts,
        llm_model=model,
        redacted_diff=redacted_diff,
    )


def findings_to_annotations(
    findings: list[NormalizedFinding],
    max_annotations: int = 50,
) -> list[dict[str, Any]]:
    """Convert NormalizedFinding objects to GitHub check run annotation dicts."""
    from packages.core.github_app.check_runs import severity_to_annotation_level

    annotations: list[dict[str, Any]] = []
    for f in findings[:max_annotations]:
        # Skip informational findings from annotations (too noisy)
        if f.severity == "informational":
            continue

        annotation: dict[str, Any] = {
            "path": f.file_path,
            "start_line": max(f.start_line, 1),
            "end_line": max(f.end_line, f.start_line, 1),
            "annotation_level": severity_to_annotation_level(f.severity),
            "title": f"{f.severity.upper()}: {f.title}",
            "message": _build_annotation_message(f),
            "raw_details": _build_annotation_raw_details(f),
        }
        annotations.append(annotation)

    return annotations


def _build_annotation_message(f: NormalizedFinding) -> str:
    parts = [f.rationale or f.title]
    if f.cwe_id:
        parts.append(f.cwe_id)
    if f.owasp_agentic:
        parts.append(f.owasp_agentic)
    if f.maestro_layer:
        parts.append(f.maestro_layer)
    if f.suggested_fix:
        parts.append(f"Fix: {f.suggested_fix}")
    return " · ".join(parts)[:1000]


def _build_annotation_raw_details(f: NormalizedFinding) -> str:
    import json

    return json.dumps(
        {
            "rule_id": f.rule_id,
            "confidence": f.confidence,
            "source_layers": f.source_layers,
            "maestro_layer": f.maestro_layer,
            "cwe": f.cwe_id,
        }
    )


def _fallback_summary(changed_files: list[dict]) -> str:
    """Generate a basic summary when LLM is unavailable."""
    file_names = [f.get("filename", "") for f in changed_files[:5]]
    files_str = ", ".join(f"`{fn}`" for fn in file_names)
    extra = f" and {len(changed_files) - 5} more" if len(changed_files) > 5 else ""
    return (
        f"This PR modifies {len(changed_files)} file(s): {files_str}{extra}. "
        f"LLM analysis was unavailable; results based on deterministic and Semgrep scans only."
    )


def _rebuild_redacted_diff(changed_files: list[dict], original_diff: str) -> str:
    """Best-effort: rebuild diff with redacted patches substituted in."""
    # Simple approach: if any file had secrets, the whole diff is considered redacted
    # A more precise implementation would reconstruct per-file patches
    has_redactions = any("_redacted_patch" in f for f in changed_files)
    if not has_redactions:
        return original_diff

    # Rebuild per-file diff sections with redacted patches
    lines: list[str] = []
    for file_info in changed_files:
        filename = file_info.get("filename", "")
        patch = file_info.get("_redacted_patch") or file_info.get("patch", "")
        if patch:
            lines.append(f"--- a/{filename}")
            lines.append(f"+++ b/{filename}")
            lines.append(patch)
    return "\n".join(lines)
