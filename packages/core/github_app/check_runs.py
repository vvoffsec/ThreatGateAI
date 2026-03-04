"""GitHub Check Run create/update helpers.

Handles pagination of annotations (GitHub max 50 per call).
Manages in_progress → success/failure/neutral lifecycle.
"""

from __future__ import annotations

from typing import Any

import httpx
import structlog

logger = structlog.get_logger(__name__)

_MAX_ANNOTATIONS_PER_CALL = 50
_CHECK_RUN_NAME = "ThreatGateAI Security Review"


async def create_check_run_in_progress(
    client: httpx.AsyncClient,
    repo_full_name: str,
    head_sha: str,
    details_url: str | None = None,
) -> int:
    """Create a check run in in_progress state. Returns check_run_id."""
    payload: dict[str, Any] = {
        "name": _CHECK_RUN_NAME,
        "head_sha": head_sha,
        "status": "in_progress",
        "output": {
            "title": "Analysis in progress…",
            "summary": "ThreatGateAI is analyzing this PR. Results will appear shortly.",
        },
    }
    if details_url:
        payload["details_url"] = details_url

    resp = await client.post(f"/repos/{repo_full_name}/check-runs", json=payload)
    resp.raise_for_status()
    check_run_id: int = resp.json()["id"]
    logger.info(
        "check_run_created",
        repo=repo_full_name,
        head_sha=head_sha[:8],
        check_run_id=check_run_id,
    )
    return check_run_id


async def update_check_run_complete(
    client: httpx.AsyncClient,
    repo_full_name: str,
    check_run_id: int,
    conclusion: str,
    title: str,
    summary: str,
    annotations: list[dict[str, Any]],
    actions: list[dict[str, Any]] | None = None,
    text: str | None = None,
) -> None:
    """Update a check run to completed state with findings annotations.

    Handles the GitHub 50-annotation-per-call limit by making multiple requests:
    - First call: status=completed + conclusion + first 50 annotations
    - Subsequent calls: status=completed + next 50 annotations (update again)
    """
    # Clamp annotation_level values to GitHub-accepted values
    for ann in annotations:
        level = ann.get("annotation_level", "warning")
        if level not in {"notice", "warning", "failure"}:
            ann["annotation_level"] = "warning"

    # First batch — also sets conclusion
    first_batch = annotations[:_MAX_ANNOTATIONS_PER_CALL]
    payload: dict[str, Any] = {
        "status": "completed",
        "conclusion": conclusion,
        "output": {
            "title": title,
            "summary": summary,
            "annotations": first_batch,
        },
    }
    if text:
        payload["output"]["text"] = text
    if actions:
        payload["actions"] = actions[:3]  # GitHub max 3 actions

    resp = await client.patch(
        f"/repos/{repo_full_name}/check-runs/{check_run_id}",
        json=payload,
    )
    resp.raise_for_status()
    logger.info(
        "check_run_updated",
        repo=repo_full_name,
        check_run_id=check_run_id,
        conclusion=conclusion,
        annotations_total=len(annotations),
        annotations_in_batch=len(first_batch),
    )

    # Remaining annotation batches
    remaining = annotations[_MAX_ANNOTATIONS_PER_CALL:]
    batch_num = 2
    while remaining:
        batch = remaining[:_MAX_ANNOTATIONS_PER_CALL]
        remaining = remaining[_MAX_ANNOTATIONS_PER_CALL:]
        patch_payload: dict[str, Any] = {
            "output": {
                "title": title,
                "summary": summary,
                "annotations": batch,
            }
        }
        resp = await client.patch(
            f"/repos/{repo_full_name}/check-runs/{check_run_id}",
            json=patch_payload,
        )
        resp.raise_for_status()
        logger.debug(
            "check_run_annotation_batch",
            batch=batch_num,
            count=len(batch),
        )
        batch_num += 1


def build_check_run_title(finding_counts: dict[str, int], conclusion: str) -> str:
    """Build check run output title from severity counts."""
    parts = []
    for sev in ("critical", "high", "medium", "low"):
        count = finding_counts.get(sev, 0)
        if count:
            parts.append(f"{count} {sev.capitalize()}")

    if not parts:
        if conclusion == "success":
            return "No security issues found"
        return "Analysis complete"

    gate = "MERGE BLOCKED" if conclusion == "failure" else "Review recommended"
    return " · ".join(parts) + f" — {gate}"


def severity_to_annotation_level(severity: str) -> str:
    """Map ThreatGateAI severity to GitHub annotation level."""
    mapping = {
        "critical": "failure",
        "high": "failure",
        "medium": "warning",
        "low": "notice",
        "informational": "notice",
    }
    return mapping.get(severity.lower(), "warning")
