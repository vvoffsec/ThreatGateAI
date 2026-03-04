"""GitHub webhook handler — primary security boundary (TB-1).

Security responsibilities:
- HMAC signature already verified by SignatureVerificationMiddleware before reaching here
- Delivery GUID already deduplicated by middleware
- All processing is async; immediate HTTP 202 returned (< 1s)
- Check run created as in_progress before enqueuing job
- No PR content stored or logged here — only identifiers (SHA, PR number, repo ID)
- Rate limiting per installation_id enforced here

Supported events:
  pull_request:         opened / synchronize / reopened → analyze_pr
  check_run:            requested_action → generate_patch / explain_findings
  check_suite:          rerequested → re-analyze
  issue_comment:        @threatgateai commands
  pull_request_review_comment: @threatgateai commands
"""

from __future__ import annotations

import json
import time
from typing import Any

import structlog
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

logger = structlog.get_logger(__name__)

router = APIRouter()

# PR events that trigger analysis
_ANALYZE_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened"})


@router.post("/webhooks/github", status_code=202)
async def github_webhook(request: Request) -> Response:
    """Receive and dispatch GitHub webhook events.

    Returns 202 immediately. All processing is async via ARQ worker.
    """
    # Raw body was verified by SignatureVerificationMiddleware
    raw_body: bytes = request.state.raw_body
    delivery_id: str = request.state.delivery_id
    event_type: str = request.headers.get("X-GitHub-Event", "")

    try:
        payload: dict[str, Any] = json.loads(raw_body)
    except json.JSONDecodeError:
        logger.warning("webhook_invalid_json", delivery_id=delivery_id)
        return JSONResponse({"detail": "Invalid JSON"}, status_code=400)

    logger.info(
        "webhook_received",
        event_type=event_type,
        action=payload.get("action"),
        delivery_id=delivery_id,
        repo=payload.get("repository", {}).get("full_name"),
    )

    # ── Rate limit per installation ────────────────────────────────
    installation_id = str(payload.get("installation", {}).get("id", "unknown"))
    redis = request.app.state.redis
    rate_key = f"ratelimit:install:{installation_id}"
    count = await redis.incr(rate_key)
    if count == 1:
        await redis.expire(rate_key, 60)  # 1-minute window

    settings = request.app.state.settings
    if count > settings.rate_limit_per_installation:
        logger.warning(
            "webhook_rate_limited",
            installation_id=installation_id,
            count=count,
        )
        return JSONResponse(
            {"detail": "Rate limit exceeded"},
            status_code=429,
            headers={"Retry-After": "60"},
        )

    # ── Route by event type ────────────────────────────────────────
    handler_result: dict[str, Any] = {}

    if event_type == "pull_request":
        handler_result = await _handle_pull_request(request, payload, delivery_id)

    elif event_type == "check_run":
        handler_result = await _handle_check_run(request, payload, delivery_id)

    elif event_type == "check_suite":
        handler_result = await _handle_check_suite(request, payload, delivery_id)

    elif event_type in {"issue_comment", "pull_request_review_comment"}:
        handler_result = await _handle_comment_command(request, payload, delivery_id)

    else:
        logger.debug("webhook_event_ignored", event_type=event_type)
        return JSONResponse({"status": "ignored", "event": event_type})

    return JSONResponse({"status": "accepted", **handler_result})


async def _handle_pull_request(
    request: Request,
    payload: dict[str, Any],
    delivery_id: str,
) -> dict[str, Any]:
    """Handle pull_request events — enqueue analyze_pr job."""
    action = payload.get("action")
    if action not in _ANALYZE_PR_ACTIONS:
        return {"action": action, "queued": False, "reason": "action_ignored"}

    pr = payload.get("pull_request", {})
    repo = payload.get("repository", {})
    installation = payload.get("installation", {})

    pr_number = pr.get("number")
    head_sha = pr.get("head", {}).get("sha", "")
    base_sha = pr.get("base", {}).get("sha", "")
    repo_full_name = repo.get("full_name", "")
    repo_id_github = repo.get("id")
    installation_id = installation.get("id")

    if not all([pr_number, head_sha, repo_full_name, installation_id]):
        logger.warning("webhook_pr_missing_fields", pr_number=pr_number)
        return {"queued": False, "reason": "missing_required_fields"}

    # Enqueue the analysis job
    arq_pool = request.app.state.arq_pool
    job = await arq_pool.enqueue_job(
        "analyze_pr",
        installation_id=installation_id,
        repo_full_name=repo_full_name,
        repo_id_github=repo_id_github,
        pr_number=pr_number,
        head_sha=head_sha,
        base_sha=base_sha,
        delivery_id=delivery_id,
        enqueued_at=int(time.time()),
    )

    logger.info(
        "analyze_pr_enqueued",
        job_id=job.job_id if job else None,
        repo=repo_full_name,
        pr_number=pr_number,
        head_sha=head_sha[:8],
    )

    return {
        "queued": True,
        "job_id": job.job_id if job else None,
        "pr_number": pr_number,
        "head_sha": head_sha[:8],
    }


async def _handle_check_run(
    request: Request,
    payload: dict[str, Any],
    delivery_id: str,
) -> dict[str, Any]:
    """Handle check_run requested_action events (Fix this / Explain findings buttons)."""
    action = payload.get("action")
    if action != "requested_action":
        return {"action": action, "queued": False}

    requested_action = payload.get("requested_action", {})
    identifier = requested_action.get("identifier", "")
    check_run = payload.get("check_run", {})
    repo = payload.get("repository", {})
    installation = payload.get("installation", {})
    pr_list = check_run.get("pull_requests", [])

    if not pr_list:
        return {"queued": False, "reason": "no_pr_associated"}

    pr_number = pr_list[0].get("number")
    head_sha = check_run.get("head_sha", "")
    repo_full_name = repo.get("full_name", "")
    installation_id = installation.get("id")

    arq_pool = request.app.state.arq_pool

    if identifier == "generate_patch":
        job = await arq_pool.enqueue_job(
            "generate_patch",
            installation_id=installation_id,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            head_sha=head_sha,
            delivery_id=delivery_id,
        )
        logger.info(
            "generate_patch_enqueued",
            job_id=job.job_id if job else None,
            repo=repo_full_name,
            pr_number=pr_number,
        )
        return {"queued": True, "task": "generate_patch", "job_id": job.job_id if job else None}

    elif identifier == "explain_findings":
        job = await arq_pool.enqueue_job(
            "explain_findings",
            installation_id=installation_id,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            head_sha=head_sha,
        )
        return {"queued": True, "task": "explain_findings", "job_id": job.job_id if job else None}

    return {"queued": False, "reason": f"unknown_identifier:{identifier}"}


async def _handle_check_suite(
    request: Request,
    payload: dict[str, Any],
    delivery_id: str,
) -> dict[str, Any]:
    """Handle check_suite rerequested — re-run analysis."""
    action = payload.get("action")
    if action != "rerequested":
        return {"action": action, "queued": False}

    check_suite = payload.get("check_suite", {})
    repo = payload.get("repository", {})
    installation = payload.get("installation", {})
    pr_list = check_suite.get("pull_requests", [])

    if not pr_list:
        return {"queued": False, "reason": "no_pr_associated"}

    pr_number = pr_list[0].get("number")
    head_sha = check_suite.get("head_sha", "")
    base_sha = pr_list[0].get("base", {}).get("sha", "")
    repo_full_name = repo.get("full_name", "")
    installation_id = installation.get("id")

    arq_pool = request.app.state.arq_pool
    job = await arq_pool.enqueue_job(
        "analyze_pr",
        installation_id=installation_id,
        repo_full_name=repo_full_name,
        repo_id_github=repo.get("id"),
        pr_number=pr_number,
        head_sha=head_sha,
        base_sha=base_sha,
        delivery_id=delivery_id,
        enqueued_at=int(time.time()),
        is_rerun=True,
    )

    return {"queued": True, "task": "analyze_pr", "job_id": job.job_id if job else None}


async def _handle_comment_command(
    request: Request,
    payload: dict[str, Any],
    delivery_id: str,
) -> dict[str, Any]:
    """Handle @threatgateai commands in PR comments."""
    comment = payload.get("comment", {})
    body = comment.get("body", "")

    if "@threatgateai" not in body.lower():
        return {"queued": False, "reason": "not_a_command"}

    repo = payload.get("repository", {})
    installation = payload.get("installation", {})
    pr_number = payload.get("issue", {}).get("number") or payload.get("pull_request", {}).get(
        "number"
    )

    parsed = _extract_command(body)
    if not parsed:
        return {"queued": False, "reason": "unrecognized_command"}

    command, payload_text = parsed
    arq_pool = request.app.state.arq_pool

    if command == "qa":
        job = await arq_pool.enqueue_job(
            "handle_qa_comment",
            installation_id=installation.get("id"),
            repo_full_name=repo.get("full_name"),
            repo_id_github=repo.get("id"),
            pr_number=pr_number,
            comment_id=comment.get("id"),
            question=payload_text,
            comment_author=comment.get("user", {}).get("login", "unknown"),
            delivery_id=delivery_id,
        )
        logger.info(
            "qa_comment_enqueued",
            job_id=job.job_id if job else None,
            repo=repo.get("full_name"),
            pr_number=pr_number,
        )
        return {"queued": True, "command": command, "job_id": job.job_id if job else None}

    # Fixed commands (generate_patch, explain_findings, analyze)
    job = await arq_pool.enqueue_job(
        "handle_comment_command",
        command=command,
        installation_id=installation.get("id"),
        repo_full_name=repo.get("full_name"),
        pr_number=pr_number,
        comment_id=comment.get("id"),
    )

    return {"queued": True, "command": command, "job_id": job.job_id if job else None}


_MIN_QUESTION_LENGTH = 5


def _extract_command(body: str) -> tuple[str, str] | None:
    """Extract command from @threatgateai mention.

    Returns (command_type, payload) or None.
    Fixed commands are checked first for backward compat; remaining text
    after the mention is treated as a free-form Q&A question.
    """
    body_lower = body.lower()

    # Fixed commands (checked first)
    if "generate patch" in body_lower or "fix" in body_lower:
        return ("generate_patch", "")
    if "explain" in body_lower:
        return ("explain_findings", "")
    if "analyze" in body_lower:
        return ("analyze", "")

    # Free-form Q&A: extract everything after @threatgateai
    import re

    match = re.search(r"@threatgateai\s+(.*)", body, re.IGNORECASE | re.DOTALL)
    if match:
        question = match.group(1).strip()
        if len(question) >= _MIN_QUESTION_LENGTH:
            return ("qa", question)

    return None
