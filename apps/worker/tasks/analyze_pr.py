"""analyze_pr ARQ task — full PR analysis pipeline.

Pipeline:
1. Acquire installation token (cached in Redis)
2. Create check run in_progress
3. Fetch PR diff files
4. Run detection engine (Layer 1 + 2 + 3)
5. Persist findings + pr_analysis to PostgreSQL
6. Update check run (success/failure/neutral + annotations)
7. Post/update PR comment
8. Write audit log entry
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from packages.core.detection.engine import (
    EngineResult,
    findings_to_annotations,
    run_detection_engine,
)
from packages.core.github_app.check_runs import (
    build_check_run_title,
    create_check_run_in_progress,
    update_check_run_complete,
)
from packages.core.github_app.client import GitHubAppClient
from packages.core.github_app.pr_comment import build_pr_comment, post_or_update_pr_comment
from packages.core.models.audit_log import AuditLog
from packages.core.models.finding import Finding
from packages.core.models.pr_analysis import PRAnalysis
from packages.core.models.repo import Repo

logger = structlog.get_logger(__name__)


async def analyze_pr(
    ctx: dict[str, Any],
    *,
    installation_id: int,
    repo_full_name: str,
    repo_id_github: int,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    delivery_id: str = "",
    enqueued_at: int = 0,
    is_rerun: bool = False,
) -> dict[str, Any]:
    """ARQ task: full PR security analysis pipeline."""

    # Bind structured log context for this task
    with structlog.contextvars.bound_contextvars(
        task="analyze_pr",
        repo=repo_full_name,
        pr_number=pr_number,
        head_sha=head_sha[:8],
        delivery_id=delivery_id,
    ):
        return await _run_analyze_pr(
            ctx=ctx,
            installation_id=installation_id,
            repo_full_name=repo_full_name,
            repo_id_github=repo_id_github,
            pr_number=pr_number,
            head_sha=head_sha,
            base_sha=base_sha,
            is_rerun=is_rerun,
            enqueued_at=enqueued_at,
        )


async def _run_analyze_pr(
    ctx: dict[str, Any],
    installation_id: int,
    repo_full_name: str,
    repo_id_github: int,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    is_rerun: bool,
    enqueued_at: int,
) -> dict[str, Any]:
    start_time = time.monotonic()

    settings = ctx["settings"]
    redis = ctx["redis"]
    async_session: async_sessionmaker[AsyncSession] = ctx["async_session"]

    # ── In-progress lock (idempotency for duplicate webhook deliveries) ──
    lock_key = f"analysis:lock:{repo_full_name}:{pr_number}:{head_sha}"
    lock_set = await redis.set(lock_key, "1", nx=True, ex=600)
    if not lock_set:
        logger.info("analyze_pr_skipped_already_in_progress")
        return {"status": "skipped", "reason": "already_in_progress"}

    try:
        return await _execute_pipeline(
            ctx=ctx,
            installation_id=installation_id,
            repo_full_name=repo_full_name,
            repo_id_github=repo_id_github,
            pr_number=pr_number,
            head_sha=head_sha,
            base_sha=base_sha,
            is_rerun=is_rerun,
            start_time=start_time,
            settings=settings,
            redis=redis,
            async_session=async_session,
        )
    finally:
        await redis.delete(lock_key)


async def _execute_pipeline(
    ctx: dict[str, Any],
    installation_id: int,
    repo_full_name: str,
    repo_id_github: int,
    pr_number: int,
    head_sha: str,
    base_sha: str,
    is_rerun: bool,
    start_time: float,
    settings: Any,
    redis: Any,
    async_session: async_sessionmaker[AsyncSession],
) -> dict[str, Any]:
    # ── 1. GitHub App client + installation token ────────────────
    github_client = GitHubAppClient(
        app_id=settings.github_app_id,
        private_key_pem=settings.get_private_key(),
        redis_client=redis,
        api_base=settings.github_api_base,
    )

    token = await github_client.get_installation_token(installation_id)
    gh = github_client.make_client(token)

    # ── 2. Get or create Repo record ────────────────────────────
    async with async_session() as session:
        repo = await _get_or_create_repo(session, repo_id_github, repo_full_name, installation_id)
        repo_id = repo.id
        await session.commit()

    # ── 3. Create check run in_progress ─────────────────────────
    logger.info("creating_check_run_in_progress")
    try:
        async with gh as client:
            check_run_id = await create_check_run_in_progress(client, repo_full_name, head_sha)
        # Cache check_run_id for idempotent updates
        await redis.set(f"gh:check_run:{repo_id}:{pr_number}", str(check_run_id), ex=86400)
    except Exception as exc:
        logger.error("create_check_run_failed", error=str(exc))
        check_run_id = None

    # ── 4. Create PRAnalysis record ──────────────────────────────
    analysis_id = uuid.uuid4()
    async with async_session() as session:
        analysis = PRAnalysis(
            id=analysis_id,
            repo_id=repo_id,
            pr_number=pr_number,
            head_sha=head_sha,
            base_sha=base_sha,
            check_run_id=check_run_id,
            status="in_progress",
        )
        session.add(analysis)
        await session.commit()

    # ── 5. Fetch PR diff files ───────────────────────────────────
    logger.info("fetching_pr_files")
    try:
        async with gh as client:
            changed_files = await _fetch_pr_files_with_size_check(
                client, repo_full_name, pr_number, settings.diff_size_limit_bytes
            )
    except Exception as exc:
        logger.error("fetch_pr_files_failed", error=str(exc))
        await _mark_analysis_failed(async_session, analysis_id, str(exc))
        return {"status": "failed", "error": "fetch_diff_failed"}

    # Build full diff string
    full_diff = "\n".join(
        f"--- a/{f.get('filename', '')}\n+++ b/{f.get('filename', '')}\n{f.get('patch', '')}"
        for f in changed_files
        if f.get("patch")
    )

    # ── 6. Run detection engine ─────────────────────────────────
    logger.info("running_detection_engine", file_count=len(changed_files))
    try:
        engine_result: EngineResult = await run_detection_engine(
            diff_content=full_diff,
            changed_files=changed_files,
            ollama_base_url=settings.ollama_base_url,
            model=settings.llm_primary_model,
            semgrep_timeout=settings.semgrep_timeout_seconds,
            llm_timeout=settings.llm_timeout_seconds,
            diff_size_limit=settings.diff_size_limit_bytes,
        )
    except Exception as exc:
        logger.error("detection_engine_failed", error=str(exc))
        engine_result = None  # type: ignore[assignment]

    # ── 7. Persist results ───────────────────────────────────────
    conclusion = "neutral"
    pr_summary = "Analysis could not be completed."

    if engine_result:
        conclusion = engine_result.conclusion
        pr_summary = engine_result.pr_summary

        async with async_session() as session:
            await _persist_findings(session, engine_result, analysis_id, repo_id)
            await _update_analysis_complete(session, analysis_id, engine_result, conclusion)
            await session.commit()

    # ── 8. Update check run ─────────────────────────────────────
    logger.info("updating_check_run", conclusion=conclusion)
    try:
        annotations = findings_to_annotations(
            engine_result.findings if engine_result else [],
            max_annotations=settings.max_annotations_per_run,
        )
        finding_counts = engine_result.finding_counts if engine_result else {}
        title = build_check_run_title(finding_counts, conclusion)
        summary = _build_check_summary(engine_result, finding_counts, conclusion)
        actions = _build_check_actions(conclusion)

        async with gh as client:
            await update_check_run_complete(
                client=client,
                repo_full_name=repo_full_name,
                check_run_id=check_run_id or 0,
                conclusion=conclusion,
                title=title,
                summary=summary,
                annotations=annotations,
                actions=actions,
            )
    except Exception as exc:
        logger.error("update_check_run_failed", error=str(exc))

    # ── 9. Post/update PR comment ────────────────────────────────
    logger.info("posting_pr_comment")
    try:
        duration = time.monotonic() - start_time
        comment_body = build_pr_comment(
            head_sha=head_sha,
            files_changed=len(changed_files),
            duration_seconds=duration,
            conclusion=conclusion,
            pr_summary=pr_summary,
            findings=[
                {
                    "severity": f.severity,
                    "title": f.title,
                    "file_path": f.file_path,
                    "start_line": f.start_line,
                    "cwe_id": f.cwe_id,
                    "owasp_agentic": f.owasp_agentic,
                    "maestro_layer": f.maestro_layer,
                    "rationale": f.rationale,
                    "code_snippet": f.code_snippet,
                    "suggested_fix": f.suggested_fix,
                }
                for f in (engine_result.findings if engine_result else [])
            ],
            threat_delta=engine_result.threat_delta if engine_result else [],
        )

        async with gh as client:
            await post_or_update_pr_comment(
                client=client,
                redis_client=redis,
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                body=comment_body,
            )
    except Exception as exc:
        logger.error("post_pr_comment_failed", error=str(exc))

    # ── 10. Audit log ────────────────────────────────────────────
    async with async_session() as session:
        session.add(
            AuditLog(
                event_type="analysis_completed",
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                analysis_id=analysis_id,
                event_data={
                    "conclusion": conclusion,
                    "finding_counts": engine_result.finding_counts if engine_result else {},
                    "duration_ms": int((time.monotonic() - start_time) * 1000),
                    "llm_available": engine_result.llm_available if engine_result else False,
                    "status": engine_result.status if engine_result else "failed",
                },
            )
        )
        await session.commit()

    duration_ms = int((time.monotonic() - start_time) * 1000)
    logger.info(
        "analyze_pr_complete",
        conclusion=conclusion,
        finding_counts=engine_result.finding_counts if engine_result else {},
        duration_ms=duration_ms,
    )

    return {
        "status": "completed",
        "conclusion": conclusion,
        "finding_counts": engine_result.finding_counts if engine_result else {},
        "duration_ms": duration_ms,
    }


async def _get_or_create_repo(
    session: AsyncSession,
    github_id: int,
    full_name: str,
    installation_id: int,
) -> Repo:
    result = await session.execute(select(Repo).where(Repo.github_id == github_id))
    existing = result.scalar_one_or_none()
    if existing:
        return existing

    repo = Repo(
        github_id=github_id,
        full_name=full_name,
        installation_id=installation_id,
    )
    session.add(repo)
    await session.flush()  # Get ID without committing
    return repo


async def _fetch_pr_files_with_size_check(
    client: Any,
    repo_full_name: str,
    pr_number: int,
    size_limit: int,
) -> list[dict[str, Any]]:
    """Fetch PR files and enforce size limits."""
    resp = await client.get(
        f"/repos/{repo_full_name}/pulls/{pr_number}/files",
        params={"per_page": 100},
    )
    resp.raise_for_status()
    files = resp.json()

    # Filter out deleted files (no content to scan) and enforce size limit
    filtered: list[dict[str, Any]] = []
    total_patch_size = 0

    for f in files:
        if f.get("status") == "removed":
            continue  # Skip deleted files
        patch = f.get("patch", "")
        total_patch_size += len(patch.encode())

        if total_patch_size > size_limit:
            logger.warning(
                "pr_diff_size_limit_reached",
                limit_bytes=size_limit,
                files_included=len(filtered),
                files_skipped=len(files) - len(filtered),
            )
            break

        filtered.append(f)

    return filtered


async def _persist_findings(
    session: AsyncSession,
    engine_result: EngineResult,
    analysis_id: uuid.UUID,
    repo_id: uuid.UUID,
) -> None:
    for f in engine_result.findings:
        finding = Finding(
            analysis_id=analysis_id,
            repo_id=repo_id,
            rule_id=f.rule_id,
            title=f.title,
            severity=f.severity,
            confidence=f.confidence,
            file_path=f.file_path,
            start_line=f.start_line,
            end_line=f.end_line,
            code_snippet=f.code_snippet[:2000] if f.code_snippet else None,
            cwe_id=f.cwe_id or None,
            owasp_agentic=f.owasp_agentic or None,
            maestro_layer=f.maestro_layer or None,
            detection_layer=f.detection_layer,
            source_layers=f.source_layers,
            rationale=f.rationale,
            suggested_fix=f.suggested_fix or None,
            content_hash=Finding.compute_content_hash(
                f.file_path,
                f.code_snippet or "",
                f.rule_id,
            ),
        )
        session.add(finding)


async def _update_analysis_complete(
    session: AsyncSession,
    analysis_id: uuid.UUID,
    engine_result: EngineResult,
    conclusion: str,
) -> None:
    from datetime import UTC, datetime

    result = await session.execute(select(PRAnalysis).where(PRAnalysis.id == analysis_id))
    analysis = result.scalar_one_or_none()
    if analysis:
        analysis.status = engine_result.status
        analysis.conclusion = conclusion
        analysis.merge_gate = "fail" if conclusion == "failure" else "pass"
        analysis.pr_summary = engine_result.pr_summary
        analysis.threat_delta_json = {"delta": engine_result.threat_delta}
        analysis.llm_model_used = engine_result.llm_model
        analysis.duration_ms = engine_result.duration_ms
        analysis.completed_at = datetime.now(UTC)
        session.add(analysis)


async def _mark_analysis_failed(
    async_session: async_sessionmaker[AsyncSession],
    analysis_id: uuid.UUID,
    error: str,
) -> None:
    async with async_session() as session:
        result = await session.execute(select(PRAnalysis).where(PRAnalysis.id == analysis_id))
        analysis = result.scalar_one_or_none()
        if analysis:
            analysis.status = "failed"
            analysis.error_message = error[:500]
            session.add(analysis)
            await session.commit()


def _build_check_summary(
    engine_result: EngineResult | None,
    finding_counts: dict[str, int],
    conclusion: str,
) -> str:
    if not engine_result:
        return "Analysis failed. Please re-request the check run."

    total = sum(finding_counts.values())
    rows = "\n".join(
        f"| {sev.capitalize()} | {count} |" for sev, count in finding_counts.items() if count > 0
    )

    gate_text = {
        "failure": "**Merge gate: FAILED** — Critical/High findings must be resolved before merge.",
        "neutral": "**Merge gate: HOLD** — Human review required.",
        "success": "**Merge gate: PASSED** — No blocking security issues.",
    }.get(conclusion, "")

    table = f"| Severity | Count |\n|---|---|\n{rows}" if rows else "No findings."

    partial = ""
    if engine_result.status == "partial_analysis":
        partial = (
            "\n\n> ⚠️ LLM analysis was unavailable. Results based on Semgrep + secrets scan only."
        )

    count_label = f"**{total} security issue{'s' if total != 1 else ''}**"
    return f"ThreatGateAI found {count_label}.\n\n{gate_text}\n\n{table}{partial}"


def _build_check_actions(conclusion: str) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    if conclusion == "failure":
        actions.append(
            {
                "label": "Fix this",
                "description": "Generate a patch PR with AI-authored fix",
                "identifier": "generate_patch",
            }
        )
    actions.append(
        {
            "label": "Explain findings",
            "description": "Get detailed explanation of all findings",
            "identifier": "explain_findings",
        }
    )
    return actions[:3]  # GitHub max 3 actions
