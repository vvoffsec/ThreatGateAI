"""Idempotent PR comment post/update.

Uses Redis to store the comment_id so subsequent pushes update the same comment
rather than creating new ones (avoids comment spam on synchronize events).

Redis key: gh:comment_id:{repo_full_name}:{pr_number}
"""

from __future__ import annotations

from typing import Any

import httpx
import structlog

logger = structlog.get_logger(__name__)

_COMMENT_ID_CACHE_TTL = 60 * 60 * 24 * 30  # 30 days — covers PR lifetime


async def post_or_update_pr_comment(
    client: httpx.AsyncClient,
    redis_client: Any,
    repo_full_name: str,
    pr_number: int,
    body: str,
) -> int:
    """Post a new PR comment or update the existing ThreatGateAI comment (idempotent).

    Returns the comment_id.
    """
    cache_key = f"gh:comment_id:{repo_full_name}:{pr_number}"
    existing_comment_id = await redis_client.get(cache_key)

    if existing_comment_id:
        # Update existing comment
        try:
            resp = await client.patch(
                f"/repos/{repo_full_name}/issues/comments/{existing_comment_id}",
                json={"body": body},
            )
            resp.raise_for_status()
            logger.info(
                "pr_comment_updated",
                repo=repo_full_name,
                pr_number=pr_number,
                comment_id=existing_comment_id,
            )
            return int(existing_comment_id)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                # Comment was deleted — fall through to create new one
                logger.warning(
                    "pr_comment_not_found_creating_new",
                    repo=repo_full_name,
                    comment_id=existing_comment_id,
                )
                await redis_client.delete(cache_key)
            else:
                raise

    # Create new comment
    resp = await client.post(
        f"/repos/{repo_full_name}/issues/{pr_number}/comments",
        json={"body": body},
    )
    resp.raise_for_status()
    comment_id: int = resp.json()["id"]

    # Cache for future updates
    await redis_client.setex(cache_key, _COMMENT_ID_CACHE_TTL, str(comment_id))
    logger.info(
        "pr_comment_created",
        repo=repo_full_name,
        pr_number=pr_number,
        comment_id=comment_id,
    )
    return comment_id


def build_pr_comment(
    head_sha: str,
    files_changed: int,
    duration_seconds: float,
    conclusion: str,
    pr_summary: str,
    findings: list[dict[str, Any]],
    threat_delta: list[dict[str, Any]] | None,
    version: str = "0.1.0",
    model: str = "claude-sonnet-4-6",
) -> str:
    """Render the ThreatGateAI PR comment markdown body."""
    sha_short = head_sha[:7]

    # Severity counts
    counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "low").lower()
        counts[sev] = counts.get(sev, 0) + 1

    # Gate decision
    if conclusion == "failure":
        gate_line = (
            "### Merge Gate Decision: BLOCKED\n\n"
            "**Reason:** Critical/High findings must be resolved before merge."
        )
    elif conclusion == "neutral":
        gate_line = (
            "### Merge Gate Decision: HOLD FOR REVIEW\n\n"
            "**Reason:** Human review required (partial analysis or LLM unavailable)."
        )
    else:
        gate_line = "### Merge Gate Decision: PASSED\n\nNo blocking security issues found."

    # Findings section
    findings_section = _render_findings(findings, counts)

    # Threat delta section
    threat_section = ""
    if threat_delta:
        rows = "\n".join(
            f"| {d.get('maestro_layer', 'Unknown')} "
            f"| {d.get('change_type', 'CHANGE')} "
            f"| {d.get('description', '')} |"
            for d in threat_delta
        )
        threat_section = f"""
---
### Threat Model Delta

| MAESTRO Layer | Change | Description |
|---|---|---|
{rows}
"""

    # Actions section
    actions_section = ""
    if conclusion == "failure":
        actions_section = """
---
### Actions
- Click **"Fix this"** in the check run → auto-generated patch PR
- Comment `@threatgateai explain` for detailed finding analysis
- Comment `@threatgateai generate patch` to trigger patch generation
"""

    return f"""## ThreatGateAI Security Review

> Analyzed commit `{sha_short}` · {files_changed} files · Completed in {duration_seconds:.0f}s

---
{gate_line}

---
### PR Summary

{pr_summary}

---
{findings_section}{threat_section}{actions_section}
<sub>ThreatGateAI v{version} · {model} + Semgrep · [Docs](https://github.com/your-org/threatgateai)</sub>
"""


def _render_findings(findings: list[dict[str, Any]], counts: dict[str, int]) -> str:
    if not findings:
        return "### Security Findings\n\nNo security issues found."

    sections: list[str] = ["### Security Findings\n"]

    # Group by severity
    severity_order = ["critical", "high", "medium", "low", "informational"]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        sev = f.get("severity", "low").lower()
        grouped.setdefault(sev, []).append(f)

    for sev in severity_order:
        sev_findings = grouped.get(sev, [])
        if not sev_findings:
            continue

        count = len(sev_findings)
        label = sev.upper()
        sections.append(f"\n#### {label} — {count} finding{'s' if count > 1 else ''}\n")

        # Show all Critical inline; collapse High+ in details
        inline_limit = 3 if sev == "critical" else (2 if sev == "high" else 1)
        inline = sev_findings[:inline_limit]
        collapsed = sev_findings[inline_limit:]

        for f in inline:
            sections.append(_render_finding_card(f))

        if collapsed:
            sections.append(
                f"<details><summary>View {len(collapsed)} more {sev} findings</summary>\n"
            )
            for f in collapsed:
                sections.append(_render_finding_card(f))
            sections.append("</details>\n")

    return "\n".join(sections)


def _render_finding_card(f: dict[str, Any]) -> str:
    sev = f.get("severity", "?").upper()
    title = f.get("title", "Untitled finding")
    file_path = f.get("file_path", "")
    start_line = f.get("start_line", 0)
    cwe = f.get("cwe_id", "")
    owasp = f.get("owasp_agentic", "")
    maestro = f.get("maestro_layer", "")
    rationale = f.get("rationale", "")
    snippet = f.get("code_snippet", "")
    fix = f.get("suggested_fix", "")

    meta_parts = []
    if cwe:
        meta_parts.append(cwe)
    if owasp:
        meta_parts.append(owasp)
    if maestro:
        meta_parts.append(maestro)

    meta = "  ·  ".join(meta_parts)
    location = f"`{file_path}:{start_line}`" if file_path else ""

    snippet_block = f"\n```python\n{snippet}\n```" if snippet else ""
    fix_line = f"\n**Fix:** {fix}" if fix else ""

    return f"""
**[{sev}] {title}**
- **File:** {location}  ·  {meta}
{snippet_block}
**Risk:** {rationale}{fix_line}

---"""
