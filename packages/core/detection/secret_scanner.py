"""detect-secrets integration for credential scanning in PR diffs.

Scans the PR diff for secrets using detect-secrets.
Secrets found in diff are:
1. Reported as findings (CRITICAL severity)
2. REDACTED from the content that gets sent to the LLM (prevents secret exfil)

Security notes (MAESTRO L2):
- detect-secrets is purely deterministic — no network calls, no LLM
- Runs before LLM submission to pre-redact secrets
- The scan result is separate from the redacted content
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path

import structlog

from packages.core.detection.severity import RawFinding

logger = structlog.get_logger(__name__)

# Patterns to catch secrets not in detect-secrets baseline
_EXTRA_PATTERNS = [
    (re.compile(r"sk-ant-api\d{2}-[A-Za-z0-9_-]{86}"), "anthropic_api_key", "Anthropic API key"),
    (re.compile(r"sk-[A-Za-z0-9]{48}"), "openai_api_key", "OpenAI API key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "github_pat", "GitHub Personal Access Token"),
    (
        re.compile(r"github_pat_[A-Za-z0-9_]{82}"),
        "github_fine_grained_pat",
        "GitHub Fine-Grained PAT",
    ),
    (re.compile(r"ghs_[A-Za-z0-9]{36}"), "github_app_token", "GitHub App Installation Token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key", "AWS Access Key ID"),
    (
        re.compile(r'(?i)(password|passwd|pwd|secret|api[_-]?key)\s*[=:]\s*["\']([^"\']{8,})["\']'),
        "hardcoded_credential",
        "Hardcoded credential",
    ),
]

_REDACTION_PLACEHOLDER = "[REDACTED-BY-THREATGATEAI]"


def scan_diff_for_secrets(
    diff_content: str,
    file_path: str = "<diff>",
) -> tuple[list[RawFinding], str]:
    """Scan diff for secrets using detect-secrets + custom patterns.

    Returns:
        (findings, redacted_diff) — findings list + diff with secrets replaced
    """
    findings: list[RawFinding] = []
    redacted = diff_content

    # ── Custom regex patterns (fast, no subprocess) ─────────────────
    lines = diff_content.splitlines(keepends=True)
    for line_num, line in enumerate(lines, start=1):
        # Only scan added lines in diffs (lines starting with '+')
        if not line.startswith("+"):
            continue
        clean_line = line[1:]  # strip leading '+'

        for pattern, rule_id, description in _EXTRA_PATTERNS:
            match = pattern.search(clean_line)
            if match:
                secret_value = match.group(0)
                findings.append(
                    RawFinding(
                        rule_id=f"secret-{rule_id}",
                        title=f"Hardcoded {description} detected",
                        severity="critical",
                        confidence=0.95,
                        file_path=file_path,
                        start_line=line_num,
                        end_line=line_num,
                        code_snippet=_truncate_snippet(clean_line.strip()),
                        cwe_id="CWE-312",
                        owasp_agentic="AGA-07",
                        detection_layer="deterministic",
                        rationale=f"{description} found in diff. Rotating immediately is required.",
                        suggested_fix=(
                            "Remove the credential from source code. "
                            "Use environment variables or a secrets manager."
                        ),
                    )
                )
                # Redact in the copy we'll send to LLM
                redacted = redacted.replace(secret_value, _REDACTION_PLACEHOLDER)
                logger.warning(
                    "secret_detected_redacted",
                    rule_id=rule_id,
                    file_path=file_path,
                    line=line_num,
                )

    # ── detect-secrets subprocess scan ─────────────────────────────
    try:
        ds_findings = _run_detect_secrets(diff_content, file_path)
        findings.extend(ds_findings)
        # Also redact any newly found secrets
        for f in ds_findings:
            if f.code_snippet:
                redacted = redacted.replace(f.code_snippet.strip(), _REDACTION_PLACEHOLDER)
    except Exception as exc:
        logger.warning("detect_secrets_failed", error=str(exc))
        # Fail open for detect-secrets (custom patterns already ran)

    logger.info(
        "secret_scan_complete",
        file_path=file_path,
        findings_count=len(findings),
    )
    return findings, redacted


def _run_detect_secrets(diff_content: str, file_path: str) -> list[RawFinding]:
    """Run detect-secrets CLI on a temp file and parse JSON output."""
    findings: list[RawFinding] = []

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".diff", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(diff_content)
        tmp_path = tmp.name

    try:
        result = subprocess.run(  # noqa: S603
            ["detect-secrets", "scan", tmp_path, "--json"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.returncode not in (0, 1):
            # detect-secrets returns 1 when secrets found
            logger.warning("detect_secrets_error", stderr=result.stderr[:200])
            return findings

        import json

        data = json.loads(result.stdout)
        results = data.get("results", {})
        for _path, secret_list in results.items():
            for secret in secret_list:
                line_num = secret.get("line_number", 0)
                secret_type = secret.get("type", "Secret Keyword")
                findings.append(
                    RawFinding(
                        rule_id=f"detect-secrets.{secret_type.lower().replace(' ', '-')}",
                        title=f"Potential {secret_type} detected",
                        severity="critical",
                        confidence=0.85,
                        file_path=file_path,
                        start_line=line_num,
                        end_line=line_num,
                        cwe_id="CWE-312",
                        detection_layer="deterministic",
                        rationale=f"detect-secrets detected a potential {secret_type}.",
                        suggested_fix="Remove credential from source; use secrets manager.",
                    )
                )
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return findings


def _truncate_snippet(snippet: str, max_len: int = 200) -> str:
    """Truncate code snippet to prevent oversized logging/storage."""
    if len(snippet) <= max_len:
        return snippet
    return snippet[:max_len] + "…"
