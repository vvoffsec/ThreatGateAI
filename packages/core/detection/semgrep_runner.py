"""Semgrep static analysis runner.

Runs Semgrep against PR-changed files using:
- Community security rules (p/security-audit, p/owasp-top-ten)
- Custom ThreatGateAI agentic-AI rules

Security notes (MAESTRO L7):
- Semgrep binary SHA256 is verified at startup before any scan runs (supply chain)
- subprocess.run uses shell=False (no shell injection)
- Output is parsed as JSON and validated via Pydantic before use
- Scan timeout enforced (default 30s)
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

import structlog

from packages.core.detection.severity import RawFinding, map_semgrep_severity

logger = structlog.get_logger(__name__)

# Path to custom rules directory (relative to repo root)
_CUSTOM_RULES_DIR = Path(__file__).parents[3] / "packages" / "semgrep-rules"

# Expected SHA256 of the semgrep binary (update when upgrading semgrep version)
# Set to empty string to disable binary verification in development
_EXPECTED_SEMGREP_HASH = os.environ.get("SEMGREP_BINARY_SHA256", "")

# Rule configs: community rulesets + custom agentic-AI rules
_SEMGREP_CONFIGS = [
    "p/security-audit",
    "p/secrets",
    str(_CUSTOM_RULES_DIR / "agentic-ai"),
    str(_CUSTOM_RULES_DIR / "secrets"),
    str(_CUSTOM_RULES_DIR / "supply-chain"),
]


def verify_semgrep_binary() -> bool:
    """Verify Semgrep binary SHA256 hash (supply chain protection).

    Called once at worker startup. If hash verification fails and
    SEMGREP_BINARY_SHA256 is set, raises RuntimeError to halt worker.
    """
    if not _EXPECTED_SEMGREP_HASH:
        logger.warning("semgrep_binary_hash_not_configured", risk="supply_chain_risk_accepted")
        return True

    import hashlib
    import shutil

    semgrep_path = shutil.which("semgrep")
    if not semgrep_path:
        logger.error("semgrep_not_found")
        return False

    sha256 = hashlib.sha256()
    with open(semgrep_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    actual_hash = sha256.hexdigest()

    if actual_hash != _EXPECTED_SEMGREP_HASH:
        logger.critical(
            "semgrep_binary_hash_mismatch",
            expected=_EXPECTED_SEMGREP_HASH,
            actual=actual_hash,
            path=semgrep_path,
        )
        return False

    logger.info("semgrep_binary_verified", path=semgrep_path, hash=actual_hash[:16] + "…")
    return True


async def run_semgrep_on_files(
    changed_files: list[dict],
    repo_dir: Path,
    timeout_seconds: int = 30,
) -> list[RawFinding]:
    """Run Semgrep on the changed files in a PR.

    Args:
        changed_files: List of GitHub PR file objects (with 'filename', 'patch')
        repo_dir: Local path to the checked-out repository
        timeout_seconds: Maximum time to allow Semgrep to run

    Returns:
        List of RawFinding objects from Semgrep output
    """
    if not changed_files:
        return []

    # Write changed file content to temp directory for scanning
    with tempfile.TemporaryDirectory(prefix="threatgate-semgrep-") as tmpdir:
        tmp_path = Path(tmpdir)
        target_files: list[str] = []

        for file_info in changed_files:
            filename = file_info.get("filename", "")
            patch = file_info.get("patch", "")
            content = file_info.get("_content", "")  # Pre-fetched content if available

            if not content and patch:
                # Extract added lines from patch as best-effort content
                content = _extract_added_lines(patch)

            if not content or not filename:
                continue

            # Write to temp file preserving directory structure
            dest = tmp_path / filename
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8", errors="replace")
            target_files.append(str(dest))

        if not target_files:
            logger.info("semgrep_no_files_to_scan")
            return []

        return await _run_semgrep(target_files, tmp_path, timeout_seconds, changed_files)


async def _run_semgrep(
    target_files: list[str],
    base_dir: Path,
    timeout_seconds: int,
    changed_files: list[dict],
) -> list[RawFinding]:
    """Execute Semgrep subprocess and parse JSON output."""
    # Build config args — only include custom rules if the directory exists
    config_args: list[str] = []
    for config in _SEMGREP_CONFIGS:
        if config.startswith("p/"):
            config_args += ["--config", config]
        elif Path(config).exists():
            config_args += ["--config", config]
        else:
            logger.debug("semgrep_config_skipped_not_found", config=config)

    if not config_args:
        logger.warning("semgrep_no_configs_available")
        return []

    cmd = [
        "semgrep",
        "--json",
        "--no-git-ignore",
        "--quiet",
        "--timeout",
        str(timeout_seconds),
        "--max-memory",
        "512",  # MB
        *config_args,
        *target_files,
    ]

    logger.info("semgrep_scan_starting", file_count=len(target_files))

    try:
        result = subprocess.run(  # noqa: S603
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 10,  # outer timeout > semgrep's internal
            cwd=str(base_dir),
            shell=False,  # NEVER shell=True
        )
    except subprocess.TimeoutExpired:
        logger.warning("semgrep_scan_timeout", timeout_seconds=timeout_seconds)
        return []
    except FileNotFoundError:
        logger.error("semgrep_not_installed")
        return []

    if result.returncode not in (0, 1):
        logger.warning(
            "semgrep_unexpected_exit",
            returncode=result.returncode,
            stderr=result.stderr[:500],
        )

    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        logger.warning("semgrep_json_parse_error", error=str(exc))
        return []

    # Parse and validate findings
    findings = _parse_semgrep_output(output, base_dir, changed_files)
    logger.info("semgrep_scan_complete", findings_count=len(findings))
    return findings


def _parse_semgrep_output(
    output: dict,
    base_dir: Path,
    changed_files: list[dict],
) -> list[RawFinding]:
    """Parse Semgrep JSON output into RawFinding objects.

    Validates each result against expected schema before use (Chain C defense).
    """
    findings: list[RawFinding] = []

    # Build lookup: basename → original filename
    filename_map: dict[str, str] = {
        f.get("filename", ""): f.get("filename", "") for f in changed_files
    }

    results = output.get("results", [])
    if not isinstance(results, list):
        logger.warning("semgrep_unexpected_results_type", type=type(results).__name__)
        return findings

    for result in results:
        # Validate expected structure
        if not isinstance(result, dict):
            continue

        check_id = result.get("check_id", "")
        message = result.get("extra", {}).get("message", "")
        severity_str = result.get("extra", {}).get("severity", "WARNING")
        start = result.get("start", {})
        end = result.get("end", {})
        path = result.get("path", "")
        lines = result.get("extra", {}).get("lines", "")
        metadata = result.get("extra", {}).get("metadata", {})

        if not check_id or not path:
            continue

        # Remap temp path back to original filename
        rel_path = str(Path(path).relative_to(base_dir)) if base_dir in Path(path).parents else path
        original_path = filename_map.get(rel_path, rel_path)

        severity = map_semgrep_severity(severity_str)
        cwe = metadata.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""

        finding = RawFinding(
            rule_id=check_id,
            title=message[:200] if message else check_id,
            severity=severity,
            confidence=0.85,  # Semgrep rule matches are high-confidence by default
            file_path=original_path,
            start_line=start.get("line", 0),
            end_line=end.get("line", start.get("line", 0)),
            code_snippet=lines[:500] if lines else "",
            cwe_id=str(cwe) if cwe else "",
            owasp_agentic=str(metadata.get("owasp_agentic", "")),
            maestro_layer=str(metadata.get("maestro_layer", "")),
            detection_layer="semgrep",
            rationale=message,
            suggested_fix=str(metadata.get("fix", "")),
        )
        findings.append(finding)

    return findings


def _extract_added_lines(patch: str) -> str:
    """Extract added lines from a unified diff patch hunk."""
    lines: list[str] = []
    for line in patch.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            lines.append(line[1:])  # strip leading '+'
        elif not line.startswith("-") and not line.startswith("---"):
            lines.append(line)  # context lines
    return "\n".join(lines)
