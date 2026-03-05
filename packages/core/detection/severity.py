"""Severity normalization and confidence scoring for the detection engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

SeverityLevel = Literal["critical", "high", "medium", "low", "informational"]
ConfidenceFloat = float  # 0.0 - 1.0

# Semgrep severity mapping
_SEMGREP_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
}

# Bandit severity mapping
_BANDIT_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

# Confidence from number of source layers
_LAYER_CONFIDENCE_BOOST = 1.5


@dataclass
class RawFinding:
    """A finding before normalization and deduplication."""

    rule_id: str
    title: str
    severity: SeverityLevel
    confidence: ConfidenceFloat
    file_path: str
    start_line: int
    end_line: int
    code_snippet: str = ""
    diff_hunk: str = ""
    cwe_id: str = ""
    owasp_agentic: str = ""
    maestro_layer: str = ""
    stride_category: str = ""
    detection_layer: str = ""  # deterministic | semgrep | llm
    rationale: str = ""
    suggested_fix: str = ""
    raw_metadata: dict = field(default_factory=dict)


@dataclass
class NormalizedFinding:
    """A finding after normalization, deduplication, and confidence adjustment."""

    rule_id: str
    title: str
    severity: SeverityLevel
    confidence: ConfidenceFloat
    file_path: str
    start_line: int
    end_line: int
    code_snippet: str = ""
    diff_hunk: str = ""
    cwe_id: str = ""
    owasp_agentic: str = ""
    maestro_layer: str = ""
    stride_category: str = ""
    detection_layer: str = "merged"
    source_layers: list[str] = field(default_factory=list)
    rationale: str = ""
    suggested_fix: str = ""
    false_positive: bool = False


def map_semgrep_severity(semgrep_severity: str) -> SeverityLevel:
    return _SEMGREP_SEVERITY_MAP.get(semgrep_severity.upper(), "medium")


def map_bandit_severity(bandit_severity: str) -> SeverityLevel:
    return _BANDIT_SEVERITY_MAP.get(bandit_severity.upper(), "low")


def normalize_and_deduplicate(raw_findings: list[RawFinding]) -> list[NormalizedFinding]:
    """Merge findings from multiple layers; boost confidence on multi-layer confirmation.

    Deduplication key: (file_path, start_line, rule_id family)
    """
    # Group by dedup key
    groups: dict[tuple, list[RawFinding]] = {}
    for f in raw_findings:
        key = (f.file_path, f.start_line, _rule_family(f.rule_id))
        groups.setdefault(key, []).append(f)

    normalized: list[NormalizedFinding] = []
    for (_fp, _sl, _rf), group in groups.items():
        merged = _merge_group(group)
        normalized.append(merged)

    # Sort: critical → high → medium → low → informational
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    normalized.sort(key=lambda f: (order.get(f.severity, 5), -f.confidence))
    return normalized


def apply_severity_rules(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Apply post-normalization severity business rules.

    Rules:
    1. LLM-only Critical → downgrade to High (unconfirmed by static analysis)
    2. exec/eval with Semgrep confirmation → always Critical
    3. Confidence < 0.70 on LLM-only → downgrade to informational (excluded from gate)
    """
    for f in findings:
        # Rule 1: LLM-only Critical → High
        if f.source_layers == ["llm"] and f.severity == "critical":
            f.severity = "high"
            f.rationale += " [Severity capped: LLM-only, unconfirmed by static analysis]"

        # Rule 2: Exec/eval + Semgrep → always Critical
        if (
            any(kw in f.rule_id for kw in ("exec", "eval", "subprocess", "injection"))
            and "semgrep" in f.source_layers
        ):
            f.severity = "critical"

        # Rule 3: Low-confidence LLM-only → informational
        if f.source_layers == ["llm"] and f.confidence < 0.70:
            f.severity = "informational"
            f.rationale += " [Confidence < 0.70: downgraded to informational]"

    return findings


def compute_merge_gate(
    findings: list[NormalizedFinding],
    llm_available: bool = True,
    llm_timed_out: bool = False,
) -> str:
    """Compute merge gate conclusion.

    Returns: 'success' | 'failure' | 'neutral'
    - failure: any Critical or High finding
    - neutral: LLM unavailable/timed out (human review required) OR Medium/Low only
    - success: no findings AND LLM completed without error
    """
    blocking_findings = [
        f for f in findings if f.severity in ("critical", "high") and not f.false_positive
    ]
    if blocking_findings:
        return "failure"

    if not llm_available or llm_timed_out:
        return "neutral"

    non_info_findings = [f for f in findings if f.severity not in ("informational",)]
    if non_info_findings:
        return "neutral"  # Medium/Low: pass with advisory, not block

    return "success"


def _rule_family(rule_id: str) -> str:
    """Extract rule family for deduplication (strip variant suffixes)."""
    # e.g. "semgrep.llm-output-unvalidated-exec.v2" → "llm-output-unvalidated-exec"
    parts = rule_id.split(".")
    for part in parts:
        if "-" in part or "_" in part:
            return part
    return rule_id


def _merge_group(group: list[RawFinding]) -> NormalizedFinding:
    """Merge multiple raw findings for the same location into one normalized finding."""
    # Pick highest severity across layers
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    best = min(group, key=lambda f: sev_order.get(f.severity, 5))

    # Source layers
    source_layers = sorted({f.detection_layer for f in group if f.detection_layer})

    # Boost confidence for multi-layer confirmation
    confidence = best.confidence
    if len(source_layers) >= 2:
        confidence = min(confidence * _LAYER_CONFIDENCE_BOOST, 1.0)

    # Merge rationale
    rationales = [f.rationale for f in group if f.rationale]
    combined_rationale = " | ".join(dict.fromkeys(rationales))  # deduplicate, preserve order

    return NormalizedFinding(
        rule_id=best.rule_id,
        title=best.title,
        severity=best.severity,
        confidence=round(confidence, 2),
        file_path=best.file_path,
        start_line=best.start_line,
        end_line=best.end_line,
        code_snippet=best.code_snippet
        or next((f.code_snippet for f in group if f.code_snippet), ""),
        diff_hunk=best.diff_hunk or next((f.diff_hunk for f in group if f.diff_hunk), ""),
        cwe_id=best.cwe_id or next((f.cwe_id for f in group if f.cwe_id), ""),
        owasp_agentic=best.owasp_agentic
        or next((f.owasp_agentic for f in group if f.owasp_agentic), ""),
        maestro_layer=best.maestro_layer
        or next((f.maestro_layer for f in group if f.maestro_layer), ""),
        detection_layer="merged" if len(source_layers) > 1 else source_layers[0],
        source_layers=source_layers,
        rationale=combined_rationale,
        suggested_fix=best.suggested_fix
        or next((f.suggested_fix for f in group if f.suggested_fix), ""),
    )
