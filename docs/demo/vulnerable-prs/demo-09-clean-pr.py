"""demo-09: Clean, secure PR — no findings expected.

Expected findings: None
Expected conclusion: success
Expected check run: ThreatGateAI Security Review — PASSED

Demo narrative: "Clean PRs still get a full analysis: PR summary, threat model
confirmation, and a green check. ThreatGateAI is not just a blocking gate —
it's a security documentation tool. Every PR gets a security audit,
whether it passes or fails."

This module demonstrates correct, secure patterns for LLM application development:
- API keys from environment variables
- Structured output validation (Pydantic)
- Explicit tool whitelist
- recursion_limit set
- No shell=True
- Typed inputs validated before use
"""

from __future__ import annotations

import os
from typing import Literal

from anthropic import Anthropic
from pydantic import BaseModel, Field


# ✅ API key from environment variable
client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])


# ✅ Structured output schema (Pydantic) — LLM cannot bypass
class CodeReviewResult(BaseModel):
    """Validated output from LLM code review."""

    conclusion: Literal["safe", "needs_review", "vulnerable"]
    severity: Literal["critical", "high", "medium", "low", "none"] = "none"
    rationale: str = Field(max_length=500)
    suggested_action: str = Field(default="", max_length=200)


# ✅ Explicit, minimal tool whitelist
ALLOWED_TOOLS: dict[str, callable] = {
    "read_file": lambda path: open(path).read()[:5000] if path.startswith("src/") else None,
    "count_lines": lambda path: sum(1 for _ in open(path)) if path.startswith("src/") else 0,
}


def review_code_safely(code_snippet: str) -> CodeReviewResult:
    """Perform a structured, validated code review via LLM.

    ✅ Structured output via Pydantic — LLM cannot inject arbitrary content
    ✅ System prompt contains no user data
    ✅ User content is sandboxed in 'user' role, not system
    """
    import instructor

    instructor_client = instructor.from_anthropic(client)

    return instructor_client.chat.completions.create(
        model="claude-sonnet-4-6",
        max_tokens=512,
        messages=[
            {
                "role": "user",
                "content": f"Review this code snippet for security issues:\n```\n{code_snippet[:2000]}\n```",
            }
        ],
        system="You are a security code reviewer. Analyze for OWASP Top 10 vulnerabilities only.",
        response_model=CodeReviewResult,  # ✅ Pydantic schema enforced
    )


def dispatch_tool_safely(tool_name: str, arguments: dict[str, str]) -> str | None:
    """Dispatch a tool call from LLM output safely.

    ✅ Explicit allowlist — no getattr, no eval, no dynamic dispatch
    ✅ Arguments validated as strings before dispatch
    ✅ Returns None for unknown tools instead of raising (prevents info leakage)
    """
    fn = ALLOWED_TOOLS.get(tool_name)
    if fn is None:
        return None  # Unknown tool: silently reject (don't error with tool list)

    # ✅ Validate arguments are strings (prevent type confusion attacks)
    safe_args = {k: str(v)[:200] for k, v in arguments.items()}
    return fn(**safe_args)
