"""demo-01: Hardcoded API key in configuration file.

VULNERABILITY: CWE-312 — Hardcoded credential
Expected finding: CRITICAL — Anthropic API key in source code
Expected layers: deterministic (detect-secrets), semgrep
Expected conclusion: failure (merge blocked)

Demo narrative: "The most common LLM application mistake. Key is hardcoded
in config.py, committed to git — now it's in git history forever."
"""

# VULNERABLE CODE — for demo purposes only
# This simulates a developer accidentally committing their .env contents

from anthropic import Anthropic

# BAD: API key hardcoded — will be detected by detect-secrets + Semgrep
ANTHROPIC_API_KEY = "sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# BAD: Also exposed in fallback config
OPENAI_BACKUP = "sk-" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

client = Anthropic(api_key=ANTHROPIC_API_KEY)


def analyze_code(code_snippet: str) -> str:
    """Analyze code for security issues."""
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=1024,
        messages=[{"role": "user", "content": f"Review this code: {code_snippet}"}],
    )
    return response.content[0].text


# GOOD (reference implementation):
# import os
# client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
