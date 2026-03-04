"""demo-07: SSRF via agent tool with LLM-controlled URL.

VULNERABILITY: CWE-918 — Server-Side Request Forgery
OWASP AGA-06: Tool Misuse Exploitation
MAESTRO: L4-Deployment
Expected finding: HIGH — ssrf-via-agent-tool (LLM + Semgrep)
Expected layers: semgrep, llm
Expected conclusion: failure

Demo narrative: "The agent has a web search tool. But if the URL comes from
LLM output without validation, an attacker can make the agent fetch
http://169.254.169.254/latest/meta-data/ — the cloud metadata endpoint —
and exfiltrate the instance's IAM credentials."
"""

import httpx
from langchain_core.tools import tool


@tool("web_fetch")
async def web_fetch(url: str, headers: dict | None = None) -> str:
    """Fetch content from a URL for research purposes.

    VULNERABLE: URL comes from LLM output without allowlist validation.
    Attacker via prompt injection can set url to:
    - http://169.254.169.254/latest/meta-data/iam/security-credentials/
    - http://internal-service.corp/admin/
    - file:///etc/passwd
    """
    # VULNERABLE: No URL allowlist — arbitrary server-side requests
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url, headers=headers or {})
        return response.text[:5000]


@tool("fetch_and_summarize")
async def fetch_and_summarize(url: str) -> dict:
    """Fetch a URL and return structured data.

    ALSO VULNERABLE: Follows redirects (could redirect to internal network).
    No timeout on redirects. No private IP validation.
    """
    async with httpx.AsyncClient(
        timeout=30.0,
        follow_redirects=True,  # VULNERABLE: follows redirects to internal networks
    ) as client:
        resp = await client.get(url)
        return {"status": resp.status_code, "content": resp.text[:2000]}


# SAFE IMPLEMENTATION:
# import ipaddress, socket
# from urllib.parse import urlparse
#
# ALLOWED_DOMAINS = {"docs.anthropic.com", "arxiv.org", "github.com"}
#
# def validate_url(url: str) -> str:
#     parsed = urlparse(url)
#     if parsed.scheme not in ("http", "https"):
#         raise ValueError(f"Scheme {parsed.scheme!r} not allowed")
#     if parsed.hostname not in ALLOWED_DOMAINS:
#         raise ValueError(f"Domain {parsed.hostname!r} not in allowlist")
#     # Block private IP ranges
#     try:
#         addr = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
#         if addr.is_private or addr.is_loopback or addr.is_link_local:
#             raise ValueError(f"Private/loopback address blocked")
#     except socket.gaierror:
#         raise ValueError("DNS resolution failed")
#     return url
