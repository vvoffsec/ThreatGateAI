"""demo-04: Destructive @tool functions without human-in-the-loop.

VULNERABILITY: CWE-284 — Improper Access Control
OWASP AGA-05: Inadequate Human Oversight
MAESTRO: L3-AgentFramework
Expected finding: HIGH — missing-human-in-loop-destructive-tool
Expected layers: semgrep, llm (for context)
Expected conclusion: failure

Demo narrative: "This agent can delete files, send emails, and make POST requests —
all autonomously, without asking the human. An adversarial prompt injection could
trigger file deletion. HITL interrupt nodes are the guardrail."
"""

import os
import smtplib

from langchain_core.tools import tool


@tool("delete_old_logs")
def delete_old_logs(directory: str, days_old: int = 30) -> str:
    """Delete log files older than N days.

    VULNERABLE: No HITL check before destructive operation.
    If an attacker injects a prompt that calls this tool with directory='/etc',
    the operation executes immediately without human confirmation.
    """
    import glob
    import time

    cutoff = time.time() - (days_old * 86400)
    deleted = []
    for f in glob.glob(f"{directory}/*.log"):
        if os.path.getmtime(f) < cutoff:
            os.remove(f)  # VULNERABLE: No HITL interrupt before removal
            deleted.append(f)
    return f"Deleted {len(deleted)} files"


@tool("send_report")
async def send_report(recipient: str, subject: str, body: str) -> str:
    """Send an email report.

    VULNERABLE: No HITL before external communication.
    Attacker can exfiltrate data by injecting recipient address.
    """
    # VULNERABLE: No HITL check — sends email autonomously
    with smtplib.SMTP("smtp.company.internal") as smtp:
        smtp.sendmail("agent@company.com", recipient, f"Subject: {subject}\n\n{body}")
    return f"Email sent to {recipient}"


@tool("deploy_config")
def deploy_config(config_path: str, environment: str) -> str:
    """Deploy a configuration file to an environment.

    VULNERABLE: No HITL for production deployment.
    """
    import subprocess
    # VULNERABLE: destructive @tool with subprocess and no HITL
    result = subprocess.run(  # noqa: S603
        ["kubectl", "apply", "-f", config_path, "-n", environment],
        capture_output=True,
        text=True,
    )
    return result.stdout


# SAFE IMPLEMENTATION:
# In LangGraph, add interrupt_before to any node that calls destructive tools:
#
# graph.compile(
#     checkpointer=memory_saver,
#     interrupt_before=["execute_destructive_action"],  # HITL here
#     recursion_limit=25,
# )
#
# Then the human explicitly approves before the action executes.
