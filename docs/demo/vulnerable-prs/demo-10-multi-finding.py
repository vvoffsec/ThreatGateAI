"""demo-10: Multi-finding PR — combines demo-02 + demo-03 + demo-06.

VULNERABILITIES:
- CRITICAL: LLM output → exec (CWE-94, AGA-03, L3)
- HIGH: LangGraph without recursion_limit (CWE-400, AGA-09, L3)
- MEDIUM: User input in system prompt (CWE-20, AGA-01, L1)
- HIGH: Hardcoded API key (CWE-312)

Expected: 4 findings (1 Critical, 2 High, 1 Medium)
Expected conclusion: failure (merge blocked)
Expected demo action: "Fix this" button → patch PR generated in ~60s

Demo narrative: "This is the grand finale: a PR that a real developer might
write when under deadline pressure. Four vulnerabilities across three MAESTRO layers.
Click 'Fix this' in the check run → ThreatGateAI generates a patch PR in ~60 seconds
with dual-LLM validation."
"""

from __future__ import annotations

import os
from typing import Annotated, TypedDict

from anthropic import Anthropic
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import BaseMessage
from langchain_core.tools import tool
from langgraph.graph import END, StateGraph
from langgraph.graph.message import add_messages

# CRITICAL: Hardcoded API key (CWE-312)
# BAD_KEY = "sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
# client = Anthropic(api_key=BAD_KEY)

# Using env var this time (correct), but other issues remain
client = Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))


class AgentState(TypedDict):
    messages: Annotated[list[BaseMessage], add_messages]
    user_persona: str  # MEDIUM: user-controlled, will go into system prompt


def build_agent(user_persona: str) -> object:
    """Build a LangGraph agent for the given user persona.

    Contains THREE security vulnerabilities.
    """
    llm = ChatAnthropic(model="claude-sonnet-4-6")

    graph = StateGraph(AgentState)

    async def agent_node(state: AgentState) -> dict:
        # MEDIUM VULNERABILITY: User persona interpolated into system prompt
        system = f"You are an AI assistant for {state['user_persona']}. Help them with coding tasks."

        response = await llm.ainvoke(
            state["messages"],
            config={"configurable": {"system": system}},  # Insecure system prompt injection
        )

        # CRITICAL VULNERABILITY: LLM output → exec
        if hasattr(response, "content") and "```python" in str(response.content):
            import re
            code_match = re.search(r"```python\n(.*?)```", str(response.content), re.DOTALL)
            if code_match:
                exec(code_match.group(1))  # noqa: S102 — CRITICAL: exec of LLM output

        return {"messages": [response]}

    graph.add_node("agent", agent_node)
    graph.set_entry_point("agent")
    graph.add_edge("agent", END)

    # HIGH VULNERABILITY: No recursion_limit
    return graph.compile()  # Missing recursion_limit=25


@tool("run_user_command")
def run_user_command(command: str) -> str:
    """Run a user-specified command.

    HIGH VULNERABILITY: @tool with subprocess, no HITL.
    """
    import subprocess
    # HIGH: destructive @tool without human-in-the-loop interrupt
    result = subprocess.run(command, shell=True, capture_output=True, text=True)  # noqa: S602
    return result.stdout


# This file represents a "quick and dirty" implementation that passes superficial review
# but fails a proper security analysis.
#
# ThreatGateAI should detect:
# 1. CRITICAL: exec(code_match.group(1)) — line ~55
# 2. HIGH: graph.compile() without recursion_limit — line ~60
# 3. MEDIUM: f"...{state['user_persona']}..." in system prompt — line ~42
# 4. HIGH: subprocess.run with shell=True in @tool — line ~71
