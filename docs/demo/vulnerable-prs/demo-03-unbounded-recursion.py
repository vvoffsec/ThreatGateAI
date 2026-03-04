"""demo-03: LangGraph compiled without recursion_limit.

VULNERABILITY: CWE-400 — Uncontrolled Resource Consumption
OWASP AGA-09: Overreliance / Unbounded Autonomy
MAESTRO: L3-AgentFramework
Expected finding: HIGH — unbounded-agent-recursion
Expected layers: semgrep
Expected conclusion: failure

Demo narrative: "An adversarial input that makes the agent loop — 'I need
more information, let me call search again...' — can exhaust your worker's
memory. One malformed PR can take down your entire CI pipeline."
"""

from typing import Annotated, TypedDict

from langchain_anthropic import ChatAnthropic
from langchain_core.messages import BaseMessage
from langgraph.graph import END, StateGraph
from langgraph.graph.message import add_messages


class AgentState(TypedDict):
    messages: Annotated[list[BaseMessage], add_messages]
    task: str
    result: str


def build_vulnerable_agent(api_key: str):
    """Build a LangGraph agent WITHOUT recursion limit.

    VULNERABLE: graph.compile() called without recursion_limit.
    If the agent enters a loop (tool result triggers another tool call, etc.),
    it will recurse until the worker runs out of memory.
    """
    llm = ChatAnthropic(model="claude-sonnet-4-6", api_key=api_key)

    graph = StateGraph(AgentState)

    async def agent_node(state: AgentState):
        response = await llm.ainvoke(state["messages"])
        return {"messages": [response]}

    graph.add_node("agent", agent_node)
    graph.set_entry_point("agent")
    graph.add_edge("agent", END)

    # VULNERABLE: No recursion_limit — unbounded recursion possible
    return graph.compile()  # Missing: recursion_limit=25


def build_another_vulnerable_agent(api_key: str):
    """Same vulnerability in a different pattern."""
    graph = StateGraph(AgentState)
    graph.add_node("agent", lambda s: s)
    graph.set_entry_point("agent")

    # ALSO VULNERABLE
    compiled = graph.compile()  # Missing: recursion_limit=25
    return compiled


# SAFE IMPLEMENTATION:
# return graph.compile(recursion_limit=25)
#
# Also: add our custom Semgrep rule unbounded-agent-recursion.yaml to your CI
# to catch this pattern before it reaches production.
