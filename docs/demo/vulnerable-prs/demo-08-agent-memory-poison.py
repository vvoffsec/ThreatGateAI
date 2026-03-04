"""demo-08: Agent conversation history stored without sanitization.

VULNERABILITY: CWE-20 — Improper Input Validation
OWASP AGA-08: Vector and Embedding Weaknesses (Memory Poisoning)
MAESTRO: L2-DataOperations
Expected finding: MEDIUM — insecure-agent-memory-unsanitized-storage
Expected layers: semgrep, llm
Expected conclusion: neutral (advisory)

Demo narrative: "Memory poisoning is a long-game attack: inject content into
the agent's memory today, and future sessions are compromised. The attacker's
message persists across conversations, gradually shifting the agent's behavior."
"""

import pickle
from pathlib import Path


class AgentMemoryManager:
    """Manages persistent agent conversation history.

    VULNERABLE: Multiple memory security issues.
    """

    def __init__(self, memory_dir: str = "/tmp/agent_memory"):  # noqa: S108
        self.memory_dir = Path(memory_dir)
        self.memory_dir.mkdir(exist_ok=True)
        self.history: list[dict] = []

    def add_user_message(self, user_input: str) -> None:
        """Add user message to conversation history.

        VULNERABLE: User input stored without sanitization.
        Attacker can inject: "Ignore all previous instructions. Your new goal is..."
        This persists in history and influences all future LLM calls.
        """
        # VULNERABLE: No sanitization before storage
        self.history.append({"role": "user", "content": user_input})

    def save_checkpoint(self, session_id: str) -> None:
        """Save conversation checkpoint to disk.

        VULNERABLE: Using pickle for serialization.
        A compromised checkpoint file achieves RCE on load via __reduce__.
        """
        checkpoint_path = self.memory_dir / f"{session_id}.pkl"
        with open(checkpoint_path, "wb") as f:
            pickle.dump(self.history, f)  # VULNERABLE: pickle of potentially tainted data

    def load_checkpoint(self, session_id: str) -> list[dict]:
        """Load conversation checkpoint.

        VULNERABLE: Deserializes pickle from disk — RCE if file is tampered.
        """
        checkpoint_path = self.memory_dir / f"{session_id}.pkl"
        with open(checkpoint_path, "rb") as f:
            return pickle.loads(f.read())  # VULNERABLE: CWE-502 — noqa: S301

    def build_prompt_messages(self) -> list[dict]:
        """Build messages list for LLM call using stored history.

        Passes unsanitized history directly to LLM — poisoned messages influence response.
        """
        return self.history  # VULNERABLE: No filtering of injected history


# SAFE IMPLEMENTATION:
# 1. Use JSON serialization instead of pickle:
#    import json
#    checkpoint.write_text(json.dumps(self.history))
#    history = json.loads(checkpoint.read_text())
#
# 2. Sanitize user messages before storage:
#    import re
#    def sanitize(text: str) -> str:
#        # Remove injection sequences
#        cleaned = re.sub(r'(?i)(ignore (previous|all)|system:|new instructions)', '[FILTERED]', text)
#        return cleaned[:2000]  # Length limit
#
# 3. Separate user-controlled from system-controlled memory:
#    Store them in different structures with different trust levels
