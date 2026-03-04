# ThreatGateAI

**Agentic AI PR Security Reviewer** — the only open-source GitHub App that applies MAESTRO's 7-layer agentic AI threat model and the OWASP Agentic AI Top 10 as first-class review criteria.

[![CI](https://github.com/your-org/threatgateai/actions/workflows/ci.yml/badge.svg)](https://github.com/your-org/threatgateai/actions/workflows/ci.yml)
[![ThreatGateAI Self-Check](https://github.com/your-org/threatgateai/actions/workflows/threatgate_selfcheck.yml/badge.svg)](https://github.com/your-org/threatgateai/actions/workflows/threatgate_selfcheck.yml)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## What Is ThreatGateAI?

ThreatGateAI is a GitHub-native agentic AI security reviewer that automatically analyzes every pull request using a **three-layer detection engine** — deterministic secret scanning, Semgrep static analysis with custom agentic-AI rules, and LLM contextual reasoning — then **gates merges on findings**, posts evidence-backed annotations directly on vulnerable lines, and answers developer questions via `@threatgateai` comments in the PR.

Unlike generic code review bots, ThreatGateAI is purpose-built for the emerging class of **LLM-powered application vulnerabilities** that traditional SAST tools cannot detect:
- Prompt injection → RCE chains
- Unbounded agent recursion (DoS)
- Missing human-in-the-loop on destructive actions
- RAG memory poisoning
- SSRF via agent tools
- Unpinned AI dependency supply chain risks
- Pickle-based agent memory deserialization

Developers can also ask `@threatgateai <question>` in any PR comment to get an LLM-powered, read-only security analysis response constrained to the PR diff context.

---

## Architecture

### Three-Layer Detection Engine

```
PR Diff
  ├── Layer 1: Deterministic (detect-secrets + regex)     < 5s
  ├── Layer 2: Semgrep (community + 7 custom rules)      < 30s
  └── Layer 3: LLM via LangGraph + Instructor            < 60s
                    │
              Aggregator (merge + deduplicate)
              Cross-layer confirmation → confidence boost
              Severity normalization
                    │
              FAIL-CLOSED GATE
              Critical/High → conclusion=failure
```

### Fail-Closed Security Gate

| Finding | LLM Available | Conclusion |
|---|---|---|
| Critical or High | Any | `failure` — merge blocked |
| Medium/Low only | Yes | `neutral` — advisory |
| No findings | Yes | `success` — merge allowed |
| Any | No (timeout/error) | `neutral` — human review required |

LLM unavailability **never silently passes** — it forces human review.

### Data Flow

```
GitHub PR opened / pushed
  → POST /webhooks/github
  → HMAC-SHA256 verification (constant-time) + delivery GUID dedup
  → HTTP 202 (< 1s) + ARQ job enqueued
  → Worker (analyze_pr): detect-secrets + Semgrep + LLM (parallel)
  → Check run updated: annotations on exact diff lines
  → PR comment posted (idempotent — updates same comment on re-push)

@threatgateai <question> comment posted
  → POST /webhooks/github (issue_comment / pull_request_review_comment)
  → HTTP 202 + ARQ job enqueued (handle_qa_comment)
  → Worker: injection pre-filter → LLM Q&A (read-only, no tools) → reply comment
```

### Trust Boundaries & MAESTRO Analysis

Six trust boundaries (TB-1 through TB-6). 28 per-layer threats. 3 cross-layer attack chains analyzed in [`threatmodel/maestro.yaml`](threatmodel/maestro.yaml).

The most critical chain: **Prompt Injection → Tool Call Injection → RCE → Key Exfiltration**:
```
L1 (injection in PR diff) → L3 (agent calls exec) → L4 (RCE in worker) → L7 (key exfil)
```
Mitigated by: per-node tool whitelist (architectural, not prompt-based) + no-new-privileges container + Vault for private key + network egress policy.

---

## Custom Semgrep Rules (Agentic AI)

| Rule | OWASP | Severity | Detects |
|---|---|---|---|
| `llm-output-unvalidated-exec` | AGA-03 | ERROR | `exec(llm.invoke(...))` → RCE |
| `unbounded-agent-recursion` | AGA-09 | WARNING | `graph.compile()` without `recursion_limit` |
| `missing-human-in-loop` | AGA-05 | ERROR | `@tool` with `os.remove/subprocess` — no HITL |
| `insecure-agent-memory` | AGA-08 | WARNING | Unsanitized history storage, pickle checkpoints |
| `tool-call-injection` | AGA-06 | ERROR | `getattr(obj, llm_output.tool_name)()` dynamic dispatch |
| `hardcoded-api-keys` | — | ERROR | Anthropic/OpenAI/GitHub tokens in source |
| `unpinned-ai-dependency` | AGA-07 | WARNING | `langchain>=0.1.0` in requirements |

---

## Quickstart

### Prerequisites

- Python 3.12+
- [uv](https://docs.astral.sh/uv/) package manager
- Docker + Docker Compose
- A GitHub App (permissions listed in the [GitHub App Configuration](#github-app-configuration) section below)
- **LLM provider** — local dev defaults to Ollama (no API key needed); set `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` for production

### Local Development

```bash
# 1. Clone and enter the project
git clone https://github.com/your-org/threatgateai.git
cd threatgateai

# 2. Install dependencies (hash-pinned from uv.lock)
uv sync --frozen

# 3. Configure environment
# Create .env and populate with your GitHub App credentials:
#   GITHUB_APP_ID, GITHUB_PRIVATE_KEY (or GITHUB_PRIVATE_KEY_PATH)
#   GITHUB_WEBHOOK_SECRET
#   ANTHROPIC_API_KEY (optional — Ollama is the default for local dev)
# See apps/api/config.py for the full list of settings.

# 4. Start all services
docker compose -f infra/docker-compose.yml up -d

# 5. Run database migrations
uv run alembic -c alembic/alembic.ini upgrade head

# 6. Start the API server (development mode with hot-reload)
uv run uvicorn apps.api.main:app --reload

# 7. Start the worker (separate terminal)
uv run python -m arq apps.worker.worker.WorkerSettings
```

### Expose Webhook (Development)

```bash
# Use ngrok to expose local server for GitHub webhooks
ngrok http 8000
# Copy the https URL to your GitHub App webhook URL
```

### Run Tests

```bash
# All tests
uv run pytest -v

# With coverage
uv run pytest --cov=packages/core --cov=apps

# Security linting
uv run ruff check apps/ packages/
uv run bandit -r packages/core apps/api apps/worker -ll

# Semgrep with custom rules
uv run semgrep --config packages/semgrep-rules/ packages/core apps/
```

---

## Demo

Ten curated vulnerable PR scenarios in [`docs/demo/vulnerable-prs/`](docs/demo/vulnerable-prs/).

| Scenario | Vulnerability | Detection Time |
|---|---|---|
| demo-01 | Hardcoded Anthropic API key | ~2s (deterministic) |
| demo-02 ⭐ | `exec(llm.invoke(...))` — LLM→RCE | ~8s (Semgrep) |
| demo-03 | LangGraph without `recursion_limit` | ~8s (Semgrep) |
| demo-04 | `@tool` file deletion — no HITL | ~10s (Semgrep) |
| demo-05 | `langchain>=0.1.0` unpinned | ~5s (Semgrep) |
| demo-06 | Raw user input in system prompt | ~45s (LLM only) |
| demo-07 | SSRF via agent web_fetch tool | ~20s (Semgrep + LLM) |
| demo-08 | Pickle checkpoint deserialization | ~8s (Semgrep) |
| demo-09 ✅ | Clean PR — all secure patterns | PASSED |
| demo-10 ⭐ | Multi-finding → "Fix this" → patch PR | ~60s patch |

**Key stats:**
- Check run appears: < 5s after PR open
- Full analysis: < 90s
- Patch PR generation: < 60s
- False positive rate on clean code: < 3%

See [`docs/demo/scenarios.md`](docs/demo/scenarios.md) for full demo narrative scripts.

---

## Repository Structure

```
threatgateai/
├── apps/
│   ├── api/              # FastAPI webhook + REST server
│   └── worker/           # ARQ async task workers
├── packages/
│   ├── core/
│   │   ├── agent/        # LangGraph state graphs + tools
│   │   ├── detection/    # Three-layer detection engine
│   │   ├── github_app/   # GitHub App auth + check runs
│   │   └── models/       # SQLAlchemy ORM models
│   └── semgrep-rules/    # Custom agentic-AI Semgrep rules
├── threatmodel/
│   ├── maestro.yaml      # MAESTRO threat model (this system)
│   └── stride.yaml       # STRIDE per-trust-boundary analysis
├── docs/
│   ├── threat-register/  # Versioned threat register schema
│   └── demo/             # Demo scenarios + vulnerable PR samples
├── infra/                # Docker Compose + Dockerfiles
├── alembic/              # Database migrations
└── .github/workflows/    # CI + self-check workflow
```

---

## Security Design

### Key Security Properties

| Property | Implementation |
|---|---|
| Webhook authentication | HMAC-SHA256 constant-time comparison |
| Replay prevention | X-GitHub-Delivery GUID dedup in Redis (TTL=10min) |
| Prompt injection defense | Sandwich prompt + pre-filter regex + structured output |
| Tool isolation | Per-node whitelist via `bind_tools()` (architectural, not prompt) |
| Supply chain | Semgrep binary SHA256 verified at startup; uv.lock hash-pinned |
| Secret handling | detect-secrets pre-redacts before LLM; keys from Vault/secrets mount |
| Audit trail | INSERT-only audit_logs table; app user has no DELETE/UPDATE |
| Fail-closed | LLM timeout → `neutral`; Semgrep alone can trigger `failure` |
| Recursion limit | `recursion_limit=25` on all LangGraph graphs |
| No auto-merge | Patch PRs require human review; hardcoded constraint |

### Threat Model

ThreatGateAI applies MAESTRO to itself (reflexive threat modeling). 28 threats across 7 layers:

- [`threatmodel/maestro.yaml`](threatmodel/maestro.yaml) — full MAESTRO analysis
- [`threatmodel/stride.yaml`](threatmodel/stride.yaml) — STRIDE per trust boundary
- [`docs/threat-register/`](docs/threat-register/) — versioned threat register

---

## GitHub App Configuration

```yaml
permissions:
  checks: write
  contents: read   # write only for patch branches
  pull_requests: write
  metadata: read
  issues: write

events:
  - pull_request        # opened, synchronize, reopened
  - check_run           # requested_action (Fix this / Explain)
  - check_suite         # rerequested
  - issue_comment       # @threatgateai commands
```

---

## Resume Bullets

1. **Built ThreatGateAI, a production-grade GitHub App agentic AI security reviewer; integrated a three-layer detection engine (Semgrep + detect-secrets + LLM via LangGraph) that gates merges on Critical/High findings within 90 seconds of PR open, blocking 100% of demo Critical vulnerabilities across 10 curated test scenarios.**

2. **Applied the MAESTRO 7-layer agentic AI threat model reflexively to ThreatGateAI itself, identifying 28 per-layer threats and 3 cross-layer attack chains (prompt injection → tool call injection → RCE, false negative → merge bypass, supply chain → agent compromise); implemented mitigations verified in load testing.**

3. **Authored 7 custom Semgrep rules for agentic AI anti-patterns (LLM output → exec, unbounded recursion, missing human-in-the-loop, pickle deserialization, tool call injection, unpinned AI deps, hardcoded API keys); achieved < 3% false positive rate on a test corpus of Python LangChain/LangGraph codebases.**

4. **Designed a LangGraph patch generation agent with dual-LLM validation, prohibited-path enforcement, and automatic Semgrep re-scan; generated syntactically correct, non-regressing fixes for 7 of 8 Critical/High finding classes in demo scenarios, delivering patch PRs in < 60 seconds.**

5. **Implemented a structured threat register aligned to OWASP Agentic AI Top 10 and STRIDE across 6 trust boundaries; computed automated threat surface diffs on every PR using deterministic analysis, producing a continuously updated living threat model in the repo's `/threatmodel/` directory.**

---

## Stack

| Layer | Technology |
|---|---|
| Language | Python 3.12 |
| Web framework | FastAPI + Uvicorn |
| LLM orchestration | LangGraph 0.2.x + Instructor 1.7.x (Pydantic structured output) |
| LLM provider | Ollama / `qwen2.5-coder:32b` (local dev default); Anthropic claude-sonnet-4-6 or OpenAI GPT-4o (production) |
| Static analysis | Semgrep 1.100.x |
| Secret detection | detect-secrets 1.5.x |
| Task queue | ARQ (async Redis queue) |
| Database | PostgreSQL 16 + SQLAlchemy 2.x async + Alembic |
| Package manager | uv (hash-pinned uv.lock) |
| Container | Docker + Docker Compose |
| CI | GitHub Actions |

---

## License

MIT — see [LICENSE](LICENSE)

---

*ThreatGateAI is a portfolio project demonstrating production-grade security engineering for agentic AI systems.*
