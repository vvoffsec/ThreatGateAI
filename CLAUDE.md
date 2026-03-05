# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Install dependencies (always use frozen lockfile)
uv sync --frozen

# Start all infrastructure (Redis + PostgreSQL)
docker compose -f infra/docker-compose.yml up -d

# Run database migrations
uv run alembic -c alembic/alembic.ini upgrade head

# Start API server (dev mode with hot-reload)
uv run uvicorn apps.api.main:app --reload

# Start worker (separate terminal)
uv run python -m arq apps.worker.worker.WorkerSettings

# Tests
uv run pytest -v
uv run pytest packages/core/detection/ -v                  # detection layer only
uv run pytest --cov=packages/core --cov=apps               # with coverage

# Lint / format
uv run ruff check apps/ packages/
uv run ruff format apps/ packages/
uv run mypy packages/core apps/api apps/worker

# Security scans
uv run bandit -r packages/core apps/api apps/worker -ll
uv run semgrep --config packages/semgrep-rules/ packages/core apps/
uv run detect-secrets scan
```

## Architecture

ThreatGateAI is a **uv workspace monorepo** with two apps and two packages:

```
apps/api/       → FastAPI webhook receiver (HTTP 202 + ARQ enqueue)
apps/worker/    → ARQ async task worker (runs detection pipeline)
packages/core/  → Shared library (detection, agent, github_app, models)
packages/semgrep-rules/  → Custom Semgrep YAML rules for agentic AI
```

### Request lifecycle

1. GitHub webhook → `POST /webhooks/github` (apps/api/routers/webhooks.py)
2. `SignatureVerificationMiddleware` validates HMAC-SHA256 + deduplicates by X-GitHub-Delivery GUID in Redis (TTL 10 min)
3. API returns HTTP 202 immediately; enqueues ARQ job (`analyze_pr` or `handle_qa_comment`)
4. Worker picks up the job — two registered functions:
   - **`analyze_pr`** (`apps/worker/tasks/analyze_pr.py`) — 10-step pipeline:
     - Acquire GitHub installation token (cached in Redis)
     - Create check run `in_progress`
     - Fetch PR diff files (≤ 512 KB enforced)
     - Run detection engine (3 parallel layers)
     - Persist to PostgreSQL
     - Update check run with annotations (paginated ≤ 50)
     - Post/update idempotent PR comment
     - Write INSERT-only audit log
   - **`handle_qa_comment`** (`apps/worker/tasks/handle_comment.py`) — Q&A pipeline:
     - Triggered by `@threatgateai <question>` in PR/issue comments
     - Rate-limited: 10 Q&A per PR per hour
     - Injection pre-filter applied to question text
     - Fetches latest findings from DB for context
     - Responds with read-only LLM answer (no tools, max 4 000 chars)

### Detection engine (`packages/core/detection/engine.py`)

Three layers run in order, with layers 2+3 concurrent:

- **Layer 1 (deterministic):** `secret_scanner.py` — detect-secrets + regex; runs first, redacts secrets from diff before LLM ever sees it
- **Layer 2 (Semgrep):** `semgrep_runner.py` — community rules + 7 custom agentic-AI rules; binary SHA256-verified at worker startup
- **Layer 3 (LLM):** `llm_analyzer.py` — Instructor + Pydantic structured output via Anthropic/OpenAI; uses sandwich prompting + pre-filter regex against known injection patterns

Results are merged in `severity.py`: cross-layer confirmation boosts confidence (×1.5), LLM-only Critical → downgraded to High, LLM-only with confidence < 0.70 → informational.

**Fail-closed gate** (`compute_merge_gate`): Critical/High → `failure`; LLM unavailable/timeout → `neutral` (never silently passes); Medium/Low only → `neutral`; clean + LLM completed → `success`.

### LangGraph agents (`packages/core/agent/graph.py`)

Two compiled `StateGraph` instances, both with `recursion_limit=25`:

- **SecurityReviewGraph:** `summarize_pr → analyze_security → generate_findings`
- **PatchGeneratorGraph:** `generate_patch → validate_patch → semgrep_scan_patch`

Security invariants: per-node tool whitelists via `.bind_tools()` (architectural, not prompt-based); `REVIEW_TOOLS ≠ PATCH_TOOLS`; no pickle checkpointing (JSON-serializable state only); patch PRs are never auto-merged (hardcoded constraint).

### GitHub App layer (`packages/core/github_app/`)

- `client.py` — JWT → installation token, cached in Redis with TTL
- `check_runs.py` — check run lifecycle + annotation pagination (max 50 annotations, GitHub limit)
- `pr_comment.py` — idempotent comment: stores `comment_id` in Redis, updates same comment on re-push

### Data models (`packages/core/models/`)

SQLAlchemy 2.x async ORM: `Repo`, `PRAnalysis`, `Finding`, `ThreatSnapshot`, `AuditLog`. The `audit_logs` table is INSERT-only (app role has no DELETE/UPDATE). `Finding.content_hash` is computed from `(file_path, code_snippet, rule_id)` for deduplication across re-runs.

### Configuration (`apps/api/config.py`)

Settings loaded via Pydantic `BaseSettings`. Create a `.env` file from the variables documented in `config.py`. The code defaults to Ollama (`OLLAMA_BASE_URL`, `LLM_PRIMARY_MODEL=qwen2.5-coder:32b`) for local dev — no external API key required. The Docker Compose dev stack sets `LLM_PRIMARY_MODEL=claude-sonnet-4-6` (Anthropic) by default; override via `.env` to use Ollama or GPT-4o.

## Git workflow — automatic branching, committing, and pushing

**Every code change MUST be committed to a branch and pushed to GitHub automatically.** Follow this workflow for all code changes:

### 1. Create a branch before making changes

Before writing any code, create a descriptive branch off `main`:

```bash
git checkout main && git pull origin main
git checkout -b <prefix>/<short-description>
```

**Branch naming prefixes:**
- `feature/` — new functionality (e.g. `feature/qa-comment-pipeline`)
- `bug/` — bug fixes (e.g. `bug/fix-rate-limit-ttl`)
- `chore/` — maintenance, config, CI, docs (e.g. `chore/update-gitignore`)
- `refactor/` — code restructuring with no behavior change (e.g. `refactor/extract-llm-client`)

Branch names use lowercase kebab-case. Keep them short but descriptive.

### 2. Commit after completing changes

After code changes pass validation, stage and commit:

```bash
git add <specific-files>
git commit -m "<short imperative description of what changed>"
```

**Commit message rules:**
- Use imperative mood: "Add Q&A pipeline" not "Added Q&A pipeline"
- Keep under 72 characters
- Describe *what* changed, not *how*
- Examples: `Add free-form Q&A comment handler`, `Fix webhook rate limit window`, `Register handle_qa_comment in worker`

### 3. Push the branch

```bash
git push -u origin <branch-name>
```

### Summary: the full sequence for every task

```bash
# 1. Branch
git checkout main && git pull origin main
git checkout -b feature/my-feature

# 2. Make changes, then validate
uv run ruff check apps/ packages/
uv run ruff format apps/ packages/
uv run mypy packages/core apps/api apps/worker
uv run pytest -v

# 3. Commit (only changed files, never secrets)
git add <files>
git commit -m "Add my feature"

# 4. Push
git push -u origin feature/my-feature
```

**IMPORTANT:** Always follow this workflow. Never commit or push directly to `main` — `main` is a protected branch.

### "Push to GitHub" — fully automated PR workflow

**`main` is a protected branch. Never push directly to `main` under any circumstances — not even with `--force`, not even for trivial fixes.**

When the user says **"push to GitHub"**, **"push it"**, **"ship it"**, **"merge it"**, or any similar phrase, this always means:

> Create a new branch → commit → push the branch → open a PR → merge the PR into `main` via the GitHub API.

Execute the full sequence automatically without asking for confirmation:

```bash
# 1. Always start from an up-to-date main
git checkout main && git pull origin main

# 2. Create a new branch (even if changes were made on main locally)
git checkout -b <prefix>/<auto-derived-description>

# 3. Stage and commit all changed files (never secrets)
git add <specific changed files>
git commit -m "<auto-derived imperative commit message>"

# 4. Run validation (fix any failures before proceeding)
uv run ruff check apps/ packages/
uv run ruff format apps/ packages/
uv run mypy packages/core apps/api apps/worker
uv run pytest -v

# 5. Push the branch
git push -u origin <branch-name>

# 6. Open and merge a PR via gh CLI
gh pr create --title "<commit message>" --body "Auto-generated PR" --base main
gh pr merge --merge --delete-branch
```

**Auto-naming rules:**
- Derive the branch name and commit message from the work done in the session (e.g. `chore/update-claude-md`, `feature/qa-pipeline`)
- Follow the same prefix + kebab-case conventions as manual branches
- Commit message must be imperative, ≤ 72 chars, describing *what* changed

**Protected branch rules (NEVER violate):**
- Never run `git push origin main` or `git push --force origin main`
- Never run `git push origin HEAD:main` or any equivalent
- Always merge via PR (`gh pr merge`), never via local git merge + push
- After the PR merges, report the PR URL and final commit SHA

## Validation after every code change

After every code change, run the following in order:

```bash
uv run ruff check apps/ packages/        # lint
uv run ruff format apps/ packages/       # format
uv run mypy packages/core apps/api apps/worker  # type check
uv run pytest -v                          # tests
```

All four must pass before the change is considered complete. Fix any errors before moving on.

## Security-first conventions

Every new detection rule must include `owasp_agentic`, `maestro_layer`, and `cwe_id` fields. Every new LangGraph tool must be explicitly added to either `REVIEW_TOOLS` or `PATCH_TOOLS` in `packages/core/agent/tools.py` — tools are not shared between graphs. The `NormalizedFinding.false_positive` flag gates the merge gate; never set it in automated code without human confirmation.

When adding a new severity rule, update `apply_severity_rules` in `severity.py` and document the MAESTRO/OWASP rationale inline.

## Planning workflow

**Never execute a plan immediately.** When a task requires planning, always write the plan to a file first and wait for explicit user approval before implementing anything.

### Plan file naming

Use a descriptive prefix before `PLAN` to avoid collisions when multiple Claude agents are running:

```
<Topic>_PLAN.md
```

Examples: `Alembic_PLAN.md`, `Detection_PLAN.md`, `RateLimit_PLAN.md`

Use `PLAN.md` only for single-agent sessions with no ambiguity.

### Planning rules

1. **Write the plan to a `*_PLAN.md` file** — do not output it only in chat
2. **Stop after writing the plan** — do not begin implementation
3. **Wait for the user to explicitly say to implement** (e.g. "go ahead", "implement the plan", "looks good")
4. **Plan files are never committed** — `*_PLAN.md` is excluded from version control

## Secret safety

**Never commit secrets.** The `.gitignore` excludes `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `secrets/`, and credential files. Before any commit, verify no secrets are staged:
- Do not use `git add -A` or `git add .` — always add specific files by name
- If a file might contain secrets, inspect it before staging
- No `.env` files of any kind should ever be committed
