# Gatekeeper Backend

FastAPI verification engine for PR intent checking, AST blast-radius mapping, policy-based scope enforcement, isolated `pytest` sandboxing, and HMAC-SHA256 signed verification receipts.

## Architecture

| Module | Responsibility |
| --- | --- |
| `main.py` | FastAPI API gateway, GitHub PR ingestion, adapter routing, and endpoint handlers |
| `agent.py` | Diff-blind AC-to-`pytest` synthesis (`synthesize_blind_tests`) and PM summary (`summarize_evidence`) |
| `ast_mapper.py` | Public interface extraction (`ast`), diff-to-symbol mapping, and `tree-sitter-python` + `networkx` call graph |
| `scope_guard.py` | Deterministic file scope classification (`IN_SCOPE`, `INDIRECT_SENSITIVE`, `OUT_OF_SCOPE_SENSITIVE`) |
| `policy.py` / `default_policy.json` | Precedence-based policy loader (`inline_policy` -> repo `.gatekeeper-policy.json` -> `GATEKEEPER_POLICY_PATH`) |
| `sandbox.py` | Ephemeral `pytest` runner (zero-network Docker when available, secret-stripped temp dir fallback) |
| `gatekeeper.py` | Pure boolean policy evaluator emitting `READY_FOR_QA`, `NEEDS_HUMAN_QA`, or `BLOCKED` |
| `receipt.py` | Canonical JSON + SHA-256 `payload_hash` + HMAC-SHA256 receipt signing & verification |
| `core/db.py` | Optional Supabase persistence and idempotency cache |

## Local Setup

1. Copy `.env.example` to `.env` in the repo root and fill in at minimum:
   - `GEMINI_API_KEY`
   - `GITHUB_TOKEN` (recommended to avoid GitHub's 60 req/hr unauthenticated limit)
   - `RECEIPT_SIGNING_SECRET`
2. Install dependencies and start the server:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
python -m uvicorn main:app --reload
```

Swagger UI is available at `http://127.0.0.1:8000/docs`.

## Optional Docker Sandbox

To run generated tests inside zero-network read-only containers instead of the local temp-dir fallback, start Docker Desktop and build the sandbox image:

```powershell
docker build -t gatekeeper-sandbox:latest backend
```

Make sure `.env` sets:

```env
GATEKEEPER_SANDBOX_MODE=auto
GATEKEEPER_DOCKER_IMAGE=gatekeeper-sandbox:latest
```

## Optional Supabase Persistence

If `SUPABASE_URL` and `SUPABASE_KEY` are configured in `.env`, create this table in Supabase SQL Editor:

```sql
create table if not exists verification_receipts (
  receipt_id uuid primary key,
  repository text not null,
  pull_request_ref text not null,
  head_commit_sha text not null,
  adapter_used text not null,
  policy_hash text not null,
  decision text not null,
  payload_hash text not null,
  signature text not null,
  receipt_json jsonb not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_receipts_idem
  on verification_receipts (repository, pull_request_ref, head_commit_sha, policy_hash);
```

## API Endpoints

- `GET /health` — Service and sandbox readiness status
- `POST /api/analyze` (`POST /api/audit` alias) — Run the full 4-parameter verification pipeline and emit a signed receipt
- `GET /api/runs?limit=20` — List recent verification runs (Supabase or in-memory fallback)
- `GET /api/runs/{run_id}` — Retrieve a stored run by receipt ID
- `GET /api/receipts/{receipt_id}/verify` — Recompute canonical SHA-256 hash and HMAC signature to detect tampering
