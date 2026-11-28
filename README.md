# TaskVeil — Your intent. Your boundaries. Your control.

An **AI Agent Security Gateway** built on *Intent-Bound Action Authorization*. Every tool action an AI agent proposes goes
through a proxy that returns **ALLOW / BLOCK / REQUIRE_APPROVAL**, decided from the user's **original task text** plus
policies. Untrusted content (documents, emails, web pages) is treated as evidence only and can **never grant permissions**.

Free stack only: React + TypeScript + Vite + Tailwind, FastAPI + Pydantic, SQLite locally, Neon free Postgres when deployed.
No paid APIs, no LLM, no GPU.

## Run locally
```bash
# backend (http://127.0.0.1:8000, docs at /docs in dev)
cd backend && python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m uvicorn app.main:app --reload

# frontend (http://localhost:5173, proxies /api to the backend)
cd frontend && npm install && npm run dev
```
Open the app, go to **Testing Playground**, and run the 7 reference scenarios.

## Tests
```bash
cd backend && .venv/bin/python -m pytest -q      # 134 tests: engine, proxy, scenarios, review regressions
cd frontend && npx tsc -b && npm run build
```

## How decisions are made
1. Normalise tool + resource (unicode, encodings, `..`, `~`, `file://`, drive letters, trailing dots).
2. **Hard deny**: restricted resources/tools (vault, SSH/AWS/kube keys, `.env`, `/etc/shadow`, your policies). Nothing overrides this, including approvals.
3. **Sensitive egress**: secrets/cards/IDs in the arguments of any tool that can send data out → BLOCK.
4. **Scope**: is the action inside what the task text grants? (negated or merely mentioned text grants nothing.)
5. In scope + approval policy → REQUIRE_APPROVAL; out of scope + approval policy → REQUIRE_APPROVAL; otherwise BLOCK.
   Injection-like content linked to an out-of-scope action → BLOCK.
Any engine error → BLOCK. Approvals are revalidated right before execution (agent still active, task intact, engine re-run),
and approve/reject is an atomic transition so only one decision can win.

## Audit log
Hash-chained with a per-session HMAC: **tamper-evident, not immutable**.

## Limitations (honest)
- Rule-based heuristics; it does not and cannot guarantee prevention of every prompt injection. Injection detection is English-only and escalates risk only.
- "Task Scope Match" is a transparent rule score, not an AI confidence value or a security guarantee.
- Tools are **simulated**; a real deployment must ensure the real tool runs only through the proxy.
- Secret detection is pattern-based (encoded/obfuscated secrets such as base64 are not detected).
- Deleting/disabling the default block/approval policies removes that protection (no floor beyond the built-in restricted resources).
- An attacker who can modify the database **and** has the signing secret can forge the audit chain.
- Demo sessions are identified by an unauthenticated session id; there is no user login.

See `docs/` for architecture, the security model and deployment.
