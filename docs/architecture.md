# Architecture
Frontend (React) → `/api/v1` (FastAPI) → `proxy_service` (integrity prechecks → decision engine → persist + audit → simulated executor).
- `app/security/` engine: `policy_matcher` (canonicalisation, glob), `scope` (task → grants), `redaction`, `hashing`, `detectors`, `pipeline`.
- `app/services/` proxy, audit chain, session seeding. `app/tools/executors.py` is only imported by the proxy (tested).
- Data is isolated per demo session via `X-Session-Id` (24h TTL, row caps, in-memory rate limit). Only redacted text is stored; recipients are stored as keyed fingerprints.
