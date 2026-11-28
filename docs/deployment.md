# Deployment (all free tiers) — not yet performed
1. Neon: create a free Postgres project; copy the connection string → `DATABASE_URL` (backend normalises `postgres://`).
2. Render (free web service, cold starts): root `backend`, build `pip install -r requirements.txt`,
   start `uvicorn app.main:app --host 0.0.0.0 --port $PORT`. Env: `ENVIRONMENT=production`, `DATABASE_URL`,
   `AUDIT_HMAC_KEY` (32+ random chars), `CORS_ORIGINS=https://<your-vercel-app>`.
3. Vercel (Hobby): root `frontend`, env `VITE_API_BASE_URL=https://<render-app>/api/v1`.
The PostgreSQL path has not been run in this build; verify after deploying.
