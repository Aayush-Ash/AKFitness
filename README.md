# AKFitness · Hypertrophy Tracker

**Run with Docker (Postgres):**
```
export SECRET_KEY=$(openssl rand -hex 32)
export ANTHROPIC_API_KEY=sk-ant-...   # optional, enables AI plan generation
docker compose up --build
```
Open http://localhost:8000. The first account created becomes admin (or set ADMIN_EMAIL).

**Run without Docker (SQLite):**
```
pip install -r requirements.txt
SECRET_KEY=dev uvicorn main:app --reload
```
**Deploy to Vercel:**
1. Deploy the `fitness-app` directory (uses `vercel.json` and `api/index.py`).
2. Set environment variables in Vercel Project Settings:
   - `DATABASE_URL`: PostgreSQL connection string (e.g. Neon / Supabase / Vercel Postgres)
   - `SECRET_KEY`: 32+ byte random hex secret
   - `COOKIE_SECURE`: `true`
   - `SITE_URL`: your production domain (e.g. `https://your-app.vercel.app`) for canonical URLs & sitemap
   - `ANTHROPIC_API_KEY`: optional, enables AI plan generation

**Production:** serve over HTTPS and set COOKIE_SECURE=true and a strong SECRET_KEY.
