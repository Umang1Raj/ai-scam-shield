# AI Scam Shield — Deployment Guide

## 1. Required Environment Variables
Copy `.env.example` to `.env` and configure:
- `ENVIRONMENT=production`
- `CORS_ORIGINS=["https://your-frontend-domain.com"]`
- `DATABASE_URL=postgresql+asyncpg://...` (Neon PostgreSQL)
- `GEMINI_API_KEY=...`
- `JWT_SECRET_KEY=<long-random-hex-secret>`
- `COOKIE_SECURE=true` (when served over HTTPS)

## 2. Database Migrations (Controlled)
Run Alembic migrations before starting the new backend version:
```bash
cd backend
alembic upgrade head
```
Never reset the production database; all migrations are additive and reversible.

## 3. Backend Container
```bash
cd backend
docker build -t ai-scam-shield-backend .
docker run -p 8000:8000 --env-file ../.env ai-scam-shield-backend
```
Health check: `GET /api/v1/health` and readiness: `GET /api/v1/ready`.

## 4. Frontend Production Build
```bash
cd frontend
VITE_API_BASE_URL=https://your-backend-domain.com/api/v1 npm run build
```
Serve `frontend/dist/` from any static host (Cloudflare Pages, Vercel, Netlify, or Nginx).
