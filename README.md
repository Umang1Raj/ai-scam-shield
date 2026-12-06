# AI Scam Shield

AI Scam Shield is a full-stack cybersecurity platform that detects phishing, social engineering, brand/identity impersonation, and malicious URLs by combining deterministic security heuristics with Google Gemini AI analysis.

## Problem Statement
Online scams—spanning UPI/banking fraud, executive/government impersonation, fake delivery fees, and credential-harvesting links—increasingly bypass simple keyword filters. AI Scam Shield pairs explainable deterministic rules with structured AI reasoning while protecting user privacy and preventing SSRF/credential leaks.

## Main Features
- **Multi-Channel Scam Analyzer:** Analyzes suspicious SMS, emails, chat messages, and URLs.
- **Deterministic Security Engine:**
  - `SecretRedactor`: Redacts API keys, tokens, passwords, and PEM private keys *before* external AI calls.
  - `URLHeuristicAnalyzer`: Offline SSRF-safe URL analysis (IPv4/IPv6 internal ranges, IPv4-mapped IPv6, cloud metadata, punycode, suspicious TLDs, unsafe schemes, invalid ports—never fetches submitted URLs).
  - `ImpersonationDetector` & `ContextAnalyzer`: Multi-signal detection for financial, government, workplace, support, and delivery impersonation.
  - `TaintTracker` & `ToolIntegrityVerifier`: Information-flow tracking and SHA-256 schema pinning.
  - `SecurityAuditLogger`: Tamper-evident, SHA-256 hash-chained audit logs persisted in PostgreSQL.
- **Unified Risk Assessment Engine:** Combines deterministic severity floors with AI analysis (`0–100` score, `safe` / `suspicious` / `scam` verdict, evidence, recommended actions).
- **User Authentication & Data Isolation:** Argon2id password hashing, JWT (`HttpOnly` cookie), rate limiting, and per-user scan history.

## Technology Stack
- **Frontend:** React 19, TypeScript, Vite, Lucide Icons, Vitest + React Testing Library
- **Backend:** Python 3.13, FastAPI, SQLAlchemy (AsyncEngine + `asyncpg`), Alembic, Pydantic
- **Database:** PostgreSQL (Neon)
- **AI Provider:** Google Gemini (`google-genai` Interactions API; Meta Llama adapter retained as optional fallback)

## Architecture Overview
```text
Ai-scam-potect/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # health, ready, auth, analyze, history, audit
│   │   ├── core/
│   │   │   ├── ai/          # AIProvider interface, GeminiProvider, MetaProvider, ProviderRouter
│   │   │   ├── risk/        # RiskAssessmentEngine
│   │   │   ├── scam_engine/ # MessageHeuristicAnalyzer, ImpersonationDetector, ContextAnalyzer, URLHeuristicAnalyzer
│   │   │   └── security/    # SecretRedactor, TaintTracker, ToolIntegrityVerifier, SecurityAuditLogger, Auth, RateLimit
│   │   └── db/              # SQLAlchemy models & async session
│   ├── alembic/             # Database migrations
│   ├── benchmarks/          # Synthetic datasets, evaluation & error-analysis tools
│   └── tests/               # Backend unit & live PostgreSQL concurrency tests
└── frontend/
    └── src/
        ├── api/             # Typed fetch client
        ├── components/      # AuthPanel, HeaderBar, AnalyzerPanel, RiskGaugeCard, EvidencePanel, ScanHistoryTable, SecurityAuditPanel
        └── test/            # Vitest component & integration tests
```

## Installation & Setup

### 1. Environment Variables
Copy `.env.example` to `.env` and fill in your own values (never commit `.env`):
```bash
cp .env.example .env
```
Required variables:
- `DATABASE_URL` (e.g. `postgresql+asyncpg://user:pass@host/db`)
- `GEMINI_API_KEY`
- `JWT_SECRET_KEY` (32+ random characters in production)
- `ENVIRONMENT` (`development` or `production`)
- `COOKIE_SECURE` (`false` locally, `true` over HTTPS)

### 2. Backend Setup
```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

## API Overview
- `GET /api/v1/health` & `GET /api/v1/ready` — Service and database health/readiness
- `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me` — Session authentication
- `POST /api/v1/analyze` — Authenticated scam analysis (with secret redaction & rate limiting)
- `GET /api/v1/history` — User-scoped paginated scan history
- `GET /api/v1/audit` — User-scoped paginated security audit events + hash-chain verification (`chain_valid`)

## Testing Instructions
- **Backend (107/107 tests passing, including live PostgreSQL concurrency):**
  ```bash
  cd backend && .venv/bin/python -m unittest discover -s tests -v
  ```
- **Frontend (8/8 Vitest tests + production build passing):**
  ```bash
  cd frontend && npm test && npm run build
  ```

## Known Limitations
- In-memory rate limiting and JWT revocation (`_revoked_jtis`) are single-process; multi-worker production deployments should use Redis.
- Live Gemini API calls are subject to provider quota/rate limits.

## Demo Instructions
1. Start the backend (`port 8001`) and frontend (`port 5173`).
2. Register a new account or sign in on the login screen.
3. Paste a suspicious SMS/URL (e.g., `"Urgent: PayPal suspended, send OTP to http://127.0.0.1/login"`) and click **Analyze Threat**.
4. Review the Risk Score, Evidence, Scan History, and Security Audit Log (`Hash Chain: Verified`).
