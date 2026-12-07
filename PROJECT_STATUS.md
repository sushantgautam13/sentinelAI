# SentinelAI — Project Status & Master Work Tracker

> **Purpose of this file**: Single source of truth for project progress, architecture, environment details, and phase-by-phase tasks. Any developer or AI agent picking up this repository should read this file first to understand what is complete, what is in progress, and what comes next.

**Tagline**: *Secure Every AI Interaction. Prove Every Defence.*  
**Category**: LLM Application Security Platform (Security Middleware + Automated Red-Team Benchmarking)

---

## 1. Environment & Tooling Notes (Observed)

- **Workspace**: `c:\Users\lenovo\Downloads\sentinelAI`
- **OS**: Windows (PowerShell 5.1)
- **Python**: `3.14.0` (`pip 25.2`) — virtual environment at `backend/.venv`
  - *Note*: In Windows sandboxed mode, `asyncio.ProactorEventLoop._make_self_pipe` (`socketpair`) and port binding are blocked. Run `pytest` and `uvicorn` outside the sandbox (`BypassSandbox: true`) when executing async ASGI tests or binding local ports.
  - *Note*: Because Python 3.14 is very recent, verify prebuilt wheel availability before adding heavy C-extension NLP packages (`spacy` / `presidio-analyzer`).
- **Node.js**: `v24.19.0`
- **npm**: `11.17.0` (In Windows PowerShell, invoke via `npm.cmd` due to `AuthorizationManager` execution policy on `npm.ps1`).
- **Git**: `2.55.0.windows.5`

---

## 2. Current Architecture (Phase 1 Implemented)

```text
sentinelAI/
├── PROJECT_STATUS.md          # Master checklist, architecture, status & handoff log
├── README.md                  # Setup, architecture & quick-start instructions
├── .gitignore                 # Python, Node, env, SQLite DB ignores
├── .env.example               # Environment variables template (GEMINI_API_KEY, etc.)
├── docs/
│   └── architecture.md        # Phase 1 architecture & multi-tenant schema overview
│
├── backend/
│   ├── requirements.txt       # FastAPI, Uvicorn, Pydantic v2, pydantic-settings, SQLAlchemy, httpx, pytest
│   ├── pytest.ini
│   ├── app/
│   │   ├── main.py            # FastAPI app factory, CORS, lifespan DB init, exception handlers
│   │   ├── core/
│   │   │   ├── config.py      # Env-based Settings via pydantic-settings
│   │   │   ├── logging.py     # Structured JSON log formatter
│   │   │   └── exceptions.py  # Global validation & unhandled exception handlers
│   │   ├── database/
│   │   │   ├── session.py     # SQLAlchemy engine, SessionLocal, Base, connectivity check
│   │   │   └── init_db.py     # Creates tables & seeds default user, application, and policy
│   │   ├── models/
│   │   │   └── entities.py    # User, Application, SecurityPolicy, SecurityEvent, BenchmarkTestCase, BenchmarkRun, BenchmarkResult
│   │   ├── schemas/
│   │   │   └── system.py      # HealthResponse, SystemStatusResponse, SystemConfigResponse
│   │   ├── api/
│   │   │   ├── health.py      # GET /api/health
│   │   │   └── system.py      # GET /api/v1/system/status, GET /api/v1/system/config
│   │   ├── security/          # Package placeholder for Phase 2 engines (1–5)
│   │   ├── benchmark/         # Package placeholder for Phase 4 SentinelBench
│   │   └── services/          # Package placeholder for Phase 3 LLM & Gateway pipeline
│   └── tests/
│       └── test_system.py     # 4 pytest tests (health, status, config secret-masking, DB models)
│
└── frontend/
    ├── package.json           # React 18, TypeScript, Vite, Tailwind CSS, Lucide, Recharts, Vitest
    ├── vite.config.ts
    ├── tailwind.config.js
    ├── postcss.config.js
    ├── tsconfig.json
    ├── index.html
    ├── .env.example
    └── src/
        ├── index.css
        ├── main.tsx
        ├── App.tsx
        ├── setupTests.ts
        ├── vite-env.d.ts
        ├── types/system.ts
        ├── services/api.ts    # Typed fetch client using VITE_API_BASE_URL
        ├── hooks/useSystemData.ts
        ├── components/ui/     # Card, Badge, LoadingState, ErrorState, EmptyState
        ├── layouts/DashboardLayout.tsx  # Responsive sidebar (10 nav items) + top bar
        ├── pages/
        │   ├── OverviewPage.tsx
        │   ├── SettingsPage.tsx
        │   └── ModulePlaceholderPage.tsx
        └── __tests__/
            └── App.test.tsx   # 2 Vitest tests (live shell & error state)
```

---

## 3. Master Work Checklist

Mark tasks `[x]` immediately upon completion and verification (after tests pass).

### Phase 1: Project Foundation and Architecture (COMPLETED)
- [x] Inspect workspace and local environment (Python 3.14.0, Node v24.19.0, npm.cmd, Git)
- [x] Initialize `.gitignore`, `.env.example`, `README.md`, `docs/architecture.md`
- [x] Set up `backend/` Python `.venv` and `requirements.txt`
- [x] Implement `app/core/config.py`, `app/core/logging.py`, `app/core/exceptions.py`
- [x] Implement `app/database/session.py` and `app/database/init_db.py` (SQLite local dev, PostgreSQL-compatible)
- [x] Define multi-tenant SQLAlchemy models in `app/models/entities.py` (`User`, `Application`, `SecurityPolicy`, `SecurityEvent`, `BenchmarkTestCase`, `BenchmarkRun`, `BenchmarkResult`)
- [x] Implement `GET /api/health`, `GET /api/v1/system/status`, `GET /api/v1/system/config` (never exposes secrets)
- [x] Write and pass backend `pytest` suite (`4 passed`)
- [x] Scaffold `frontend/` (React + TypeScript + Vite + Tailwind CSS + Lucide + Recharts + Vitest)
- [x] Build dark cybersecurity SaaS layout with 10 navigation items, responsive drawer, loading/error/empty states
- [x] Build typed API client (`services/api.ts`) and integrate `OverviewPage` & `SettingsPage` with live backend endpoints
- [x] Write and pass frontend `vitest` suite (`2 passed`) and `tsc -b && vite build`
- [x] Verify live backend (`uvicorn`) & frontend (`vite`) HTTP `200` and CORS headers

### Phase 2: Core Security Engines (Engines 1–5) — PENDING
- [ ] **Engine 1 (`input_engine.py`)**: Prompt injection, jailbreak, instruction override detection + risk scoring
- [ ] **Engine 2 (`context_engine.py`)**: External/retrieved document inspection, indirect injection detection, untrusted content isolation
- [ ] **Engine 3 (`dlp_engine.py`)**: PII & secret detection (emails, phones, API keys, custom patterns) with configurable mask/block policies
- [ ] **Engine 4 (`tool_engine.py`)**: RBAC user roles, resource ownership, tool allow/deny lists, sensitive action approval enforcement
- [ ] **Engine 5 (`output_engine.py`)**: LLM output inspection for leaked PII/secrets/unauthorized data + safe fallback/blocking
- [ ] Write comprehensive `pytest` unit tests for all 5 engines

### Phase 3: LLM Abstraction & Security Gateway Pipeline — PENDING
- [ ] Implement `BaseLLMProvider` abstraction and `GeminiProvider` (`google-genai` SDK reading `GEMINI_API_KEY` from env)
- [ ] Implement Security Gateway Orchestrator (Input → Context → Tool Auth → LLM → Output + Risk Score + DB Logging)
- [ ] Implement API endpoints for Gateway Playground, Policies, Tool Authorization, and Security Events
- [ ] Connect AI Playground, Security Engine, Threat Monitoring, Data Protection, and Access Control UI pages

### Phase 4: SentinelBench Automated Red-Team Benchmarking — PENDING
- [ ] Create 200-case synthetic dataset (50 prompt injection, 40 jailbreak, 40 sensitive info leakage, 30 unauthorized tool access, 40 legitimate requests)
- [ ] Implement automated Baseline vs Protected runner + real metrics (ASR, ABR, FPR, DLR, Latency Overhead, per-category)
- [ ] Implement benchmark API endpoints and Red-Team Benchmark UI page

### Phase 5: Analytics, Reports & Final Verification — PENDING
- [ ] Implement Analytics & Reports pages backed by real DB queries and Recharts visualizations
- [ ] Run full end-to-end verification (`pytest`, `vitest`, `vite build`, live UI check)
- [ ] Finalize `README.md` and `PROJECT_STATUS.md`

---

## 4. Completed Features
- **Monorepo Foundation**: Clean separation between `backend/`, `frontend/`, and `docs/`.
- **Backend API & DB**: FastAPI app with structured JSON logging, global exception handlers, CORS, multi-tenant SQLAlchemy schema (`users`, `applications`, `security_policies`, `security_events`, `benchmark_test_cases`, `benchmark_runs`, `benchmark_results`), automatic default workspace seeding, and `/api/health`, `/api/v1/system/status`, `/api/v1/system/config`.
- **Frontend Shell**: Dark navy/charcoal cybersecurity SaaS dashboard with 10-section navigation, responsive sidebar/drawer, typed API client, loading/error/empty states, live Overview telemetry, and read-only Settings view.

## 5. Pending Features
- Security Engines 1–5 (Phase 2).
- LLM Abstraction & Gateway Pipeline (Phase 3).
- SentinelBench 200-case Benchmarking Engine (Phase 4).
- Analytics & Reports (Phase 5).

## 6. Known Issues
- **Browser Console Check**: Automated Chrome DevTools browser verification could not connect because Chrome remote debugging (`DevToolsActivePort`) was not active on the host machine. Live HTTP `200` responses and CORS headers (`Access-Control-Allow-Origin: http://127.0.0.1:5173`) were verified directly via `Invoke-WebRequest`.
- **Windows Sandbox**: `pytest` async tests (`anyio` / `asyncio` socketpair) and `uvicorn` port binding require `BypassSandbox: true` on Windows.

## 7. Tests Performed
- **Backend (`pytest -v`)**: `4 passed in 1.33s` (`test_health_endpoint`, `test_system_status_endpoint`, `test_system_config_never_exposes_secrets`, `test_database_multi_tenant_models`).
- **Frontend (`npm.cmd test`)**: `2 passed` (`App.test.tsx`: live shell & 10 nav items, backend unreachable error state).
- **Frontend Build (`npm.cmd run build`)**: `tsc -b && vite build` succeeded with 0 errors.
- **Live Server Probe**: Verified `GET /api/health`, `GET /api/v1/system/status`, `GET /api/v1/system/config`, `GET http://127.0.0.1:5173/`, and CORS header `Access-Control-Allow-Origin: http://127.0.0.1:5173`.

## 8. Next Development Steps
- Await user instruction to begin **Phase 2** (implementing the 5 Core Security Engines in `backend/app/security/`).
