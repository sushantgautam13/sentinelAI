# SentinelAI — Project Status & Master Work Tracker

> **Purpose of this file**: Single source of truth for project progress, architecture, environment details, and phase-by-phase tasks. Any developer or AI agent picking up this repository should read this file first to understand what is complete, what is in progress, and what comes next.

**Tagline**: *Secure Every AI Interaction. Prove Every Defence.*  
**Category**: LLM Application Security Platform (Security Middleware + Automated Red-Team Benchmarking)  
**Git Branch**: Single-branch workflow on `main` (`origin`: `https://github.com/sushantgautam13/sentinelAI.git`).

---

## 1. Environment & Tooling Notes (Observed)

- **Workspace**: `c:\Users\lenovo\Downloads\sentinelAI`
- **OS**: Windows (PowerShell 5.1)
- **Python**: `3.14.0` (`pip 25.2`) — virtual environment at `backend/.venv`
  - *Note*: In Windows sandboxed mode, `asyncio.ProactorEventLoop._make_self_pipe` (`socketpair`) and port binding are blocked. Run `pytest` and `uvicorn` outside the sandbox (`BypassSandbox: true`) when executing async ASGI tests or binding local ports.
- **Node.js**: `v24.19.0`, **npm**: `11.17.0` (invoke via `npm.cmd` in PowerShell).

---

## 2. Complete Platform Architecture (Phases 1–5)

### Backend (`backend/app/`)
- **Core & Database**: FastAPI, Pydantic v2, SQLAlchemy (SQLite local / PostgreSQL-compatible), structured JSON logging, multi-tenant `application_id` isolation (`users`, `applications`, `security_policies`, `security_events`, `benchmark_test_cases`, `benchmark_runs`, `benchmark_results`).
- **Five Security Engines + Gateway**:
  - `injection_detector.py` & `jailbreak_detector.py` + `semantic_classifier.py` (Engine 1)
  - `context_inspector.py` (Engine 2)
  - `dlp_engine.py` (Engine 3)
  - `tool_permissions.py` (Engine 4)
  - `output_inspector.py` (Engine 5)
  - `risk_engine.py`, `gateway.py`, `security_logger.py`
- **LLM & Playground**: `BaseLLMProvider` + `GeminiLLMProvider` (`google-genai`), 14-step `PlaygroundService`, demo scenarios.
- **SentinelBench**: 60-case synthetic dataset + automated Baseline vs Protected runner + real metrics.
- **Analytics & Tool Registry APIs**: `GET /api/v1/security/analytics`, `GET /api/v1/security/tools`.
- **Developer Integration**: `ApplicationApiKey` (SHA-256 hashed), `POST /api/v1/apps/register`, `GET /api/v1/apps`, `POST /api/v1/gateway/chat` (`X-API-Key` / `Authorization: Bearer`), strict per-application data isolation, and `docs/developer-integration.md`.

### Frontend (`frontend/src/pages/`) — All 10 Navigation Views Connected
1. **Overview** (`OverviewPage.tsx`): Live telemetry, blocked threats, avg risk score, engine readiness, recent audit events.
2. **AI Playground** (`PlaygroundPage.tsx`): Protected chat pipeline, 4 demo scenarios, Security Inspection Panel.
3. **Security Engine** (`SecurityEnginePage.tsx`): 5-engine status, inspection capabilities, and live event counts.
4. **Threat Monitoring** (`ThreatMonitoringPage.tsx`): Filterable security event audit stream (decision, severity, category).
5. **Data Protection** (`DataProtectionPage.tsx`): Active DLP policy, synthetic DLP inspector, and sensitive-data event log.
6. **Access Control** (`AccessControlPage.tsx`): Live tool registry RBAC table, interactive authorization tester, and audit log.
7. **Red-Team Benchmark** (`BenchmarkPage.tsx`): SentinelBench runner, Recharts comparison & category charts, per-case results.
8. **Analytics** (`AnalyticsPage.tsx`): Recharts decision and threat category breakdowns from stored DB events.
9. **Reports** (`ReportsPage.tsx`): Executive security & SentinelBench summary with JSON report export.
10. **Settings** (`SettingsPage.tsx`): Read-only non-sensitive LLM/system config + live security policy controls.

---

## 3. Master Work Checklist

- [x] **Phase 1**: Project Foundation & Architecture
- [x] **Phase 2**: Core Security Engines (1–5), Risk Engine, Gateway & Audit Logger
- [x] **Phase 3**: Gemini Integration (`google-genai`) & AI Playground
- [x] **Phase 4**: SentinelBench Automated Red-Team Benchmarking
- [x] **Phase 5**: Complete Frontend Dashboard & Live Backend Integration
- [x] **Developer Integration**: API key auth, application registration, `/api/v1/gateway/chat`, isolation & docs

---

## 4. Tests Performed
- **Backend (`pytest -v`)**: `25 passed in 1.9s` (`test_system.py`, `test_security_engines.py`, `test_phase3_playground.py`, `test_phase4_benchmark.py`, `test_phase5_dashboard_apis.py`, `test_developer_integration.py`).
- **Frontend (`npm.cmd test`)**: `4 test files, 6 passed` (`App.test.tsx`, `Playground.test.tsx`, `Benchmark.test.tsx`, `DashboardPages.test.tsx`).
- **Frontend Build (`npm.cmd run build`)**: `tsc -b && vite build` succeeded with 0 errors.
- **Live End-to-End Probe**: Verified live `uvicorn` (`127.0.0.1:8000`) & `vite` (`127.0.0.1:5173`) across health, system config/status, CORS headers, Demo Scenarios B/C/D, SentinelBench comparison run (`100%` protected TBR), and `/api/v1/apps/register` + `/api/v1/gateway/chat` API-key auth (`401` without key, `200` with valid key).

## 5. Known Limitations
- **Presidio on Python 3.14**: `presidio-analyzer` depends on `spaCy`/`thinc`, which lack prebuilt Python 3.14 Windows wheels; Engine 3 uses deterministic regex + configurable pattern rules.
- **Live Gemini Calls**: Live completions require `GEMINI_API_KEY` in `.env`.
- **SentinelBench Dataset**: Initial suite contains 60 synthetic cases (expandable to 200+ in `dataset.py`).

## 6. Next Development Steps
- Project is ready for demonstration, deployment, or pushing `main` to GitHub (`git push origin main`).
