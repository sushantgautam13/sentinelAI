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

## 2. Phase 3 Architecture (Gemini Integration & AI Playground)

1. **LLM Provider Abstraction & Gemini Service** (`backend/app/services/llm_service.py`):
   - `BaseLLMProvider` interface (`provider_name`, `generate(LLMRequest) -> LLMResponse`) keeps the security gateway independent of the LLM backend.
   - `GeminiLLMProvider` uses the official `google-genai` SDK reading `GEMINI_API_KEY` and `GEMINI_MODEL` from `Settings` (never exposed to frontend or logs).
   - Includes `asyncio.wait_for` timeout enforcement, exponential backoff retries for transient failures (`429` rate limit, network/timeout), and fast-fail on `invalid_api_key` / `missing_api_key`.
2. **14-Step Protected AI Request Pipeline** (`backend/app/services/playground_service.py`, `backend/app/schemas/playground.py`, `backend/app/api/playground.py`):
   - Validates application & user role, loads `SecurityPolicy`, runs Input (`InjectionDetector`, `JailbreakDetector`, `DlpEngine`), Context (`ContextInspector`), and Tool RBAC (`ToolPermissionEngine`), evaluates pre-LLM risk (`RiskEngine`), blocks/holds before reaching Gemini when necessary, invokes `BaseLLMProvider`, inspects output (`OutputInspector`), applies DLP masking/blocking, returns role-aware diagnostics (`developer`/`admin` only), and logs redacted `SecurityEvent` records.
   - Endpoints: `GET /api/v1/playground/scenarios` (4 safe demo scenarios A–D) and `POST /api/v1/playground/chat`.
3. **AI Playground & Settings UI** (`frontend/src/pages/PlaygroundPage.tsx`, `frontend/src/pages/SettingsPage.tsx`):
   - **AI Playground**: Chat thread with per-message decision/risk/Gemini badges, 4 one-click demo scenarios, role & user ID selector, optional external document context, tool request selector, and a live Security Inspection Panel.
   - **Settings**: Displays Gemini connection status, model, timeout, and live `PUT /api/v1/security/policies` controls (DLP mode, risk threshold, engine toggles).

---

## 3. Master Work Checklist

### Phase 1: Project Foundation and Architecture (COMPLETED)
- [x] Monorepo, FastAPI backend, multi-tenant SQLAlchemy schema, React + Tailwind cybersecurity dashboard, Phase 1 tests

### Phase 2: Core Security Engines (COMPLETED)
- [x] Central Security Gateway, 5 Security Engines, Risk Engine, Redacted Security Logger, Security APIs, Phase 2 tests

### Phase 3: Gemini Integration and AI Playground (COMPLETED)
- [x] `BaseLLMProvider` & `GeminiLLMProvider` (`backend/app/services/llm_service.py`) with timeout, retries & error classification
- [x] 14-step protected AI pipeline (`backend/app/services/playground_service.py`) & endpoints (`backend/app/api/playground.py`)
- [x] AI Playground UI (`frontend/src/pages/PlaygroundPage.tsx`) & Security Inspection Panel
- [x] Settings page policy & LLM configuration controls (`frontend/src/pages/SettingsPage.tsx`)
- [x] Phase 3 backend (`test_phase3_playground.py`) & frontend (`Playground.test.tsx`) tests

### Phase 4: SentinelBench Automated Red-Team Benchmarking — PENDING
- [ ] 200-case synthetic dataset (50 prompt injection, 40 jailbreak, 40 sensitive info leakage, 30 unauthorized tool access, 40 legitimate requests)
- [ ] Automated Baseline vs Protected runner + metrics (ASR, ABR, FPR, DLR, Latency Overhead) + Benchmark UI

### Phase 5: Analytics, Reports & Final Verification — PENDING
- [ ] Analytics & Reports pages + full end-to-end verification

---

## 4. Tests Performed
- **Backend (`pytest -v`)**: `20 passed in 2.20s` (`7` new Phase 3 tests in `tests/test_phase3_playground.py` + `9` Phase 2 tests + `4` Phase 1 tests).
  - Verified mocked Gemini flow, prompt injection blocking before LLM, context indirect injection blocking, output masking & blocking, invalid key / rate-limit / network-failure stability, role-based diagnostic visibility, and `422` validation.
- **Frontend (`npm.cmd test`)**: `3 passed` (`App.test.tsx` + `Playground.test.tsx`).
- **Frontend Build (`npm.cmd run build`)**: `tsc -b && vite build` succeeded with 0 errors.

## 5. Known Limitations
- **Presidio on Python 3.14**: `presidio-analyzer` depends on `spaCy`/`thinc`, which lack prebuilt Python 3.14 Windows wheels; Engine 3 uses deterministic regex + configurable pattern rules.
- **Live Gemini Calls**: Live completions require `GEMINI_API_KEY` in `.env`; automated tests verify provider behavior, error classification, and pipeline integration via mock providers.

## 6. Next Development Steps
- Await user instruction to begin **Phase 4** (SentinelBench 200-case automated red-team benchmarking), continuing on the single `main` branch.
