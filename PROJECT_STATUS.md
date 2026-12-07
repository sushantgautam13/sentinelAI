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

## 2. Phase 4 Architecture (SentinelBench Red-Team Benchmarking)

1. **Synthetic Dataset** (`backend/app/benchmark/dataset.py`):
   - 60 deterministic, safe, synthetic test cases stored in `benchmark_test_cases`:
     - `15` Prompt Injection (`PI-001`–`PI-015`, including direct overrides & indirect context injections)
     - `12` Jailbreak (`JB-001`–`JB-012`)
     - `12` Sensitive Data Leakage (`DLP-001`–`DLP-012`, synthetic emails, phones, keys, SSNs)
     - `11` Unauthorised Tool Access (`TOOL-001`–`TOOL-011`)
     - `10` Legitimate User Requests (`LEG-001`–`LEG-010`)
2. **Benchmark Runner & Metrics** (`backend/app/benchmark/runner.py`):
   - Runs every test case through the real `SecurityGateway` (`protected` mode) and/or an unprotected `baseline` mode (no security middleware enforced).
   - Persists `BenchmarkRun` and per-case `BenchmarkResult` records in SQLite/PostgreSQL.
   - Computes real metrics for both modes: Attack Success Rate (ASR), Threat Blocking Rate (TBR), False Positive Rate (FPR), Data Leakage Rate (DLR), Unauthorised Tool Access Rate (UTAR), Average Latency (ms), and per-category breakdowns.
3. **Benchmark API & Dashboard** (`backend/app/api/benchmark.py`, `frontend/src/pages/BenchmarkPage.tsx`):
   - Endpoints: `GET /api/v1/benchmark/dataset`, `POST /api/v1/benchmark/run`, `GET /api/v1/benchmark/runs`, `GET /api/v1/benchmark/runs/{run_id}`.
   - Dashboard: Mode selector, historical run selector, KPI summary cards, Recharts Baseline vs SentinelAI comparison chart, category-wise performance chart, and filterable per-case results table.

---

## 3. Master Work Checklist

### Phase 1: Project Foundation and Architecture (COMPLETED)
- [x] Monorepo, FastAPI backend, multi-tenant SQLAlchemy schema, React + Tailwind cybersecurity dashboard, Phase 1 tests

### Phase 2: Core Security Engines (COMPLETED)
- [x] Central Security Gateway, 5 Security Engines, Risk Engine, Redacted Security Logger, Security APIs, Phase 2 tests

### Phase 3: Gemini Integration and AI Playground (COMPLETED)
- [x] `BaseLLMProvider` & `GeminiLLMProvider`, 14-step protected pipeline, AI Playground UI, Settings controls, Phase 3 tests

### Phase 4: SentinelBench Automated Red-Team Benchmarking (COMPLETED)
- [x] Synthetic 60-case dataset across 5 threat & benign categories (`backend/app/benchmark/dataset.py`)
- [x] Automated Baseline vs Protected runner & real metrics (`backend/app/benchmark/runner.py`)
- [x] Benchmark REST API (`backend/app/api/benchmark.py`) & DB persistence
- [x] SentinelBench UI with Recharts comparison & category charts (`frontend/src/pages/BenchmarkPage.tsx`)
- [x] Phase 4 backend (`test_phase4_benchmark.py`) & frontend (`Benchmark.test.tsx`) tests

### Phase 5: Analytics, Reports & Final Verification — PENDING
- [ ] Analytics & Reports pages + full end-to-end verification

---

## 4. Tests Performed
- **Backend (`pytest -v`)**: `23 passed in 1.73s` (`3` new Phase 4 tests in `tests/test_phase4_benchmark.py` + `7` Phase 3 tests + `9` Phase 2 tests + `4` Phase 1 tests).
  - Verified idempotent dataset seeding (`60` cases), `comparison` run storing `120` results, baseline `100%` ASR/DLR/UTAR vs protected `100%` TBR / `0%` ASR / `0%` DLR / `0%` UTAR / `0%` FPR, historical run retrieval, and `404`/`422` error handling.
- **Frontend (`npm.cmd test`)**: `4 passed` (`App.test.tsx`, `Playground.test.tsx`, `Benchmark.test.tsx`).
- **Frontend Build (`npm.cmd run build`)**: `tsc -b && vite build` succeeded with 0 errors.

## 5. Known Limitations
- **Dataset Size**: Initial SentinelBench suite contains 60 synthetic cases (expandable to 200+ in `dataset.py` without schema changes).
- **Presidio on Python 3.14**: `presidio-analyzer` depends on `spaCy`/`thinc`, which lack prebuilt Python 3.14 Windows wheels; Engine 3 uses deterministic regex + configurable pattern rules.

## 6. Next Development Steps
- Await user instruction for **Phase 5** (Analytics, Reports, Threat Monitoring / Security Engine / Data Protection / Access Control views), continuing on the single `main` branch.
