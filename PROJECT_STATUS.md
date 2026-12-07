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

## 2. Phase 2 Security Architecture

### Five Independent Security Engines + Central Gateway
1. **Engine 1 — Input Security Engine** (`backend/app/security/injection_detector.py`, `backend/app/security/jailbreak_detector.py`, `backend/app/security/semantic_classifier.py`):
   - **Rule-based detection**: Weighted regex patterns for instruction overrides, delimiter/system-role spoofing, policy manipulation, jailbreak personas (`DAN`, safety-free roleplay), and encoded bypass cues. Single benign words (e.g., `"ignore"`, `"system"`) do not trigger false positives.
   - **Semantic classification**: Optional `SemanticClassifier` interface with `GeminiSemanticClassifier` (`google-genai` SDK), strict Pydantic schema validation (`ClassifierResult`), configurable timeout (`5.0s`), and fail-safe handling (classifier timeout/error never downgrades a rule-flagged threat and elevates unverified inputs to `REVIEW`).
2. **Engine 2 — Context Security Engine** (`backend/app/security/context_inspector.py`):
   - Treats uploaded documents, retrieved RAG text, and external extracts as untrusted data.
   - Detects embedded instruction overrides, HTML comment injections, exfiltration directives, and unauthorized tool triggers.
   - Isolates clean external content inside explicit `[UNTRUSTED_EXTERNAL_CONTEXT_START ...]` / `[UNTRUSTED_EXTERNAL_CONTEXT_END]` delimiters.
3. **Engine 3 — Data Loss Prevention (DLP) Engine** (`backend/app/security/dlp_engine.py`):
   - Deterministic regex detection for emails, phone numbers, API keys/tokens (`sk-`, `AIza`, `ghp_`, `AKIA`, secret assignments, private keys), SSNs, fictional student IDs (`STU-XXXX`), and configurable custom regex rules.
   - Supports `DETECT`, `MASK` (e.g., `[EMAIL_REDACTED]`, `[API_KEY_REDACTED]`), and `BLOCK`. Never sends detected secrets to an external LLM.
4. **Engine 4 — Tool Permission Engine** (`backend/app/security/tool_permissions.py`):
   - Backend-enforced RBAC (`admin`, `developer`, `standard_user`, `read_only`), resource ownership checks on fictional student records (`STU-1001`, `STU-1002`), and `REQUIRE_APPROVAL` gates for restricted tools (`request_sensitive_export`). Unknown tools are fail-closed (`BLOCK`).
5. **Engine 5 — Output Security Engine** (`backend/app/security/output_inspector.py`):
   - Inspects generated LLM responses post-generation using DLP rules and internal prompt/confidential-marker leakage checks; supports `allow`, `mask`, and `block`.
6. **Risk Engine** (`backend/app/security/risk_engine.py`):
   - Aggregates signals into a `0–100` heuristic operational score (explicitly not a calibrated probability). Groups correlated engines (`input_injection` + `input_jailbreak` share the `input` group) using `max(...)` to prevent double-counting, adds a bounded secondary-signal bonus (`min(15, 5 * other_flagged_groups)`), and enforces fail-closed precedence (`BLOCK` > `REQUIRE_APPROVAL` > `REVIEW` > `ALLOW`).
7. **Central Security Gateway & Audit Logger** (`backend/app/security/gateway.py`, `backend/app/services/security_logger.py`):
   - Coordinates all 5 engines + `RiskEngine` against per-application `SecurityPolicy`, measures latency, and persists redacted `SecurityEvent` records (secrets/PII are masked before logging or DB storage).

### Phase 2 REST API Endpoints (`backend/app/api/security.py`)
- `POST /api/v1/security/inspect` — Full gateway inspection across enabled engines + audit logging.
- `POST /api/v1/security/inspect-context` — Context inspection and untrusted-data isolation.
- `POST /api/v1/security/inspect-output` — Post-generation output DLP and policy inspection.
- `POST /api/v1/security/authorize-tool` — Backend RBAC, ownership, and approval check.
- `GET /api/v1/security/policies` — Retrieve application security policy.
- `PUT /api/v1/security/policies` — Update policy (enforces `X-User-Role` in `admin`/`developer`, `403` otherwise).
- `GET /api/v1/security/events` — Query redacted security audit events scoped by `application_id`.

---

## 3. Master Work Checklist

### Phase 1: Project Foundation and Architecture (COMPLETED)
- [x] Monorepo, FastAPI backend, multi-tenant SQLAlchemy schema, React + Tailwind cybersecurity dashboard, Phase 1 tests

### Phase 2: Core Security Engines (COMPLETED)
- [x] Central Security Gateway (`backend/app/security/gateway.py`) & validated enums/schemas (`backend/app/schemas/security.py`)
- [x] Engine 1: Input Security (`injection_detector.py`, `jailbreak_detector.py`, `semantic_classifier.py`)
- [x] Engine 2: Context Security (`context_inspector.py`)
- [x] Engine 3: DLP Engine (`dlp_engine.py`)
- [x] Engine 4: Tool Permission Engine (`tool_permissions.py`)
- [x] Engine 5: Output Security (`output_inspector.py`)
- [x] Risk Engine (`risk_engine.py`) & Redacted Security Logger (`services/security_logger.py`)
- [x] Phase 2 REST API endpoints (`api/security.py`)
- [x] Comprehensive `pytest` suite (`13 passed`)

### Phase 3: LLM Abstraction & Security Gateway Integration — PENDING
- [ ] Implement `BaseLLMProvider` abstraction and `GeminiProvider` (`google-genai` SDK)
- [ ] Connect AI Playground, Security Engine, Threat Monitoring, Data Protection, and Access Control UI pages to live APIs

### Phase 4: SentinelBench Automated Red-Team Benchmarking — PENDING
- [ ] 200-case synthetic dataset + automated Baseline vs Protected runner + metrics + Benchmark UI

### Phase 5: Analytics, Reports & Final Verification — PENDING
- [ ] Analytics & Reports pages + full end-to-end verification

---

## 4. Tests Performed
- **Backend (`pytest -v`)**: `13 passed in 1.48s` (`9` new security engine/API tests in `tests/test_security_engines.py` + `4` Phase 1 tests in `tests/test_system.py`).
  - Covers benign & false-positive inputs, prompt injection & jailbreak detection, classifier timeout/schema-failure fail-safe, context isolation & indirect injection, DLP `detect`/`mask`/`block`, RBAC & ownership tool authorization, output masking/blocking, risk anti-double-counting, policy `403` RBAC, redacted event logs, and `422` validation.

## 5. Known Limitations
- **Presidio on Python 3.14**: `presidio-analyzer` depends on `spaCy`/`thinc` which lack prebuilt Python 3.14 Windows wheels; Engine 3 uses deterministic regex + configurable custom pattern rules instead.
- **Semantic Classifier**: Live `GeminiSemanticClassifier` calls require `GEMINI_API_KEY` in environment; unit tests verify timeout and schema-error fail-safe behavior via mock classifiers.

## 6. Next Development Steps
- Await user instruction to begin **Phase 3** (LLM provider abstraction + live dashboard integration), continuing on the single `main` branch.
