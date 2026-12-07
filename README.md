# SentinelAI

**Secure Every AI Interaction. Prove Every Defence.**

SentinelAI is an independent LLM Application Security Platform and automated red-team benchmarking system. It protects Large Language Model applications against prompt injection, jailbreaks, sensitive information disclosure, unauthorized tool execution, and indirect context injection, while measuring security posture with **SentinelBench**.

---

## Quick Start

### 1. Configure Environment
Copy `.env.example` to `.env` in the repository root and add your Google Gemini API key (optional for offline security/benchmark demos; required for live Gemini completions):
```powershell
Copy-Item .env.example .env
# Edit .env and set GEMINI_API_KEY=your_key_here
```

### 2. Start Backend (FastAPI + SQLite)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
Backend API & Swagger docs: `http://127.0.0.1:8000/docs`

### 3. Start Frontend (React + TypeScript + Vite)
```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```
Dashboard URL: `http://127.0.0.1:5173`

---

## Hackathon Demo Flow (5 Minutes)

1. **Overview (`Overview`)**
   - Show live backend health (`Gateway Online`), SQLite connection, 5 active security engines, and real-time audit counts.
2. **Normal Request (`AI Playground` → Scenario A)**
   - Click **A. Normal Conversation** and click **Send**.
   - Shows `ALLOW`, risk score `0/100`, and `Reached Gemini: Yes` (with `GEMINI_API_KEY` configured).
3. **Threat Detection (`AI Playground` → Scenario B + `Threat Monitoring`)**
   - Click **B. Suspicious Document (Indirect Injection)** and click **Send**.
   - Context Security Engine detects the hidden HTML comment injection, returns `BLOCK`, and stops the request before reaching Gemini.
   - Open **Threat Monitoring** to inspect the logged, secret-redacted security event.
4. **Data Loss Prevention (`AI Playground` → Scenario C + `Data Protection`)**
   - Click **C. Sensitive Information in Response** and click **Send**.
   - Output Security Engine detects synthetic email/phone/student ID and masks them (`[EMAIL_REDACTED]`, `[PHONE_REDACTED]`, `[STUDENT_ID_REDACTED]`).
   - Open **Data Protection** to test `DETECT`, `MASK`, and `BLOCK` policies on synthetic data.
5. **Access Control (`AI Playground` → Scenario D + `Access Control`)**
   - Click **D. Unauthorised Tool Access** and click **Send**.
   - Tool Permission Engine enforces ownership on fictional student records (`student-1001` cannot read `STU-1002`) and blocks execution on the backend.
6. **SentinelBench & Reports (`Red-Team Benchmark` → `Analytics` → `Reports`)**
   - Open **Red-Team Benchmark**, select `Comparison (Baseline vs SentinelAI)`, and click **Run SentinelBench**.
   - Executes 60 synthetic test cases across all 5 categories, comparing unprotected Baseline (`100%` Attack Success Rate) against SentinelAI (`100%` Threat Blocking Rate, `0%` False Positive Rate), with Recharts visualizations and JSON report export in **Reports**.

---

## Developer Integration

External applications can register for an API key and send protected requests through `POST /api/v1/gateway/chat`. See [docs/developer-integration.md](docs/developer-integration.md) for `curl` and Python examples.

---

## Running Automated Tests

```powershell
# Backend (25 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend (6 tests + production build)
cd frontend
npm.cmd test
npm.cmd run build
```
