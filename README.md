# SentinelAI

**Secure Every AI Interaction. Prove Every Defence.**

SentinelAI is an independent LLM Application Security Platform and automated red-team benchmarking system. It protects Large Language Model applications against prompt injection, jailbreaks, sensitive information disclosure, unauthorized tool execution, and indirect context injection, while providing measurable security evaluation via **SentinelBench**.

## Architecture

- `backend/` — FastAPI, Pydantic, SQLAlchemy (SQLite local / PostgreSQL-ready), structured logging, security engines, LLM abstraction, and SentinelBench.
- `frontend/` — React, TypeScript, Vite, Tailwind CSS, Recharts, Lucide icons.
- `docs/` — Technical architecture, developer integration guide ([docs/developer-integration.md](docs/developer-integration.md)), and API documentation.
- `PROJECT_STATUS.md` — Master checklist, status tracker, and handoff guide.

## Quick Start

### 1. Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend
```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

### 3. Tests
```powershell
# Backend
cd backend
pytest

# Frontend
cd frontend
npm.cmd test
```
