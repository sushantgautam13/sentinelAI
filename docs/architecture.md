# SentinelAI Architecture (Phase 1 Foundation)

## Overview

SentinelAI is structured as a decoupled monorepo:

- **Backend (`backend/`)**: FastAPI service with Pydantic v2 validation, SQLAlchemy ORM (SQLite for local development, PostgreSQL-compatible schema), structured JSON logging, and global exception handling.
- **Frontend (`frontend/`)**: React + TypeScript + Vite + Tailwind CSS cybersecurity SaaS dashboard communicating with the backend via a typed API service layer (`VITE_API_BASE_URL`).

## Multi-Tenant Database Schema

All security policies, events, and benchmark runs are scoped by `application_id` (`applications.id`), allowing multiple AI applications to share a single SentinelAI deployment without mixing data:

- `users`: Platform users and roles (`admin`, `developer`, `viewer`).
- `applications`: Registered LLM applications (`id`, `slug`, `environment`, `owner_id`).
- `security_policies`: Per-application security engine toggles and DLP settings.
- `security_events`: Structured audit log of decisions, risk scores, and latencies.
- `benchmark_test_cases`: SentinelBench red-team test cases.
- `benchmark_runs`: Aggregate metrics per benchmark execution.
- `benchmark_results`: Per-case outcomes comparing baseline vs. protected runs.

## Phase 1 Endpoints

- `GET /api/health` — Service & database connectivity check.
- `GET /api/v1/system/status` — Live database counts and security engine readiness.
- `GET /api/v1/system/config` — Non-sensitive configuration (never exposes API keys or DB credentials).
