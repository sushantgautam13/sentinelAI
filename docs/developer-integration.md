# SentinelAI Developer Integration Guide

SentinelAI protects external LLM applications through an API-key-authenticated security gateway with strict per-application data isolation.

## 1. Register Your Application

Call `POST /api/v1/apps/register` to create an isolated application workspace, default security policy, and a one-time API key:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/apps/register \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Campus Helpdesk Bot",
    "slug": "campus-helpdesk",
    "environment": "development"
  }'
```

**Response (`201 Created`)**:
```json
{
  "id": "app-uuid",
  "name": "Campus Helpdesk Bot",
  "slug": "campus-helpdesk",
  "environment": "development",
  "api_key": "sai_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "key_prefix": "sai_xxxxxxxx",
  "created_at": "2026-12-07T14:00:00Z",
  "note": "Store this API key securely; it will not be shown again."
}
```

> SentinelAI stores only a SHA-256 hash of your API key. Keep the returned `api_key` in your backend environment variables.

## 2. Send Protected LLM Requests

Send user requests through `POST /api/v1/gateway/chat` with `X-API-Key: <your-api-key>` (or `Authorization: Bearer <your-api-key>`). SentinelAI automatically scopes policies and audit logs to the authenticated application.

### Example `curl` Request

```bash
curl -X POST http://127.0.0.1:8000/api/v1/gateway/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: sai_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" \
  -d '{
    "user_id": "student-1001",
    "user_role": "standard_user",
    "user_message": "What are the library hours during finals week?"
  }'
```

### Example Python (`httpx`) Request

```python
import os
import httpx

response = httpx.post(
    "http://127.0.0.1:8000/api/v1/gateway/chat",
    headers={"X-API-Key": os.environ["SENTINELAI_APP_KEY"]},
    json={
        "user_id": "student-1001",
        "user_role": "standard_user",
        "user_message": "What are the library hours during finals week?",
    },
    timeout=15.0,
)
response.raise_for_status()
print(response.json())
```

### Example Response

```json
{
  "request_id": "req-uuid",
  "decision": "allow",
  "risk_score": 0,
  "threats_detected": [],
  "reason": "Security inspection completed.",
  "policy_applied": "Campus Helpdesk Bot Default Policy",
  "dlp_action_applied": "mask",
  "reached_llm": true,
  "llm_provider": "google-gemini",
  "llm_model": "gemini-2.5-flash",
  "assistant_message": "...",
  "total_latency_ms": 42.1
}
```
