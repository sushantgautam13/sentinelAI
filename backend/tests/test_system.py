import json
import httpx
import pytest

from app.database.init_db import init_db
from app.database.session import SessionLocal
from app.main import app
from app.models.entities import (
    Application,
    BenchmarkResult,
    BenchmarkRun,
    BenchmarkTestCase,
    SecurityEvent,
    SecurityPolicy,
    User,
)

init_db()


@pytest.mark.anyio
async def test_health_endpoint():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "SentinelAI"
    assert data["database"] == "connected"
    assert "timestamp" in data


@pytest.mark.anyio
async def test_system_status_endpoint():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/v1/system/status")
    assert response.status_code == 200
    data = response.json()
    assert data["database_connected"] is True
    assert data["applications_count"] >= 1
    assert data["policies_count"] >= 1
    assert len(data["engines"]) == 5


@pytest.mark.anyio
async def test_system_config_never_exposes_secrets(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "super-secret-gemini-key-12345")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/v1/system/config")
    assert response.status_code == 200
    raw_body = json.dumps(response.json())
    assert "super-secret-gemini-key-12345" not in raw_body
    assert "gemini_api_key" not in raw_body
    assert "database_url" not in raw_body
    data = response.json()
    assert data["app_name"] == "SentinelAI"
    assert data["llm_provider"] == "google-gemini"


def test_database_multi_tenant_models():
    db = SessionLocal()
    try:
        app_row = db.query(Application).filter(Application.slug == "default-app").first()
        assert app_row is not None
        user_row = db.query(User).filter(User.email == "admin@sentinelai.local").first()
        assert user_row is not None
        policy_row = db.query(SecurityPolicy).filter(SecurityPolicy.application_id == app_row.id).first()
        assert policy_row is not None
        assert policy_row.dlp_action == "mask"
    finally:
        db.close()
