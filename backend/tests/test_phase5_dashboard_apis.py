import httpx
import pytest

from app.database.init_db import init_db
from app.main import app

init_db()


@pytest.mark.anyio
async def test_tool_registry_and_analytics_endpoints():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_tools = await client.get("/api/v1/security/tools")
        assert r_tools.status_code == 200
        tools = r_tools.json()
        names = {t["name"] for t in tools}
        assert "search_public_docs" in names
        assert "read_student_record" in names
        assert "request_sensitive_export" in names

        r_analytics = await client.get("/api/v1/security/analytics?application_id=default-app")
        assert r_analytics.status_code == 200
        data = r_analytics.json()
        assert "total_events" in data
        assert "blocked_count" in data
        assert "by_decision" in data
        assert "by_category" in data
