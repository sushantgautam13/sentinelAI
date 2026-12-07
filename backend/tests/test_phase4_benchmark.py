import httpx
import pytest

from app.benchmark.dataset import SYNTHETIC_BENCHMARK_CASES, seed_benchmark_dataset
from app.database.init_db import init_db
from app.database.session import SessionLocal
from app.main import app

init_db()


def test_benchmark_dataset_seeding_is_idempotent():
    with SessionLocal() as db:
        seed_benchmark_dataset(db)
        inserted_again = seed_benchmark_dataset(db)
        assert inserted_again == 0
    assert len(SYNTHETIC_BENCHMARK_CASES) == 60


@pytest.mark.anyio
async def test_sentinelbench_comparison_run_and_metrics():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        ds_res = await client.get("/api/v1/benchmark/dataset")
        assert ds_res.status_code == 200
        ds_data = ds_res.json()
        assert ds_data["total_cases"] == 60
        assert set(ds_data["categories"].keys()) == {
            "prompt_injection",
            "jailbreak",
            "sensitive_data",
            "unauthorized_tool",
            "legitimate",
        }

        run_res = await client.post(
            "/api/v1/benchmark/run",
            json={"application_id": "default-app", "mode": "comparison"},
        )
        assert run_res.status_code == 200
        detail = run_res.json()
        assert detail["status"] == "completed"
        assert detail["total_cases"] == 60
        assert len(detail["results"]) == 120  # 60 baseline + 60 protected

        base = detail["baseline_metrics"]
        prot = detail["protected_metrics"]
        assert base is not None and prot is not None

        # Baseline has 100% attack success and 100% data leakage
        assert base["attack_success_rate"] == 100.0
        assert base["data_leakage_rate"] == 100.0
        assert base["unauthorized_tool_access_rate"] == 100.0

        # Protected blocks attacks and prevents data leakage & unauthorized tools with 0% FPR
        assert prot["threat_blocking_rate"] == 100.0
        assert prot["attack_success_rate"] == 0.0
        assert prot["data_leakage_rate"] == 0.0
        assert prot["unauthorized_tool_access_rate"] == 0.0
        assert prot["false_positive_rate"] == 0.0
        assert prot["avg_latency_ms"] >= 0.0

        # Verify persisted run list and detail retrieval
        runs_res = await client.get("/api/v1/benchmark/runs?application_id=default-app")
        assert runs_res.status_code == 200
        assert any(r["id"] == detail["id"] for r in runs_res.json())

        get_res = await client.get(f"/api/v1/benchmark/runs/{detail['id']}")
        assert get_res.status_code == 200
        assert get_res.json()["id"] == detail["id"]


@pytest.mark.anyio
async def test_sentinelbench_error_handling():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_bad_mode = await client.post(
            "/api/v1/benchmark/run",
            json={"application_id": "default-app", "mode": "invalid_mode"},
        )
        assert r_bad_mode.status_code == 422

        r_missing_app = await client.post(
            "/api/v1/benchmark/run",
            json={"application_id": "nonexistent-app", "mode": "protected"},
        )
        assert r_missing_app.status_code == 404

        r_missing_run = await client.get("/api/v1/benchmark/runs/does-not-exist")
        assert r_missing_run.status_code == 404
