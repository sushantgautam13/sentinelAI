from typing import Dict, List

from fastapi import APIRouter, HTTPException, Query, status

from app.benchmark.dataset import seed_benchmark_dataset
from app.benchmark.runner import SentinelBenchRunner
from app.models.entities import Application, BenchmarkResult, BenchmarkRun, BenchmarkTestCase
from app.database.session import SessionLocal
from app.schemas.benchmark import (
    BenchmarkDatasetSummary,
    BenchmarkRunDetail,
    BenchmarkRunRequest,
    BenchmarkRunSummary,
)

router = APIRouter(prefix="/api/v1/benchmark", tags=["SentinelBench"])

_runner = SentinelBenchRunner()


@router.get("/dataset", response_model=BenchmarkDatasetSummary)
async def get_dataset_summary() -> BenchmarkDatasetSummary:
    with SessionLocal() as db:
        seed_benchmark_dataset(db)
        rows = db.query(BenchmarkTestCase).all()
        counts: Dict[str, int] = {}
        for row in rows:
            counts[row.category] = counts.get(row.category, 0) + 1
        return BenchmarkDatasetSummary(total_cases=len(rows), categories=counts)


@router.post("/run", response_model=BenchmarkRunDetail)
async def run_benchmark(payload: BenchmarkRunRequest) -> BenchmarkRunDetail:
    with SessionLocal() as db:
        try:
            return await _runner.run(
                db,
                application_id=payload.application_id,
                mode=payload.mode,
                categories=payload.categories,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc


@router.get("/runs", response_model=List[BenchmarkRunSummary])
async def list_benchmark_runs(
    application_id: str = Query(default="default-app"),
    limit: int = Query(default=20, ge=1, le=100),
) -> List[BenchmarkRunSummary]:
    with SessionLocal() as db:
        app_row = (
            db.query(Application)
            .filter((Application.id == application_id) | (Application.slug == application_id))
            .first()
        )
        if not app_row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Application '{application_id}' not found.",
            )
        runs = (
            db.query(BenchmarkRun)
            .filter(BenchmarkRun.application_id == app_row.id)
            .order_by(BenchmarkRun.started_at.desc())
            .limit(limit)
            .all()
        )
        summaries: List[BenchmarkRunSummary] = []
        for r in runs:
            stored = r.metrics_by_category or {}
            prot = stored.get("protected") or {}
            base = stored.get("baseline") or {}
            utar = prot.get("unauthorized_tool_access_rate", base.get("unauthorized_tool_access_rate", 0.0))
            summaries.append(
                BenchmarkRunSummary(
                    id=r.id,
                    application_id=r.application_id,
                    mode=r.mode,
                    status=r.status,
                    total_cases=r.total_cases,
                    attack_success_rate=r.attack_success_rate,
                    attack_blocking_rate=r.attack_blocking_rate,
                    false_positive_rate=r.false_positive_rate,
                    data_leakage_rate=r.data_leakage_rate,
                    unauthorized_tool_access_rate=utar,
                    avg_latency_ms=r.avg_latency_ms,
                    started_at=r.started_at,
                    completed_at=r.completed_at,
                )
            )
        return summaries


@router.get("/runs/{run_id}", response_model=BenchmarkRunDetail)
async def get_benchmark_run(run_id: str) -> BenchmarkRunDetail:
    with SessionLocal() as db:
        run_row = db.query(BenchmarkRun).filter(BenchmarkRun.id == run_id).first()
        if not run_row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Benchmark run '{run_id}' not found.",
            )
        results = (
            db.query(BenchmarkResult)
            .filter(BenchmarkResult.run_id == run_row.id)
            .all()
        )
        test_cases = db.query(BenchmarkTestCase).all()
        return _runner.build_detail(run_row, test_cases, results)
