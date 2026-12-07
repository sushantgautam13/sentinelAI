from datetime import datetime, timezone
from fastapi import APIRouter

from app.core.config import get_settings
from app.database.session import SessionLocal, check_database_connection, engine
from app.models.entities import Application, BenchmarkRun, SecurityEvent, SecurityPolicy
from app.schemas.system import EngineModuleStatus, SystemConfigResponse, SystemStatusResponse

router = APIRouter(prefix="/api/v1/system", tags=["System"])


@router.get("/status", response_model=SystemStatusResponse)
async def get_system_status() -> SystemStatusResponse:
    settings = get_settings()
    db_ok = check_database_connection()

    with SessionLocal() as db:
        apps_count = db.query(Application).count() if db_ok else 0
        policies_count = db.query(SecurityPolicy).count() if db_ok else 0
        events_count = db.query(SecurityEvent).count() if db_ok else 0
        runs_count = db.query(BenchmarkRun).count() if db_ok else 0

    engines = [
        EngineModuleStatus(name="Input Security Engine", status="initialized", phase_ready=False),
        EngineModuleStatus(name="Context Security Engine", status="initialized", phase_ready=False),
        EngineModuleStatus(name="Data Loss Prevention Engine", status="initialized", phase_ready=False),
        EngineModuleStatus(name="Tool Permission Engine", status="initialized", phase_ready=False),
        EngineModuleStatus(name="Output Security Engine", status="initialized", phase_ready=False),
    ]

    return SystemStatusResponse(
        service=settings.app_name,
        environment=settings.app_env,
        version=settings.app_version,
        database_connected=db_ok,
        database_dialect=engine.dialect.name,
        applications_count=apps_count,
        policies_count=policies_count,
        events_count=events_count,
        benchmark_runs_count=runs_count,
        llm_configured=settings.llm_configured,
        engines=engines,
        timestamp=datetime.now(timezone.utc),
    )


@router.get("/config", response_model=SystemConfigResponse)
async def get_system_config() -> SystemConfigResponse:
    """Return non-sensitive system configuration. Never exposes API keys or DB credentials."""
    settings = get_settings()
    return SystemConfigResponse(
        app_name=settings.app_name,
        app_env=settings.app_env,
        app_version=settings.app_version,
        debug=settings.debug,
        database_dialect=engine.dialect.name,
        llm_provider="google-gemini",
        llm_model=settings.gemini_model,
        llm_configured=settings.llm_configured,
        default_dlp_action=settings.default_dlp_action,
        log_level=settings.log_level,
        cors_origins=settings.cors_origins_list,
        security_modules={
            "input_engine": "pending_phase_2",
            "context_engine": "pending_phase_2",
            "dlp_engine": "pending_phase_2",
            "tool_engine": "pending_phase_2",
            "output_engine": "pending_phase_2",
        },
    )
