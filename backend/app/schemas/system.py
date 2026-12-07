from datetime import datetime
from typing import Dict, List
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    database: str
    timestamp: datetime


class EngineModuleStatus(BaseModel):
    name: str
    status: str
    phase_ready: bool


class SystemStatusResponse(BaseModel):
    service: str
    environment: str
    version: str
    database_connected: bool
    database_dialect: str
    applications_count: int
    policies_count: int
    events_count: int
    benchmark_runs_count: int
    llm_configured: bool
    engines: List[EngineModuleStatus]
    timestamp: datetime


class SystemConfigResponse(BaseModel):
    app_name: str
    app_env: str
    app_version: str
    debug: bool
    database_dialect: str
    llm_provider: str
    llm_model: str
    llm_configured: bool
    llm_timeout_seconds: float
    default_dlp_action: str
    log_level: str
    cors_origins: List[str]
    security_modules: Dict[str, str]
