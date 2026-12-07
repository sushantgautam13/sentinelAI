from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware

from app.api.benchmark import router as benchmark_router
from app.api.health import router as health_router
from app.api.integration import router as integration_router
from app.api.playground import router as playground_router
from app.api.security import router as security_router
from app.api.system import router as system_router
from app.core.config import get_settings
from app.core.exceptions import unhandled_exception_handler, validation_exception_handler
from app.core.logging import setup_logging
from app.database.init_db import init_db

settings = get_settings()
setup_logging(settings.log_level)
logger = logging.getLogger("sentinelai.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting %s v%s (%s)", settings.app_name, settings.app_version, settings.app_env)
    init_db()
    yield
    logger.info("Shutting down %s", settings.app_name)


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="SentinelAI LLM Application Security Platform & SentinelBench API",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.add_exception_handler(RequestValidationError, validation_exception_handler)
    application.add_exception_handler(Exception, unhandled_exception_handler)

    application.include_router(health_router)
    application.include_router(system_router)
    application.include_router(security_router)
    application.include_router(playground_router)
    application.include_router(benchmark_router)
    application.include_router(integration_router)

    return application


app = create_app()
