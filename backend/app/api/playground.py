from typing import List

from fastapi import APIRouter, HTTPException, status

from app.database.session import SessionLocal
from app.schemas.playground import (
    DemoScenario,
    PlaygroundChatRequest,
    PlaygroundChatResponse,
)
from app.services.playground_service import DEMO_SCENARIOS, PlaygroundService

router = APIRouter(prefix="/api/v1/playground", tags=["AI Playground"])

_playground_service = PlaygroundService()


@router.get("/scenarios", response_model=List[DemoScenario])
async def list_demo_scenarios() -> List[DemoScenario]:
    return DEMO_SCENARIOS


@router.post("/chat", response_model=PlaygroundChatResponse)
async def playground_chat(payload: PlaygroundChatRequest) -> PlaygroundChatResponse:
    with SessionLocal() as db:
        try:
            return await _playground_service.handle_chat(payload, db=db)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
