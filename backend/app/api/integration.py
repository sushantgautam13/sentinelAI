import re
from typing import List, Optional

from fastapi import APIRouter, Header, HTTPException, status

from app.core.auth import authenticate_application, generate_api_key
from app.database.session import SessionLocal
from app.models.entities import Application, ApplicationApiKey, SecurityPolicy
from app.schemas.integration import (
    ApplicationRegisterRequest,
    ApplicationRegisterResponse,
    ApplicationSummary,
    GatewayProtectedChatRequest,
)
from app.schemas.playground import PlaygroundChatRequest, PlaygroundChatResponse
from app.services.playground_service import PlaygroundService

router = APIRouter(prefix="/api/v1", tags=["Developer Integration"])

_gateway_service = PlaygroundService()


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "app"


@router.post(
    "/apps/register",
    response_model=ApplicationRegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_application(
    payload: ApplicationRegisterRequest,
) -> ApplicationRegisterResponse:
    slug = payload.slug or _slugify(payload.name)

    with SessionLocal() as db:
        existing = db.query(Application).filter(Application.slug == slug).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Application slug '{slug}' is already registered.",
            )

        app_row = Application(
            name=payload.name.strip(),
            slug=slug,
            description=payload.description,
            environment=payload.environment,
            is_active=True,
        )
        db.add(app_row)
        db.flush()

        policy = SecurityPolicy(
            application_id=app_row.id,
            name=f"{app_row.name} Default Policy",
            is_enabled=True,
            input_guard_enabled=True,
            context_guard_enabled=True,
            dlp_action="mask",
            output_guard_enabled=True,
            tool_rbac_enabled=True,
            risk_block_threshold=0.75,
            custom_rules={"allowed_tools": ["search_public_docs", "retrieve_kb_content"]},
        )
        db.add(policy)

        raw_key, key_prefix, key_hash = generate_api_key()
        api_key_row = ApplicationApiKey(
            application_id=app_row.id,
            name="primary-key",
            key_prefix=key_prefix,
            key_hash=key_hash,
            is_active=True,
        )
        db.add(api_key_row)
        db.commit()
        db.refresh(app_row)

        return ApplicationRegisterResponse(
            id=app_row.id,
            name=app_row.name,
            slug=app_row.slug,
            environment=app_row.environment,
            api_key=raw_key,
            key_prefix=key_prefix,
            created_at=app_row.created_at,
        )


@router.get("/apps", response_model=List[ApplicationSummary])
async def list_applications() -> List[ApplicationSummary]:
    with SessionLocal() as db:
        apps = db.query(Application).order_by(Application.created_at.desc()).all()
        return [
            ApplicationSummary(
                id=a.id,
                name=a.name,
                slug=a.slug,
                environment=a.environment,
                is_active=a.is_active,
                created_at=a.created_at,
            )
            for a in apps
        ]


@router.post("/gateway/chat", response_model=PlaygroundChatResponse)
async def protected_gateway_chat(
    payload: GatewayProtectedChatRequest,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> PlaygroundChatResponse:
    """Protected LLM gateway endpoint authenticated by per-application API key."""
    with SessionLocal() as db:
        app_row = authenticate_application(db, x_api_key=x_api_key, authorization=authorization)
        internal_req = PlaygroundChatRequest(
            application_id=app_row.id,
            user_id=payload.user_id,
            user_role=payload.user_role,
            user_message=payload.user_message,
            conversation_history=payload.conversation_history,
            external_context=payload.external_context,
            requested_tools=payload.requested_tools,
            model=payload.model,
            timeout_seconds=payload.timeout_seconds,
            use_semantic_classifier=payload.use_semantic_classifier,
        )
        return await _gateway_service.handle_chat(internal_req, db=db)
