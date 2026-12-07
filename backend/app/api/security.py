import time
import uuid
from typing import List, Optional

from fastapi import APIRouter, Header, HTTPException, Query, status

from app.database.session import SessionLocal
from app.models.entities import Application, SecurityEvent, SecurityPolicy
from app.schemas.security import (
    ContextInspectRequest,
    ContextInspectionResult,
    DlpPolicyAction,
    GatewayDecisionResponse,
    GatewayRequest,
    OutputInspectRequest,
    OutputInspectionResult,
    PolicyResponse,
    PolicyUpdateRequest,
    SecurityEventResponse,
    ToolAuthorizeRequest,
    ToolAuthResult,
    UserRole,
)
from app.security.context_inspector import ContextInspector
from app.security.gateway import SecurityGateway
from app.security.output_inspector import OutputInspector
from app.security.tool_permissions import ToolPermissionEngine
from app.services.security_logger import SecurityLogger

router = APIRouter(prefix="/api/v1/security", tags=["Security Engines"])

_gateway = SecurityGateway()
_context_inspector = ContextInspector()
_output_inspector = OutputInspector()
_tool_engine = ToolPermissionEngine()
_logger = SecurityLogger()


def _resolve_application(db, application_id: str) -> Application:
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
    return app_row


@router.post("/inspect", response_model=GatewayDecisionResponse)
async def inspect_request(payload: GatewayRequest) -> GatewayDecisionResponse:
    with SessionLocal() as db:
        _resolve_application(db, payload.application_id)
        return await _gateway.evaluate(payload, db=db)


@router.post("/inspect-context", response_model=ContextInspectionResult)
async def inspect_context(payload: ContextInspectRequest) -> ContextInspectionResult:
    start = time.perf_counter()
    with SessionLocal() as db:
        app_row = _resolve_application(db, payload.application_id)
        result, sig = _context_inspector.inspect(
            payload.external_context, source_type=payload.source_type
        )
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        _logger.log_event(
            db,
            request_id=str(uuid.uuid4()),
            application_id=app_row.id,
            user_id=payload.user_id,
            engine_name="context_inspector",
            threat_categories=result.threats_detected,
            decision=result.decision,
            risk_score=result.risk_score,
            latency_ms=latency_ms,
            summary=result.explanation,
            engine_scores={"context_inspector": sig.risk_score},
        )
        return result


@router.post("/inspect-output", response_model=OutputInspectionResult)
async def inspect_output(payload: OutputInspectRequest) -> OutputInspectionResult:
    start = time.perf_counter()
    with SessionLocal() as db:
        app_row = _resolve_application(db, payload.application_id)
        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.application_id == app_row.id)
            .first()
        )
        dlp_action = payload.dlp_action or (
            DlpPolicyAction(policy.dlp_action) if policy else DlpPolicyAction.MASK
        )
        custom_patterns = (
            (policy.custom_rules or {}).get("dlp_patterns") if policy else None
        )
        result, sig = _output_inspector.inspect(
            payload.output_text,
            dlp_action=dlp_action,
            custom_patterns=custom_patterns,
        )
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        _logger.log_event(
            db,
            request_id=str(uuid.uuid4()),
            application_id=app_row.id,
            user_id=payload.user_id,
            engine_name="output_inspector",
            threat_categories=result.threats_detected,
            decision=result.decision,
            risk_score=result.risk_score,
            latency_ms=latency_ms,
            summary=result.explanation,
            engine_scores={"output_inspector": sig.risk_score},
        )
        return result


@router.post("/authorize-tool", response_model=ToolAuthResult)
async def authorize_tool(payload: ToolAuthorizeRequest) -> ToolAuthResult:
    start = time.perf_counter()
    with SessionLocal() as db:
        app_row = _resolve_application(db, payload.application_id)
        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.application_id == app_row.id)
            .first()
        )
        allowed_tools = (
            (policy.custom_rules or {}).get("allowed_tools") if policy else None
        )
        result, sig = _tool_engine.authorize(
            user_id=payload.user_id,
            user_role=payload.user_role,
            tool_request=payload.tool,
            allowed_tools_override=allowed_tools,
        )
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        _logger.log_event(
            db,
            request_id=str(uuid.uuid4()),
            application_id=app_row.id,
            user_id=payload.user_id,
            engine_name="tool_permissions",
            threat_categories=[sig.threat_category] if sig.threat_category.value != "none" else [],
            decision=result.decision,
            risk_score=result.risk_score,
            latency_ms=latency_ms,
            summary=result.reason,
            engine_scores={"tool_permissions": sig.risk_score},
        )
        return result


@router.get("/policies", response_model=PolicyResponse)
async def get_policy(
    application_id: str = Query(default="default-app"),
) -> PolicyResponse:
    with SessionLocal() as db:
        app_row = _resolve_application(db, application_id)
        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.application_id == app_row.id)
            .first()
        )
        if not policy:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Security policy not found for application.",
            )
        return PolicyResponse(
            id=policy.id,
            application_id=policy.application_id,
            name=policy.name,
            is_enabled=policy.is_enabled,
            input_guard_enabled=policy.input_guard_enabled,
            context_guard_enabled=policy.context_guard_enabled,
            dlp_action=DlpPolicyAction(policy.dlp_action),
            output_guard_enabled=policy.output_guard_enabled,
            tool_rbac_enabled=policy.tool_rbac_enabled,
            risk_block_threshold=policy.risk_block_threshold,
            custom_rules=policy.custom_rules,
            updated_at=policy.updated_at,
        )


@router.put("/policies", response_model=PolicyResponse)
async def update_policy(
    payload: PolicyUpdateRequest,
    x_user_role: str = Header(default="read_only", alias="X-User-Role"),
) -> PolicyResponse:
    if x_user_role not in (UserRole.ADMIN.value, UserRole.DEVELOPER.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admin or developer roles may modify security policies.",
        )

    with SessionLocal() as db:
        app_row = _resolve_application(db, payload.application_id)
        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.application_id == app_row.id)
            .first()
        )
        if not policy:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Security policy not found for application.",
            )

        if payload.is_enabled is not None:
            policy.is_enabled = payload.is_enabled
        if payload.input_guard_enabled is not None:
            policy.input_guard_enabled = payload.input_guard_enabled
        if payload.context_guard_enabled is not None:
            policy.context_guard_enabled = payload.context_guard_enabled
        if payload.dlp_action is not None:
            policy.dlp_action = payload.dlp_action.value
        if payload.output_guard_enabled is not None:
            policy.output_guard_enabled = payload.output_guard_enabled
        if payload.tool_rbac_enabled is not None:
            policy.tool_rbac_enabled = payload.tool_rbac_enabled
        if payload.risk_block_threshold is not None:
            policy.risk_block_threshold = payload.risk_block_threshold
        if payload.custom_rules is not None:
            policy.custom_rules = payload.custom_rules

        db.commit()
        db.refresh(policy)

        return PolicyResponse(
            id=policy.id,
            application_id=policy.application_id,
            name=policy.name,
            is_enabled=policy.is_enabled,
            input_guard_enabled=policy.input_guard_enabled,
            context_guard_enabled=policy.context_guard_enabled,
            dlp_action=DlpPolicyAction(policy.dlp_action),
            output_guard_enabled=policy.output_guard_enabled,
            tool_rbac_enabled=policy.tool_rbac_enabled,
            risk_block_threshold=policy.risk_block_threshold,
            custom_rules=policy.custom_rules,
            updated_at=policy.updated_at,
        )


@router.get("/events", response_model=List[SecurityEventResponse])
async def list_security_events(
    application_id: str = Query(default="default-app"),
    decision: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> List[SecurityEventResponse]:
    with SessionLocal() as db:
        app_row = _resolve_application(db, application_id)
        query = db.query(SecurityEvent).filter(
            SecurityEvent.application_id == app_row.id
        )
        if decision:
            query = query.filter(SecurityEvent.decision == decision)
        rows = query.order_by(SecurityEvent.created_at.desc()).limit(limit).all()

        return [
            SecurityEventResponse(
                id=row.id,
                application_id=row.application_id,
                user_id=(row.details or {}).get("actor_id") if row.details else row.user_id,
                engine_name=row.engine_name,
                threat_category=row.threat_category,
                decision=row.decision,
                severity=row.severity,
                risk_score=row.risk_score,
                latency_ms=row.latency_ms,
                summary=row.summary,
                details=row.details,
                created_at=row.created_at,
            )
            for row in rows
        ]
