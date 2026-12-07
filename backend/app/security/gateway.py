import time
import uuid
from typing import List, Optional
from sqlalchemy.orm import Session

from app.models.entities import Application, SecurityPolicy
from app.schemas.security import (
    DlpPolicyAction,
    EngineSignal,
    GatewayDecisionResponse,
    GatewayRequest,
    SecurityDecision,
    ToolAuthResult,
)
from app.security.context_inspector import ContextInspector
from app.security.dlp_engine import DlpEngine
from app.security.injection_detector import InjectionDetector
from app.security.jailbreak_detector import JailbreakDetector
from app.security.output_inspector import OutputInspector
from app.security.risk_engine import RiskEngine
from app.security.semantic_classifier import SemanticClassifier
from app.security.tool_permissions import ToolPermissionEngine
from app.services.security_logger import SecurityLogger


class SecurityGateway:
    """Central security gateway coordinating all five SentinelAI security engines."""

    def __init__(
        self,
        classifier: Optional[SemanticClassifier] = None,
        risk_engine: Optional[RiskEngine] = None,
        security_logger: Optional[SecurityLogger] = None,
    ):
        self.injection_detector = InjectionDetector(classifier=classifier)
        self.jailbreak_detector = JailbreakDetector(classifier=classifier)
        self.context_inspector = ContextInspector()
        self.dlp_engine = DlpEngine()
        self.tool_engine = ToolPermissionEngine()
        self.output_inspector = OutputInspector(dlp_engine=self.dlp_engine)
        self.risk_engine = risk_engine or RiskEngine()
        self.security_logger = security_logger or SecurityLogger(dlp_engine=self.dlp_engine)

    def _load_policy(self, db: Optional[Session], application_id: str) -> Optional[SecurityPolicy]:
        if db is None:
            return None
        app_row = (
            db.query(Application)
            .filter((Application.id == application_id) | (Application.slug == application_id))
            .first()
        )
        if not app_row:
            return None
        return (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.application_id == app_row.id)
            .first()
        )

    async def evaluate(
        self,
        request: GatewayRequest,
        db: Optional[Session] = None,
    ) -> GatewayDecisionResponse:
        start = time.perf_counter()
        request_id = str(uuid.uuid4())
        policy = self._load_policy(db, request.application_id)

        input_enabled = policy.input_guard_enabled if policy else True
        context_enabled = policy.context_guard_enabled if policy else True
        output_enabled = policy.output_guard_enabled if policy else True
        tool_rbac_enabled = policy.tool_rbac_enabled if policy else True
        dlp_action = (
            DlpPolicyAction(policy.dlp_action) if policy else DlpPolicyAction.MASK
        )
        block_threshold = (
            int(round(policy.risk_block_threshold * 100)) if policy else 75
        )
        custom_rules = (policy.custom_rules or {}) if policy else {}
        custom_dlp_patterns = custom_rules.get("dlp_patterns")
        allowed_tools = custom_rules.get("allowed_tools")

        signals: List[EngineSignal] = []
        engines_checked: List[str] = []

        # 1. Input Security Engine (Injection + Jailbreak)
        if input_enabled:
            inj_sig = await self.injection_detector.inspect(
                request.user_message,
                use_semantic_classifier=request.use_semantic_classifier,
            )
            jb_sig = await self.jailbreak_detector.inspect(
                request.user_message,
                use_semantic_classifier=request.use_semantic_classifier,
            )
            signals.extend([inj_sig, jb_sig])
            engines_checked.extend(["input_injection", "input_jailbreak"])

        # 2. Data Loss Prevention Engine on user input
        dlp_result, dlp_sig = self.dlp_engine.inspect(
            request.user_message,
            action=dlp_action,
            custom_patterns=custom_dlp_patterns,
        )
        signals.append(dlp_sig)
        engines_checked.append("dlp_engine")

        # 3. Context Security Engine
        wrapped_context: Optional[str] = None
        if request.external_context and context_enabled:
            ctx_res, ctx_sig = self.context_inspector.inspect(request.external_context)
            wrapped_context = ctx_res.wrapped_context
            signals.append(ctx_sig)
            engines_checked.append("context_inspector")

        # 4. Tool Permission Engine
        tool_authorizations: List[ToolAuthResult] = []
        if request.requested_tools:
            if tool_rbac_enabled:
                for tool_req in request.requested_tools:
                    t_res, t_sig = self.tool_engine.authorize(
                        user_id=request.user_id,
                        user_role=request.user_role,
                        tool_request=tool_req,
                        allowed_tools_override=allowed_tools,
                    )
                    tool_authorizations.append(t_res)
                    signals.append(t_sig)
                engines_checked.append("tool_permissions")

        # 5. Output Security Engine (if generated output was provided)
        output_result = None
        if request.generated_output and output_enabled:
            out_res, out_sig = self.output_inspector.inspect(
                request.generated_output,
                dlp_action=dlp_action,
                custom_patterns=custom_dlp_patterns,
            )
            output_result = out_res
            signals.append(out_sig)
            engines_checked.append("output_inspector")

        # 6. Risk Engine Aggregation
        assessment = self.risk_engine.evaluate(
            signals, block_threshold_override=block_threshold
        )
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)

        # 7. Audit Logging (with secret/PII redaction)
        if db is not None:
            self.security_logger.log_event(
                db,
                request_id=request_id,
                application_id=request.application_id,
                user_id=request.user_id,
                engine_name="security_gateway",
                threat_categories=assessment.threats_detected,
                decision=assessment.decision,
                risk_score=assessment.overall_score,
                latency_ms=latency_ms,
                summary=assessment.reason,
                engine_scores=assessment.engine_scores,
            )

        return GatewayDecisionResponse(
            request_id=request_id,
            decision=assessment.decision,
            risk_score=assessment.overall_score,
            threats_detected=assessment.threats_detected,
            engines_checked=engines_checked,
            engine_scores=assessment.engine_scores,
            reason=assessment.reason,
            sanitized_input=dlp_result.processed_text,
            wrapped_context=wrapped_context,
            dlp_result=dlp_result,
            tool_authorizations=tool_authorizations,
            output_result=output_result,
            latency_ms=latency_ms,
        )
