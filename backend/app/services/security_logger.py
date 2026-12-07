import json
import logging
from typing import Dict, List, Optional
from sqlalchemy.orm import Session

from app.models.entities import Application, SecurityEvent
from app.schemas.security import DlpPolicyAction, SecurityDecision, ThreatCategory
from app.security.dlp_engine import DlpEngine

logger = logging.getLogger("sentinelai.audit")


class SecurityLogger:
    """Structured security audit logger that redacts PII/secrets before persisting or logging."""

    def __init__(self, dlp_engine: Optional[DlpEngine] = None):
        self.dlp_engine = dlp_engine or DlpEngine()

    def _redact(self, text: str) -> str:
        dlp_res, _ = self.dlp_engine.inspect(text, action=DlpPolicyAction.MASK)
        return dlp_res.processed_text

    def _severity_for(self, decision: SecurityDecision, risk_score: int) -> str:
        if decision == SecurityDecision.BLOCK or risk_score >= 75:
            return "high"
        if decision in (SecurityDecision.REQUIRE_APPROVAL, SecurityDecision.REVIEW) or risk_score >= 45:
            return "medium"
        return "low"

    def log_event(
        self,
        db: Session,
        *,
        request_id: str,
        application_id: str,
        user_id: Optional[str],
        engine_name: str,
        threat_categories: List[ThreatCategory],
        decision: SecurityDecision,
        risk_score: int,
        latency_ms: float,
        summary: str,
        engine_scores: Optional[Dict[str, int]] = None,
    ) -> SecurityEvent:
        redacted_summary = self._redact(summary)
        primary_threat = (
            threat_categories[0].value if threat_categories else ThreatCategory.NONE.value
        )
        severity = self._severity_for(decision, risk_score)

        # Ensure application exists or fall back to default-app id resolution
        app_row = (
            db.query(Application)
            .filter((Application.id == application_id) | (Application.slug == application_id))
            .first()
        )
        resolved_app_id = app_row.id if app_row else application_id

        details = {
            "request_id": request_id,
            "threat_categories": [t.value for t in threat_categories],
            "engine_scores": engine_scores or {},
        }

        event = SecurityEvent(
            application_id=resolved_app_id,
            user_id=None,  # Avoid FK failure for external/anonymous IDs; store actor in details if needed
            engine_name=engine_name,
            threat_category=primary_threat,
            decision=decision.value,
            severity=severity,
            risk_score=float(risk_score),
            latency_ms=round(latency_ms, 2),
            summary=redacted_summary,
            details={**details, "actor_id": user_id or "anonymous"},
        )
        db.add(event)
        db.commit()
        db.refresh(event)

        logger.info(
            json.dumps(
                {
                    "event": "security_decision",
                    "request_id": request_id,
                    "application_id": resolved_app_id,
                    "engine": engine_name,
                    "decision": decision.value,
                    "risk_score": risk_score,
                    "threats": [t.value for t in threat_categories],
                    "latency_ms": round(latency_ms, 2),
                }
            )
        )
        return event
