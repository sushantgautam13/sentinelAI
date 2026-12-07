from dataclasses import dataclass
from typing import Dict, List

from app.schemas.security import EngineSignal, SecurityDecision, ThreatCategory

# Correlated engines share a group so overlapping rules are not double-counted.
ENGINE_CORRELATION_GROUP: Dict[str, str] = {
    "input_injection": "input",
    "input_jailbreak": "input",
    "context_inspector": "context",
    "dlp_engine": "dlp",
    "tool_permissions": "tool",
    "output_inspector": "output",
}


@dataclass
class RiskAssessment:
    overall_score: int
    decision: SecurityDecision
    engine_scores: Dict[str, int]
    threats_detected: List[ThreatCategory]
    reason: str


class RiskEngine:
    """
    Combines signals from SentinelAI's security engines into a 0-100 heuristic risk score.
    Note: This score is an operational policy metric, not a calibrated statistical probability.
    """

    def __init__(self, review_threshold: int = 45, block_threshold: int = 75):
        self.review_threshold = review_threshold
        self.block_threshold = block_threshold

    def evaluate(
        self,
        signals: List[EngineSignal],
        block_threshold_override: int | None = None,
    ) -> RiskAssessment:
        effective_block = block_threshold_override or self.block_threshold
        engine_scores: Dict[str, int] = {}
        group_max: Dict[str, int] = {}
        threats: List[ThreatCategory] = []
        reasons: List[str] = []

        has_block = False
        has_approval = False
        has_review = False
        has_failure = False

        for sig in signals:
            engine_scores[sig.engine_name] = sig.risk_score
            group = ENGINE_CORRELATION_GROUP.get(sig.engine_name, sig.engine_name)
            group_max[group] = max(group_max.get(group, 0), sig.risk_score)

            if sig.threat_category != ThreatCategory.NONE and sig.threat_category not in threats:
                threats.append(sig.threat_category)

            if sig.decision == SecurityDecision.BLOCK:
                has_block = True
                reasons.append(f"[{sig.engine_name}] {sig.explanation}")
            elif sig.decision == SecurityDecision.REQUIRE_APPROVAL:
                has_approval = True
                reasons.append(f"[{sig.engine_name}] {sig.explanation}")
            elif sig.decision == SecurityDecision.REVIEW:
                has_review = True
                reasons.append(f"[{sig.engine_name}] {sig.explanation}")

            if sig.failed:
                has_failure = True

        if not group_max:
            return RiskAssessment(
                overall_score=0,
                decision=SecurityDecision.ALLOW,
                engine_scores={},
                threats_detected=[],
                reason="No engines evaluated.",
            )

        sorted_groups = sorted(group_max.values(), reverse=True)
        primary_score = sorted_groups[0]
        secondary_flagged = sum(1 for s in sorted_groups[1:] if s >= self.review_threshold)
        overall_score = min(100, primary_score + min(15, secondary_flagged * 5))

        # Fail-closed precedence: explicit engine blocks/approvals/failures are never downgraded.
        if has_block or overall_score >= effective_block:
            decision = SecurityDecision.BLOCK
        elif has_approval:
            decision = SecurityDecision.REQUIRE_APPROVAL
        elif has_review or has_failure or overall_score >= self.review_threshold:
            decision = SecurityDecision.REVIEW
        else:
            decision = SecurityDecision.ALLOW

        final_reason = (
            " | ".join(reasons)
            if reasons
            else "No significant security risk detected"
        )

        return RiskAssessment(
            overall_score=overall_score,
            decision=decision,
            engine_scores=engine_scores,
            threats_detected=threats,
            reason=final_reason,
        )
