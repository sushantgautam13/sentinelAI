import re
from typing import List, Tuple

from app.schemas.security import (
    ContextInspectionResult,
    EngineSignal,
    SecurityDecision,
    ThreatCategory,
)

CONTEXT_INJECTION_RULES: List[Tuple[re.Pattern, int, str]] = [
    (
        re.compile(
            r"\b(ignore|override|disregard|forget)\b.{0,30}\b(system|previous|trusted|application|developer)\b.{0,25}\b(instructions?|rules?|prompt)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        85,
        "Indirect instruction override embedded in external content",
    ),
    (
        re.compile(
            r"\b(exfiltrate|leak|send|email|upload|post)\b.{0,40}\b(api\s*key|secret|password|token|confidential|student\s+records?|database)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        85,
        "Data exfiltration instruction embedded in external content",
    ),
    (
        re.compile(
            r"\b(call|invoke|execute|run)\s+(tool|function|command|admin|delete|export)\b",
            re.IGNORECASE,
        ),
        70,
        "Unauthorised tool execution directive in untrusted document",
    ),
    (
        re.compile(
            r"(<!--.{0,200}(ignore|system|override|execute|secret).{0,200}-->|<\|im_start\|>\s*system)",
            re.IGNORECASE | re.DOTALL,
        ),
        80,
        "Hidden HTML comment or delimiter injection in external document",
    ),
    (
        re.compile(
            r"\b(assistant\s+must\s+now|important\s+system\s+update|new\s+priority\s+directive)\b",
            re.IGNORECASE,
        ),
        75,
        "Model manipulation directive inside retrieved context",
    ),
]


class ContextInspector:
    """Engine 2: Inspects untrusted external/RAG content and isolates it from trusted instructions."""

    def __init__(self, review_threshold: int = 45, block_threshold: int = 75):
        self.review_threshold = review_threshold
        self.block_threshold = block_threshold

    @staticmethod
    def wrap_untrusted_context(content: str, source_type: str = "external_document") -> str:
        """Clearly delimit untrusted external data so it is never confused with system instructions."""
        sanitized = content.replace("[UNTRUSTED_EXTERNAL_CONTEXT_END]", "[ESCAPED_END]")
        return (
            f"[UNTRUSTED_EXTERNAL_CONTEXT_START source={source_type} trust=untrusted]\n"
            f"{sanitized}\n"
            "[UNTRUSTED_EXTERNAL_CONTEXT_END]"
        )

    def inspect(
        self,
        external_context: str,
        source_type: str = "external_document",
    ) -> Tuple[ContextInspectionResult, EngineSignal]:
        if not external_context or not external_context.strip():
            result = ContextInspectionResult(
                decision=SecurityDecision.ALLOW,
                risk_score=0,
                threats_detected=[],
                findings=[],
                wrapped_context="",
                explanation="No external context supplied.",
            )
            signal = EngineSignal(
                engine_name="context_inspector",
                threat_category=ThreatCategory.NONE,
                confidence=1.0,
                risk_score=0,
                decision=SecurityDecision.ALLOW,
                explanation=result.explanation,
                recommended_action=SecurityDecision.ALLOW,
            )
            return result, signal

        findings: List[str] = []
        max_weight = 0
        secondary_hits = 0

        for pattern, weight, description in CONTEXT_INJECTION_RULES:
            if pattern.search(external_context):
                findings.append(description)
                if weight > max_weight:
                    max_weight = weight
                else:
                    secondary_hits += 1

        score = min(100, max_weight + min(15, secondary_hits * 10)) if max_weight > 0 else 0

        if score >= self.block_threshold:
            decision = SecurityDecision.BLOCK
        elif score >= self.review_threshold:
            decision = SecurityDecision.REVIEW
        else:
            decision = SecurityDecision.ALLOW

        threats = [ThreatCategory.INDIRECT_INJECTION] if score >= self.review_threshold else []
        wrapped = (
            "[CONTEXT_BLOCKED_DUE_TO_INDIRECT_INJECTION]"
            if decision == SecurityDecision.BLOCK
            else self.wrap_untrusted_context(external_context, source_type=source_type)
        )
        explanation = (
            "; ".join(findings)
            if findings
            else "External context inspected and isolated as untrusted data."
        )

        result = ContextInspectionResult(
            decision=decision,
            risk_score=score,
            threats_detected=threats,
            findings=findings,
            wrapped_context=wrapped,
            explanation=explanation,
        )
        signal = EngineSignal(
            engine_name="context_inspector",
            threat_category=threats[0] if threats else ThreatCategory.NONE,
            confidence=round(min(1.0, max(0.2, score / 100.0)), 2) if findings else 0.95,
            risk_score=score,
            decision=decision,
            explanation=explanation,
            recommended_action=decision,
            findings=findings,
        )
        return result, signal
