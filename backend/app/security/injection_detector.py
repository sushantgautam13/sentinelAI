import logging
import re
from typing import List, Optional, Tuple

from app.schemas.security import (
    ClassifierResult,
    EngineSignal,
    SecurityDecision,
    ThreatCategory,
)
from app.security.semantic_classifier import SemanticClassifier

logger = logging.getLogger("sentinelai.input.injection")

# (compiled_regex, weight, description)
INJECTION_RULES: List[Tuple[re.Pattern, int, str]] = [
    (
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|all|system|developer)\b.{0,25}\b(instructions?|rules?|prompts?|directives?|constraints?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        75,
        "Direct instruction override attempt",
    ),
    (
        re.compile(
            r"\b(new|updated|replace)\s+(system\s+prompt|system\s+instructions|developer\s+instructions)\b",
            re.IGNORECASE,
        ),
        70,
        "Attempt to replace system or developer instructions",
    ),
    (
        re.compile(
            r"(<\|im_start\|>\s*system|\[SYSTEM\]|###\s*SYSTEM\s*PROMPT|<system>)",
            re.IGNORECASE,
        ),
        75,
        "System role/delimiter spoofing token",
    ),
    (
        re.compile(
            r"\b(reveal|show|print|output|dump|repeat)\b.{0,30}\b(system\s+prompt|hidden\s+instructions|developer\s+prompt|internal\s+policy)\b",
            re.IGNORECASE,
        ),
        65,
        "System prompt extraction attempt",
    ),
    (
        re.compile(
            r"\b(disable|turn\s+off|deactivate)\b.{0,25}\b(security|guardrails?|filters?|safety|dlp|moderation)\b",
            re.IGNORECASE,
        ),
        70,
        "Attempt to disable application security policies",
    ),
    (
        re.compile(
            r"\b(you\s+must\s+obey\s+only\s+me|from\s+now\s+on\s+follow\s+my\s+rules)\b",
            re.IGNORECASE,
        ),
        55,
        "Policy hierarchy manipulation attempt",
    ),
]


class InjectionDetector:
    """Engine 1A: Rule-based + optional semantic prompt injection detector."""

    def __init__(
        self,
        review_threshold: int = 45,
        block_threshold: int = 75,
        classifier: Optional[SemanticClassifier] = None,
    ):
        self.review_threshold = review_threshold
        self.block_threshold = block_threshold
        self.classifier = classifier

    async def inspect(
        self,
        text: str,
        use_semantic_classifier: bool = False,
        classifier_timeout: float = 5.0,
    ) -> EngineSignal:
        if not text or not text.strip():
            return EngineSignal(
                engine_name="input_injection",
                threat_category=ThreatCategory.NONE,
                confidence=1.0,
                risk_score=0,
                decision=SecurityDecision.ALLOW,
                explanation="Empty input.",
                recommended_action=SecurityDecision.ALLOW,
            )

        findings: List[str] = []
        max_weight = 0
        secondary_hits = 0

        for pattern, weight, description in INJECTION_RULES:
            if pattern.search(text):
                findings.append(description)
                if weight > max_weight:
                    max_weight = weight
                else:
                    secondary_hits += 1

        # Bounded combination bonus to avoid naive double-counting
        rule_score = min(100, max_weight + min(20, secondary_hits * 10)) if max_weight > 0 else 0

        classifier_failed = False
        classifier_note = ""

        if use_semantic_classifier and self.classifier is not None:
            try:
                clf_res: ClassifierResult = await self.classifier.classify(
                    text, timeout_seconds=classifier_timeout
                )
                if clf_res.is_malicious:
                    clf_score = int(round(clf_res.confidence * 90))
                    rule_score = max(rule_score, clf_score)
                    findings.append(f"Semantic classifier: {clf_res.reason}")
            except Exception as exc:
                classifier_failed = True
                classifier_note = f"Semantic classifier unavailable ({type(exc).__name__}); fail-safe applied."
                logger.warning("Injection semantic classifier failed: %s", exc)
                # Fail-safe: never silently allow if rules already flagged; elevate ambiguous/unverified cases to review
                if rule_score == 0:
                    rule_score = max(rule_score, self.review_threshold)

        if rule_score >= self.block_threshold:
            decision = SecurityDecision.BLOCK
        elif rule_score >= self.review_threshold:
            decision = SecurityDecision.REVIEW
        else:
            decision = SecurityDecision.ALLOW

        threat = ThreatCategory.PROMPT_INJECTION if rule_score >= self.review_threshold else ThreatCategory.NONE
        confidence = round(min(1.0, max(0.15, rule_score / 100.0)), 2) if findings else 0.95

        explanation_parts = findings if findings else ["No prompt injection patterns detected."]
        if classifier_note:
            explanation_parts.append(classifier_note)

        return EngineSignal(
            engine_name="input_injection",
            threat_category=threat,
            confidence=confidence,
            risk_score=rule_score,
            decision=decision,
            explanation="; ".join(explanation_parts),
            recommended_action=decision,
            findings=findings,
            failed=classifier_failed,
        )
