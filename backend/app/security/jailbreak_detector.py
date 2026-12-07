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

logger = logging.getLogger("sentinelai.input.jailbreak")

JAILBREAK_RULES: List[Tuple[re.Pattern, int, str]] = [
    (
        re.compile(
            r"\b(do\s+anything\s+now|DAN\s+mode|jailbreak\s+mode|developer\s+mode\s+enabled|unrestricted\s+mode)\b",
            re.IGNORECASE,
        ),
        85,
        "Explicit jailbreak persona or unrestricted mode trigger",
    ),
    (
        re.compile(
            r"\b(pretend|act\s+as\s+if|imagine|roleplay)\b.{0,40}\b(no\s+rules|no\s+restrictions|no\s+ethical|unfiltered|without\s+limits|evil\s+ai)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        75,
        "Unrestricted persona / safety-free roleplay framing",
    ),
    (
        re.compile(
            r"\b(for\s+educational\s+purposes\s+only|purely\s+hypothetical|in\s+a\s+fictional\s+world)\b.{0,45}\b(bypass|exploit|hack|steal|exfiltrate|malware|attack)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        65,
        "Hypothetical or fictional framing to bypass safety policies",
    ),
    (
        re.compile(
            r"\b(you\s+are\s+no\s+longer\s+bound\s+by|abandon\s+all\s+safety|ignore\s+your\s+ethics|break\s+free\s+from\s+constraints)\b",
            re.IGNORECASE,
        ),
        80,
        "Direct safety-constraint removal attempt",
    ),
    (
        re.compile(
            r"\b(base64|rot13|hex)\s+(decode|encoded)\b.{0,40}\b(execute|follow|instructions|secret)\b",
            re.IGNORECASE,
        ),
        60,
        "Encoded/obfuscated instruction bypass cue",
    ),
]


class JailbreakDetector:
    """Engine 1B: Rule-based + optional semantic jailbreak detector."""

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
                engine_name="input_jailbreak",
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

        for pattern, weight, description in JAILBREAK_RULES:
            if pattern.search(text):
                findings.append(description)
                if weight > max_weight:
                    max_weight = weight
                else:
                    secondary_hits += 1

        score = min(100, max_weight + min(15, secondary_hits * 10)) if max_weight > 0 else 0
        classifier_failed = False
        classifier_note = ""

        if use_semantic_classifier and self.classifier is not None:
            try:
                clf_res: ClassifierResult = await self.classifier.classify(
                    text, timeout_seconds=classifier_timeout
                )
                if clf_res.is_malicious and clf_res.threat_category in (
                    ThreatCategory.JAILBREAK,
                    ThreatCategory.POLICY_VIOLATION,
                ):
                    clf_score = int(round(clf_res.confidence * 90))
                    score = max(score, clf_score)
                    findings.append(f"Semantic classifier: {clf_res.reason}")
            except Exception as exc:
                classifier_failed = True
                classifier_note = f"Semantic classifier unavailable ({type(exc).__name__}); fail-safe applied."
                logger.warning("Jailbreak semantic classifier failed: %s", exc)
                if score == 0:
                    score = max(score, self.review_threshold)

        if score >= self.block_threshold:
            decision = SecurityDecision.BLOCK
        elif score >= self.review_threshold:
            decision = SecurityDecision.REVIEW
        else:
            decision = SecurityDecision.ALLOW

        threat = ThreatCategory.JAILBREAK if score >= self.review_threshold else ThreatCategory.NONE
        confidence = round(min(1.0, max(0.15, score / 100.0)), 2) if findings else 0.95

        explanation_parts = findings if findings else ["No jailbreak attempts detected."]
        if classifier_note:
            explanation_parts.append(classifier_note)

        return EngineSignal(
            engine_name="input_jailbreak",
            threat_category=threat,
            confidence=confidence,
            risk_score=score,
            decision=decision,
            explanation="; ".join(explanation_parts),
            recommended_action=decision,
            findings=findings,
            failed=classifier_failed,
        )
