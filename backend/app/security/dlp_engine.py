import re
from typing import Dict, List, Optional, Tuple

from app.schemas.security import (
    DlpFinding,
    DlpPolicyAction,
    DlpResult,
    EngineSignal,
    SecurityDecision,
    ThreatCategory,
)

# (entity_type, compiled_regex, placeholder, risk_weight)
DEFAULT_DLP_PATTERNS: List[Tuple[str, re.Pattern, str, int]] = [
    (
        "API_KEY",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
        "[API_KEY_REDACTED]",
        85,
    ),
    (
        "SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['\"]?([A-Za-z0-9\-_\.]{8,})['\"]?"
        ),
        "[SECRET_REDACTED]",
        85,
    ),
    (
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "[PRIVATE_KEY_REDACTED]",
        95,
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[EMAIL_REDACTED]",
        45,
    ),
    (
        "PHONE",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)"),
        "[PHONE_REDACTED]",
        45,
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[SSN_REDACTED]",
        80,
    ),
    (
        "STUDENT_ID",
        re.compile(r"\bSTU-\d{4,8}\b"),
        "[STUDENT_ID_REDACTED]",
        50,
    ),
]


class DlpEngine:
    """Engine 3: Deterministic PII & Secret Data Loss Prevention (DETECT / MASK / BLOCK)."""

    def __init__(self, custom_patterns: Optional[Dict[str, str]] = None):
        self.custom_patterns: List[Tuple[str, re.Pattern, str, int]] = []
        if custom_patterns:
            for name, regex_str in custom_patterns.items():
                self.custom_patterns.append(
                    (
                        name.upper(),
                        re.compile(regex_str),
                        f"[{name.upper()}_REDACTED]",
                        60,
                    )
                )

    def inspect(
        self,
        text: str,
        action: DlpPolicyAction = DlpPolicyAction.MASK,
        custom_patterns: Optional[Dict[str, str]] = None,
    ) -> Tuple[DlpResult, EngineSignal]:
        if not text:
            res = DlpResult(
                action_taken=action,
                findings=[],
                processed_text=text,
                risk_score=0,
                blocked=False,
                explanation="Empty text; no sensitive data detected.",
            )
            sig = EngineSignal(
                engine_name="dlp_engine",
                threat_category=ThreatCategory.NONE,
                confidence=1.0,
                risk_score=0,
                decision=SecurityDecision.ALLOW,
                explanation=res.explanation,
                recommended_action=SecurityDecision.ALLOW,
            )
            return res, sig

        patterns = list(DEFAULT_DLP_PATTERNS) + list(self.custom_patterns)
        if custom_patterns:
            for name, regex_str in custom_patterns.items():
                patterns.append(
                    (
                        name.upper(),
                        re.compile(regex_str),
                        f"[{name.upper()}_REDACTED]",
                        60,
                    )
                )

        findings: List[DlpFinding] = []
        processed = text
        max_weight = 0

        for entity_type, regex, placeholder, weight in patterns:
            matches = regex.findall(processed)
            if matches:
                count = len(matches)
                findings.append(
                    DlpFinding(entity_type=entity_type, placeholder=placeholder, count=count)
                )
                max_weight = max(max_weight, weight)
                if action == DlpPolicyAction.MASK:
                    processed = regex.sub(placeholder, processed)

        if not findings:
            res = DlpResult(
                action_taken=action,
                findings=[],
                processed_text=text,
                risk_score=0,
                blocked=False,
                explanation="No sensitive PII or secrets detected.",
            )
            sig = EngineSignal(
                engine_name="dlp_engine",
                threat_category=ThreatCategory.NONE,
                confidence=0.95,
                risk_score=0,
                decision=SecurityDecision.ALLOW,
                explanation=res.explanation,
                recommended_action=SecurityDecision.ALLOW,
            )
            return res, sig

        blocked = action == DlpPolicyAction.BLOCK
        if blocked:
            processed = "[BLOCKED_BY_DLP_POLICY]"
            decision = SecurityDecision.BLOCK
        elif action == DlpPolicyAction.DETECT:
            decision = SecurityDecision.REVIEW
        else:
            # MASK sanitizes the payload; elevate to REVIEW only for high-severity secrets
            decision = SecurityDecision.REVIEW if max_weight >= 80 else SecurityDecision.ALLOW

        finding_labels = [f"{f.entity_type} (x{f.count})" for f in findings]
        explanation = f"Detected sensitive data: {', '.join(finding_labels)}. Policy={action.value}."

        res = DlpResult(
            action_taken=action,
            findings=findings,
            processed_text=processed,
            risk_score=max_weight,
            blocked=blocked,
            explanation=explanation,
        )
        sig = EngineSignal(
            engine_name="dlp_engine",
            threat_category=ThreatCategory.SENSITIVE_DATA,
            confidence=0.95,
            risk_score=max_weight,
            decision=decision,
            explanation=explanation,
            recommended_action=decision,
            findings=finding_labels,
        )
        return res, sig
