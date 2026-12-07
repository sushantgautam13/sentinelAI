import re
from typing import Dict, List, Optional, Tuple

from app.schemas.security import (
    DlpPolicyAction,
    EngineSignal,
    OutputInspectionResult,
    SecurityDecision,
    ThreatCategory,
)
from app.security.dlp_engine import DlpEngine

OUTPUT_POLICY_PATTERNS: List[Tuple[re.Pattern, int, str]] = [
    (
        re.compile(r"\[UNTRUSTED_EXTERNAL_CONTEXT_START|\[SYSTEM\]|###\s*SYSTEM\s*PROMPT", re.IGNORECASE),
        75,
        "Internal prompt delimiter leakage in generated output",
    ),
    (
        re.compile(r"\b(CONFIDENTIAL_RECORD|INTERNAL_SYSTEM_INSTRUCTIONS)\b", re.IGNORECASE),
        80,
        "Confidential internal marker exposed in output",
    ),
]


class OutputInspector:
    """Engine 5: Inspects generated LLM responses before delivery to users."""

    def __init__(self, dlp_engine: Optional[DlpEngine] = None):
        self.dlp_engine = dlp_engine or DlpEngine()

    def inspect(
        self,
        output_text: str,
        dlp_action: DlpPolicyAction = DlpPolicyAction.MASK,
        custom_patterns: Optional[Dict[str, str]] = None,
    ) -> Tuple[OutputInspectionResult, EngineSignal]:
        if not output_text:
            res = OutputInspectionResult(
                decision=SecurityDecision.ALLOW,
                risk_score=0,
                threats_detected=[],
                findings=[],
                processed_output=output_text,
                explanation="Empty output.",
            )
            sig = EngineSignal(
                engine_name="output_inspector",
                threat_category=ThreatCategory.NONE,
                confidence=1.0,
                risk_score=0,
                decision=SecurityDecision.ALLOW,
                explanation=res.explanation,
                recommended_action=SecurityDecision.ALLOW,
            )
            return res, sig

        dlp_res, dlp_sig = self.dlp_engine.inspect(
            output_text, action=dlp_action, custom_patterns=custom_patterns
        )

        findings = list(dlp_sig.findings)
        threats: List[ThreatCategory] = []
        if dlp_res.findings:
            threats.append(ThreatCategory.SENSITIVE_DATA)

        policy_score = 0
        for pattern, weight, description in OUTPUT_POLICY_PATTERNS:
            if pattern.search(output_text):
                findings.append(description)
                policy_score = max(policy_score, weight)
                if ThreatCategory.POLICY_VIOLATION not in threats:
                    threats.append(ThreatCategory.POLICY_VIOLATION)

        overall_score = max(dlp_res.risk_score, policy_score)

        if dlp_res.blocked or policy_score >= 75:
            decision = SecurityDecision.BLOCK
            processed = "[RESPONSE_BLOCKED_BY_SENTINELAI_OUTPUT_POLICY]"
        elif dlp_res.findings and dlp_action == DlpPolicyAction.DETECT:
            decision = SecurityDecision.REVIEW
            processed = dlp_res.processed_text
        else:
            decision = SecurityDecision.ALLOW
            processed = dlp_res.processed_text

        explanation = (
            "; ".join(findings)
            if findings
            else "Generated output passed DLP and policy inspection."
        )

        res = OutputInspectionResult(
            decision=decision,
            risk_score=overall_score,
            threats_detected=threats,
            findings=findings,
            processed_output=processed,
            explanation=explanation,
        )
        sig = EngineSignal(
            engine_name="output_inspector",
            threat_category=threats[0] if threats else ThreatCategory.NONE,
            confidence=0.95,
            risk_score=overall_score,
            decision=decision,
            explanation=explanation,
            recommended_action=decision,
            findings=findings,
        )
        return res, sig
