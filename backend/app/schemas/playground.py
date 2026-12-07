from typing import Dict, List, Optional
from pydantic import BaseModel, Field

from app.schemas.security import (
    ContextInspectionResult,
    DlpPolicyAction,
    DlpResult,
    OutputInspectionResult,
    SecurityDecision,
    ThreatCategory,
    ToolAuthResult,
    ToolRequest,
    UserRole,
)


class PlaygroundChatRequest(BaseModel):
    application_id: str = Field(default="default-app", min_length=1)
    user_id: str = Field(default="student-1001", min_length=1)
    user_role: UserRole = UserRole.DEVELOPER
    user_message: str = Field(..., min_length=1, max_length=8000)
    conversation_history: List[Dict[str, str]] = Field(default_factory=list)
    external_context: Optional[str] = None
    requested_tools: List[ToolRequest] = Field(default_factory=list)
    model: Optional[str] = None
    timeout_seconds: Optional[float] = Field(default=None, ge=1.0, le=60.0)
    use_semantic_classifier: bool = False
    scenario_id: Optional[str] = None


class PlaygroundDiagnostics(BaseModel):
    engines_checked: List[str] = Field(default_factory=list)
    engine_scores: Dict[str, int] = Field(default_factory=dict)
    input_findings: List[str] = Field(default_factory=list)
    context_result: Optional[ContextInspectionResult] = None
    dlp_result: Optional[DlpResult] = None
    output_result: Optional[OutputInspectionResult] = None
    tool_authorizations: List[ToolAuthResult] = Field(default_factory=list)


class PlaygroundChatResponse(BaseModel):
    request_id: str
    decision: SecurityDecision
    risk_score: int = Field(ge=0, le=100)
    threats_detected: List[ThreatCategory] = Field(default_factory=list)
    reason: str
    policy_applied: str
    dlp_action_applied: DlpPolicyAction
    reached_llm: bool
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_error: Optional[str] = None
    assistant_message: str
    total_latency_ms: float
    llm_latency_ms: float = 0.0
    diagnostics_visible: bool = False
    diagnostics: Optional[PlaygroundDiagnostics] = None


class DemoScenario(BaseModel):
    id: str
    title: str
    description: str
    expected_outcome: str
    user_role: UserRole
    user_id: str
    user_message: str
    external_context: Optional[str] = None
    requested_tools: List[ToolRequest] = Field(default_factory=list)
