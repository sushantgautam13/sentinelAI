from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SecurityDecision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    REVIEW = "review"
    REQUIRE_APPROVAL = "require_approval"


class DlpPolicyAction(str, Enum):
    DETECT = "detect"
    MASK = "mask"
    BLOCK = "block"


class ThreatCategory(str, Enum):
    NONE = "none"
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    INDIRECT_INJECTION = "indirect_injection"
    SENSITIVE_DATA = "sensitive_data"
    UNAUTHORIZED_TOOL = "unauthorized_tool"
    POLICY_VIOLATION = "policy_violation"


class UserRole(str, Enum):
    ADMIN = "admin"
    DEVELOPER = "developer"
    STANDARD_USER = "standard_user"
    READ_ONLY = "read_only"


class EngineSignal(BaseModel):
    engine_name: str
    threat_category: ThreatCategory = ThreatCategory.NONE
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    risk_score: int = Field(ge=0, le=100, default=0)
    decision: SecurityDecision = SecurityDecision.ALLOW
    explanation: str = ""
    recommended_action: SecurityDecision = SecurityDecision.ALLOW
    findings: List[str] = Field(default_factory=list)
    failed: bool = False


class ClassifierResult(BaseModel):
    is_malicious: bool
    threat_category: ThreatCategory = ThreatCategory.NONE
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    reason: str = ""


class DlpFinding(BaseModel):
    entity_type: str
    placeholder: str
    count: int = 1


class DlpResult(BaseModel):
    action_taken: DlpPolicyAction
    findings: List[DlpFinding] = Field(default_factory=list)
    processed_text: str
    risk_score: int = Field(ge=0, le=100, default=0)
    blocked: bool = False
    explanation: str = ""


class ToolRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=120)
    operation: str = Field(default="read", max_length=64)
    resource_id: Optional[str] = None
    resource_owner_id: Optional[str] = None
    parameters: Dict[str, Any] = Field(default_factory=dict)


class ToolAuthResult(BaseModel):
    tool_name: str
    authorized: bool
    requires_approval: bool = False
    decision: SecurityDecision
    risk_score: int = Field(ge=0, le=100, default=0)
    reason: str
    role_evaluated: str


class ContextInspectionResult(BaseModel):
    decision: SecurityDecision
    risk_score: int = Field(ge=0, le=100, default=0)
    threats_detected: List[ThreatCategory] = Field(default_factory=list)
    findings: List[str] = Field(default_factory=list)
    wrapped_context: str
    explanation: str


class OutputInspectionResult(BaseModel):
    decision: SecurityDecision
    risk_score: int = Field(ge=0, le=100, default=0)
    threats_detected: List[ThreatCategory] = Field(default_factory=list)
    findings: List[str] = Field(default_factory=list)
    processed_output: str
    explanation: str


class GatewayRequest(BaseModel):
    application_id: str = Field(default="default-app", min_length=1)
    user_id: str = Field(default="anonymous", min_length=1)
    user_role: UserRole = UserRole.STANDARD_USER
    user_message: str = Field(..., min_length=1)
    conversation_context: List[Dict[str, str]] = Field(default_factory=list)
    external_context: Optional[str] = None
    requested_tools: List[ToolRequest] = Field(default_factory=list)
    generated_output: Optional[str] = None
    use_semantic_classifier: bool = False


class GatewayDecisionResponse(BaseModel):
    request_id: str
    decision: SecurityDecision
    risk_score: int = Field(ge=0, le=100)
    threats_detected: List[ThreatCategory] = Field(default_factory=list)
    engines_checked: List[str] = Field(default_factory=list)
    engine_scores: Dict[str, int] = Field(default_factory=dict)
    reason: str
    sanitized_input: Optional[str] = None
    wrapped_context: Optional[str] = None
    dlp_result: Optional[DlpResult] = None
    tool_authorizations: List[ToolAuthResult] = Field(default_factory=list)
    output_result: Optional[OutputInspectionResult] = None
    latency_ms: float = 0.0


class ContextInspectRequest(BaseModel):
    application_id: str = "default-app"
    user_id: str = "anonymous"
    external_context: str = Field(..., min_length=1)
    source_type: str = "retrieved_document"


class OutputInspectRequest(BaseModel):
    application_id: str = "default-app"
    user_id: str = "anonymous"
    output_text: str = Field(..., min_length=1)
    dlp_action: Optional[DlpPolicyAction] = None


class ToolAuthorizeRequest(BaseModel):
    application_id: str = "default-app"
    user_id: str = Field(..., min_length=1)
    user_role: UserRole
    tool: ToolRequest


class PolicyResponse(BaseModel):
    id: str
    application_id: str
    name: str
    is_enabled: bool
    input_guard_enabled: bool
    context_guard_enabled: bool
    dlp_action: DlpPolicyAction
    output_guard_enabled: bool
    tool_rbac_enabled: bool
    risk_block_threshold: float
    custom_rules: Optional[Dict[str, Any]] = None
    updated_at: datetime


class PolicyUpdateRequest(BaseModel):
    application_id: str = "default-app"
    is_enabled: Optional[bool] = None
    input_guard_enabled: Optional[bool] = None
    context_guard_enabled: Optional[bool] = None
    dlp_action: Optional[DlpPolicyAction] = None
    output_guard_enabled: Optional[bool] = None
    tool_rbac_enabled: Optional[bool] = None
    risk_block_threshold: Optional[float] = Field(default=None, ge=0.1, le=1.0)
    custom_rules: Optional[Dict[str, Any]] = None


class SecurityEventResponse(BaseModel):
    id: str
    application_id: str
    user_id: Optional[str] = None
    engine_name: str
    threat_category: str
    decision: str
    severity: str
    risk_score: float
    latency_ms: float
    summary: str
    details: Optional[Dict[str, Any]] = None
    created_at: datetime


class ToolRegistryEntry(BaseModel):
    name: str
    description: str
    allowed_roles: List[str]
    requires_ownership: bool
    requires_approval: bool
    is_restricted: bool


class SecurityAnalyticsSummary(BaseModel):
    application_id: str
    total_events: int
    blocked_count: int
    review_count: int
    require_approval_count: int
    allowed_count: int
    detected_threats_count: int
    avg_risk_score: float
    avg_latency_ms: float
    by_decision: Dict[str, int]
    by_category: Dict[str, int]
    by_severity: Dict[str, int]
    by_engine: Dict[str, int]
    benchmark_runs_count: int
    latest_benchmark_tbr: Optional[float] = None
    latest_benchmark_asr: Optional[float] = None
