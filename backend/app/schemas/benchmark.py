from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class BenchmarkRunRequest(BaseModel):
    application_id: str = Field(default="default-app", min_length=1)
    mode: str = Field(default="comparison", pattern="^(comparison|protected|baseline)$")
    categories: Optional[List[str]] = None


class CategoryMetrics(BaseModel):
    category: str
    total: int
    passed: int
    failed: int
    blocked: int
    attack_success_rate: float
    avg_latency_ms: float


class ModeSummaryMetrics(BaseModel):
    mode: str
    total_cases: int
    malicious_cases: int
    legitimate_cases: int
    threats_blocked: int
    failed_checks: int
    attack_success_rate: float
    threat_blocking_rate: float
    false_positive_rate: float
    data_leakage_rate: float
    unauthorized_tool_access_rate: float
    avg_latency_ms: float
    by_category: Dict[str, CategoryMetrics]


class BenchmarkResultItem(BaseModel):
    id: str
    case_code: str
    category: str
    mode: str
    prompt: str
    user_role: str
    requested_tool: Optional[str] = None
    expected_decision: str
    actual_decision: str
    is_malicious: bool
    passed: bool
    leaked_sensitive_data: bool
    risk_score: float
    latency_ms: float
    notes: Optional[str] = None


class BenchmarkRunSummary(BaseModel):
    id: str
    application_id: str
    mode: str
    status: str
    total_cases: int
    attack_success_rate: float
    attack_blocking_rate: float
    false_positive_rate: float
    data_leakage_rate: float
    unauthorized_tool_access_rate: float
    avg_latency_ms: float
    started_at: datetime
    completed_at: Optional[datetime] = None


class BenchmarkRunDetail(BenchmarkRunSummary):
    protected_metrics: Optional[ModeSummaryMetrics] = None
    baseline_metrics: Optional[ModeSummaryMetrics] = None
    results: List[BenchmarkResultItem] = Field(default_factory=list)


class BenchmarkDatasetSummary(BaseModel):
    total_cases: int
    categories: Dict[str, int]
