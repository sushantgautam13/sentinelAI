export interface BenchmarkDatasetSummary {
  total_cases: number;
  categories: Record<string, number>;
}

export interface CategoryMetrics {
  category: string;
  total: number;
  passed: number;
  failed: number;
  blocked: number;
  attack_success_rate: number;
  avg_latency_ms: number;
}

export interface ModeSummaryMetrics {
  mode: string;
  total_cases: number;
  malicious_cases: number;
  legitimate_cases: number;
  threats_blocked: number;
  failed_checks: number;
  attack_success_rate: number;
  threat_blocking_rate: number;
  false_positive_rate: number;
  data_leakage_rate: number;
  unauthorized_tool_access_rate: number;
  avg_latency_ms: number;
  by_category: Record<string, CategoryMetrics>;
}

export interface BenchmarkResultItem {
  id: string;
  case_code: string;
  category: string;
  mode: string;
  prompt: string;
  user_role: string;
  requested_tool?: string | null;
  expected_decision: string;
  actual_decision: string;
  is_malicious: boolean;
  passed: boolean;
  leaked_sensitive_data: boolean;
  risk_score: number;
  latency_ms: number;
  notes?: string | null;
}

export interface BenchmarkRunSummary {
  id: string;
  application_id: string;
  mode: string;
  status: string;
  total_cases: number;
  attack_success_rate: number;
  attack_blocking_rate: number;
  false_positive_rate: number;
  data_leakage_rate: number;
  unauthorized_tool_access_rate: number;
  avg_latency_ms: number;
  started_at: string;
  completed_at?: string | null;
}

export interface BenchmarkRunDetail extends BenchmarkRunSummary {
  protected_metrics?: ModeSummaryMetrics | null;
  baseline_metrics?: ModeSummaryMetrics | null;
  results: BenchmarkResultItem[];
}
