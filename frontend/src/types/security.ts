import type { DlpPolicyAction, OutputInspectionResult, ToolAuthResult, UserRole } from "./playground";

export interface SecurityEventItem {
  id: string;
  application_id: string;
  user_id?: string | null;
  engine_name: string;
  threat_category: string;
  decision: string;
  severity: string;
  risk_score: number;
  latency_ms: number;
  summary: string;
  details?: Record<string, unknown> | null;
  created_at: string;
}

export interface ToolRegistryEntry {
  name: string;
  description: string;
  allowed_roles: string[];
  requires_ownership: boolean;
  requires_approval: boolean;
  is_restricted: boolean;
}

export interface SecurityAnalyticsSummary {
  application_id: string;
  total_events: number;
  blocked_count: number;
  review_count: number;
  require_approval_count: number;
  allowed_count: number;
  detected_threats_count: number;
  avg_risk_score: number;
  avg_latency_ms: number;
  by_decision: Record<string, number>;
  by_category: Record<string, number>;
  by_severity: Record<string, number>;
  by_engine: Record<string, number>;
  benchmark_runs_count: number;
  latest_benchmark_tbr?: number | null;
  latest_benchmark_asr?: number | null;
}

export interface OutputInspectPayload {
  application_id?: string;
  user_id?: string;
  output_text: string;
  dlp_action?: DlpPolicyAction;
}

export interface ToolAuthorizePayload {
  application_id?: string;
  user_id: string;
  user_role: UserRole;
  tool: {
    tool_name: string;
    operation?: string;
    resource_id?: string | null;
  };
}

export type { OutputInspectionResult, ToolAuthResult };
