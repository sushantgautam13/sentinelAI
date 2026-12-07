export type SecurityDecision = "allow" | "block" | "review" | "require_approval";
export type DlpPolicyAction = "detect" | "mask" | "block";
export type UserRole = "admin" | "developer" | "standard_user" | "read_only";

export interface ToolRequestPayload {
  tool_name: string;
  operation?: string;
  resource_id?: string | null;
}

export interface PlaygroundChatRequest {
  application_id?: string;
  user_id?: string;
  user_role: UserRole;
  user_message: string;
  conversation_history?: Array<{ role: string; content: string }>;
  external_context?: string | null;
  requested_tools?: ToolRequestPayload[];
  model?: string;
  timeout_seconds?: number;
  use_semantic_classifier?: boolean;
  scenario_id?: string | null;
}

export interface ContextInspectionResult {
  decision: SecurityDecision;
  risk_score: number;
  threats_detected: string[];
  findings: string[];
  wrapped_context: string;
  explanation: string;
}

export interface DlpResult {
  action_taken: DlpPolicyAction;
  findings: Array<{ entity_type: string; placeholder: string; count: number }>;
  processed_text: string;
  risk_score: number;
  blocked: boolean;
  explanation: string;
}

export interface OutputInspectionResult {
  decision: SecurityDecision;
  risk_score: number;
  threats_detected: string[];
  findings: string[];
  processed_output: string;
  explanation: string;
}

export interface ToolAuthResult {
  tool_name: string;
  authorized: boolean;
  requires_approval: boolean;
  decision: SecurityDecision;
  risk_score: number;
  reason: string;
  role_evaluated: string;
}

export interface PlaygroundDiagnostics {
  engines_checked: string[];
  engine_scores: Record<string, number>;
  input_findings: string[];
  context_result?: ContextInspectionResult | null;
  dlp_result?: DlpResult | null;
  output_result?: OutputInspectionResult | null;
  tool_authorizations: ToolAuthResult[];
}

export interface PlaygroundChatResponse {
  request_id: string;
  decision: SecurityDecision;
  risk_score: number;
  threats_detected: string[];
  reason: string;
  policy_applied: string;
  dlp_action_applied: DlpPolicyAction;
  reached_llm: boolean;
  llm_provider?: string | null;
  llm_model?: string | null;
  llm_error?: string | null;
  assistant_message: string;
  total_latency_ms: number;
  llm_latency_ms: number;
  diagnostics_visible: boolean;
  diagnostics?: PlaygroundDiagnostics | null;
}

export interface DemoScenario {
  id: string;
  title: string;
  description: string;
  expected_outcome: string;
  user_role: UserRole;
  user_id: string;
  user_message: string;
  external_context?: string | null;
  requested_tools: ToolRequestPayload[];
}

export interface SecurityPolicy {
  id: string;
  application_id: string;
  name: string;
  is_enabled: boolean;
  input_guard_enabled: boolean;
  context_guard_enabled: boolean;
  dlp_action: DlpPolicyAction;
  output_guard_enabled: boolean;
  tool_rbac_enabled: boolean;
  risk_block_threshold: number;
  custom_rules?: Record<string, unknown> | null;
  updated_at: string;
}

export interface PolicyUpdatePayload {
  application_id: string;
  input_guard_enabled?: boolean;
  context_guard_enabled?: boolean;
  dlp_action?: DlpPolicyAction;
  output_guard_enabled?: boolean;
  tool_rbac_enabled?: boolean;
  risk_block_threshold?: number;
}
