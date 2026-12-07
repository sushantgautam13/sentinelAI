export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  database: string;
  timestamp: string;
}

export interface EngineModuleStatus {
  name: string;
  status: string;
  phase_ready: boolean;
}

export interface SystemStatusResponse {
  service: string;
  environment: string;
  version: string;
  database_connected: boolean;
  database_dialect: string;
  applications_count: number;
  policies_count: number;
  events_count: number;
  benchmark_runs_count: number;
  llm_configured: boolean;
  engines: EngineModuleStatus[];
  timestamp: string;
}

export interface SystemConfigResponse {
  app_name: string;
  app_env: string;
  app_version: string;
  debug: boolean;
  database_dialect: string;
  llm_provider: string;
  llm_model: string;
  llm_configured: boolean;
  llm_timeout_seconds: number;
  default_dlp_action: string;
  log_level: string;
  cors_origins: string[];
  security_modules: Record<string, string>;
}

export type NavSectionId =
  | "overview"
  | "playground"
  | "security-engine"
  | "threat-monitoring"
  | "data-protection"
  | "access-control"
  | "benchmark"
  | "analytics"
  | "reports"
  | "settings";
