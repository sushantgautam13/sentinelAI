import type {
  BenchmarkDatasetSummary,
  BenchmarkRunDetail,
  BenchmarkRunSummary,
} from "../types/benchmark";
import type {
  DemoScenario,
  PlaygroundChatRequest,
  PlaygroundChatResponse,
  PolicyUpdatePayload,
  SecurityPolicy,
  UserRole,
} from "../types/playground";
import type {
  OutputInspectPayload,
  OutputInspectionResult,
  SecurityAnalyticsSummary,
  SecurityEventItem,
  ToolAuthorizePayload,
  ToolAuthResult,
  ToolRegistryEntry,
} from "../types/security";
import type {
  HealthResponse,
  SystemConfigResponse,
  SystemStatusResponse,
} from "../types/system";

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, "") || "http://127.0.0.1:8000";

export class ApiError extends Error {
  status: number;
  details?: unknown;

  constructor(message: string, status: number, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${API_BASE_URL}${path}`;
  let response: Response;

  try {
    response = await fetch(url, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
    });
  } catch (err) {
    throw new ApiError(
      err instanceof Error ? `Network error: ${err.message}` : "Unable to reach SentinelAI backend",
      0
    );
  }

  if (!response.ok) {
    let payload: unknown = null;
    try {
      payload = await response.json();
    } catch {
      // ignore non-JSON error body
    }
    throw new ApiError(
      `Request failed (${response.status} ${response.statusText})`,
      response.status,
      payload
    );
  }

  return (await response.json()) as T;
}

export const sentinelApi = {
  baseUrl: API_BASE_URL,
  getHealth: () => requestJson<HealthResponse>("/api/health"),
  getSystemStatus: () => requestJson<SystemStatusResponse>("/api/v1/system/status"),
  getSystemConfig: () => requestJson<SystemConfigResponse>("/api/v1/system/config"),
  getDemoScenarios: () => requestJson<DemoScenario[]>("/api/v1/playground/scenarios"),
  sendPlaygroundChat: (payload: PlaygroundChatRequest) =>
    requestJson<PlaygroundChatResponse>("/api/v1/playground/chat", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getPolicy: (applicationId = "default-app") =>
    requestJson<SecurityPolicy>(
      `/api/v1/security/policies?application_id=${encodeURIComponent(applicationId)}`
    ),
  updatePolicy: (payload: PolicyUpdatePayload, role: UserRole) =>
    requestJson<SecurityPolicy>("/api/v1/security/policies", {
      method: "PUT",
      headers: { "X-User-Role": role },
      body: JSON.stringify(payload),
    }),
  getBenchmarkDataset: () =>
    requestJson<BenchmarkDatasetSummary>("/api/v1/benchmark/dataset"),
  runBenchmark: (mode: "comparison" | "protected" | "baseline" = "comparison") =>
    requestJson<BenchmarkRunDetail>("/api/v1/benchmark/run", {
      method: "POST",
      body: JSON.stringify({ application_id: "default-app", mode }),
    }),
  getBenchmarkRuns: (applicationId = "default-app") =>
    requestJson<BenchmarkRunSummary[]>(
      `/api/v1/benchmark/runs?application_id=${encodeURIComponent(applicationId)}`
    ),
  getBenchmarkRunDetail: (runId: string) =>
    requestJson<BenchmarkRunDetail>(`/api/v1/benchmark/runs/${encodeURIComponent(runId)}`),
  getSecurityEvents: (applicationId = "default-app", decision?: string, limit = 100) => {
    const params = new URLSearchParams({
      application_id: applicationId,
      limit: String(limit),
    });
    if (decision && decision !== "all") params.set("decision", decision);
    return requestJson<SecurityEventItem[]>(`/api/v1/security/events?${params.toString()}`);
  },
  getSecurityAnalytics: (applicationId = "default-app") =>
    requestJson<SecurityAnalyticsSummary>(
      `/api/v1/security/analytics?application_id=${encodeURIComponent(applicationId)}`
    ),
  getToolRegistry: () => requestJson<ToolRegistryEntry[]>("/api/v1/security/tools"),
  inspectOutput: (payload: OutputInspectPayload) =>
    requestJson<OutputInspectionResult>("/api/v1/security/inspect-output", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  authorizeTool: (payload: ToolAuthorizePayload) =>
    requestJson<ToolAuthResult>("/api/v1/security/authorize-tool", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
