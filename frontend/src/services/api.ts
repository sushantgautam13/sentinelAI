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
};
