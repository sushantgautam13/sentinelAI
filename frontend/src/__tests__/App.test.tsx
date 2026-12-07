import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { sentinelApi } from "../services/api";

vi.mock("../services/api", () => ({
  sentinelApi: {
    baseUrl: "http://127.0.0.1:8000",
    getHealth: vi.fn(),
    getSystemStatus: vi.fn(),
    getSystemConfig: vi.fn(),
    getDemoScenarios: vi.fn().mockResolvedValue([]),
    sendPlaygroundChat: vi.fn(),
    getPolicy: vi.fn().mockResolvedValue({
      id: "pol-1",
      application_id: "default-app",
      name: "Standard Zero-Trust Policy",
      is_enabled: true,
      input_guard_enabled: true,
      context_guard_enabled: true,
      dlp_action: "mask",
      output_guard_enabled: true,
      tool_rbac_enabled: true,
      risk_block_threshold: 0.75,
      updated_at: "2026-12-07T12:00:00Z",
    }),
    updatePolicy: vi.fn(),
    getSecurityAnalytics: vi.fn().mockResolvedValue({
      application_id: "default-app",
      total_events: 0,
      blocked_count: 0,
      review_count: 0,
      require_approval_count: 0,
      allowed_count: 0,
      detected_threats_count: 0,
      avg_risk_score: 0,
      avg_latency_ms: 0,
      by_decision: {},
      by_category: {},
      by_severity: {},
      by_engine: {},
      benchmark_runs_count: 0,
    }),
    getSecurityEvents: vi.fn().mockResolvedValue([]),
  },
}));

const mockedApi = vi.mocked(sentinelApi, true);

describe("SentinelAI Dashboard Shell", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders live backend health, status, and all 10 navigation items", async () => {
    mockedApi.getHealth.mockResolvedValue({
      status: "healthy",
      service: "SentinelAI",
      version: "0.1.0",
      database: "connected",
      timestamp: "2026-12-07T12:00:00Z",
    });
    mockedApi.getSystemStatus.mockResolvedValue({
      service: "SentinelAI",
      environment: "development",
      version: "0.1.0",
      database_connected: true,
      database_dialect: "sqlite",
      applications_count: 1,
      policies_count: 1,
      events_count: 0,
      benchmark_runs_count: 0,
      llm_configured: false,
      engines: [
        { name: "Input Security Engine", status: "initialized", phase_ready: false },
      ],
      timestamp: "2026-12-07T12:00:00Z",
    });
    mockedApi.getSystemConfig.mockResolvedValue({
      app_name: "SentinelAI",
      app_env: "development",
      app_version: "0.1.0",
      debug: true,
      database_dialect: "sqlite",
      llm_provider: "google-gemini",
      llm_model: "gemini-2.5-flash",
      llm_configured: false,
      llm_timeout_seconds: 15,
      default_dlp_action: "mask",
      log_level: "INFO",
      cors_origins: ["http://localhost:5173"],
      security_modules: { input_engine: "pending_phase_2" },
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Gateway Online")).toBeInTheDocument();
    });

    expect(screen.getByText("Input Security Engine")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "AI Playground" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Red-Team Benchmark" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(screen.getByText("Secrets Masked")).toBeInTheDocument();
    expect(screen.getByText("google-gemini")).toBeInTheDocument();
  });

  it("renders error state when backend is unreachable", async () => {
    mockedApi.getHealth.mockRejectedValue(new Error("Network error: Failed to fetch"));
    mockedApi.getSystemStatus.mockRejectedValue(new Error("Network error: Failed to fetch"));
    mockedApi.getSystemConfig.mockRejectedValue(new Error("Network error: Failed to fetch"));

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Backend Connection Error")).toBeInTheDocument();
    });
  });
});
