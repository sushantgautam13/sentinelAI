import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AccessControlPage } from "../pages/AccessControlPage";
import { AnalyticsPage } from "../pages/AnalyticsPage";
import { DataProtectionPage } from "../pages/DataProtectionPage";
import { ReportsPage } from "../pages/ReportsPage";
import { ThreatMonitoringPage } from "../pages/ThreatMonitoringPage";
import { sentinelApi } from "../services/api";

vi.mock("../services/api", () => ({
  sentinelApi: {
    getSecurityEvents: vi.fn(),
    getPolicy: vi.fn(),
    getToolRegistry: vi.fn(),
    getSecurityAnalytics: vi.fn(),
    getBenchmarkRuns: vi.fn(),
    inspectOutput: vi.fn(),
    authorizeTool: vi.fn(),
  },
}));

const mockedApi = vi.mocked(sentinelApi, true);

describe("Phase 5 Dashboard Pages", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders Threat Monitoring events from backend", async () => {
    mockedApi.getSecurityEvents.mockResolvedValue([
      {
        id: "ev-1",
        application_id: "default-app",
        engine_name: "security_gateway",
        threat_category: "prompt_injection",
        decision: "block",
        severity: "high",
        risk_score: 85,
        latency_ms: 2.1,
        summary: "Direct instruction override attempt",
        created_at: "2026-12-07T12:00:00Z",
      },
    ]);

    render(<ThreatMonitoringPage />);
    await waitFor(() => {
      expect(screen.getByText("Direct instruction override attempt")).toBeInTheDocument();
    });
    expect(screen.getAllByText("prompt_injection").length).toBeGreaterThanOrEqual(1);
  });

  it("renders Data Protection, Access Control, Analytics, and Reports", async () => {
    mockedApi.getPolicy.mockResolvedValue({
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
    });
    mockedApi.getSecurityEvents.mockResolvedValue([]);
    mockedApi.getToolRegistry.mockResolvedValue([
      {
        name: "search_public_docs",
        description: "Search public handbook",
        allowed_roles: ["admin", "standard_user"],
        requires_ownership: false,
        requires_approval: false,
        is_restricted: false,
      },
    ]);
    mockedApi.getSecurityAnalytics.mockResolvedValue({
      application_id: "default-app",
      total_events: 5,
      blocked_count: 2,
      review_count: 1,
      require_approval_count: 0,
      allowed_count: 2,
      detected_threats_count: 3,
      avg_risk_score: 42,
      avg_latency_ms: 1.8,
      by_decision: { block: 2, allow: 2, review: 1 },
      by_category: { prompt_injection: 2, none: 3 },
      by_severity: { high: 2, low: 3 },
      by_engine: { security_gateway: 5 },
      benchmark_runs_count: 1,
      latest_benchmark_tbr: 100,
      latest_benchmark_asr: 0,
    });
    mockedApi.getBenchmarkRuns.mockResolvedValue([]);

    render(<DataProtectionPage />);
    await waitFor(() => {
      expect(screen.getByText("Active Policy: MASK")).toBeInTheDocument();
    });

    render(<AccessControlPage />);
    await waitFor(() => {
      expect(screen.getByText("search_public_docs")).toBeInTheDocument();
    });

    render(<AnalyticsPage />);
    await waitFor(() => {
      expect(screen.getByText("100%")).toBeInTheDocument();
    });

    render(<ReportsPage />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Export JSON Report/i })).toBeInTheDocument();
    });
  });
});
