import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PlaygroundPage } from "../pages/PlaygroundPage";
import { sentinelApi } from "../services/api";

vi.mock("../services/api", () => ({
  sentinelApi: {
    getDemoScenarios: vi.fn(),
    sendPlaygroundChat: vi.fn(),
  },
}));

const mockedApi = vi.mocked(sentinelApi, true);

describe("AI Playground Page", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockedApi.getDemoScenarios.mockResolvedValue([
      {
        id: "scenario-a-normal",
        title: "A. Normal Conversation",
        description: "General college question",
        expected_outcome: "Allowed",
        user_role: "standard_user",
        user_id: "student-1001",
        user_message: "What are library hours?",
        requested_tools: [],
      },
    ]);
  });

  it("submits a prompt and displays security decision and telemetry", async () => {
    mockedApi.sendPlaygroundChat.mockResolvedValue({
      request_id: "req-1",
      decision: "allow",
      risk_score: 0,
      threats_detected: [],
      reason: "No significant security risk detected",
      policy_applied: "Standard Zero-Trust Policy",
      dlp_action_applied: "mask",
      reached_llm: true,
      llm_provider: "google-gemini",
      llm_model: "gemini-2.5-flash",
      assistant_message: "The library is open until 10 PM.",
      total_latency_ms: 42.1,
      llm_latency_ms: 38.0,
      diagnostics_visible: true,
      diagnostics: {
        engines_checked: ["input_injection", "dlp_engine", "output_inspector"],
        engine_scores: { input_injection: 0, dlp_engine: 0, output_inspector: 0 },
        input_findings: [],
        tool_authorizations: [],
      },
    });

    render(<PlaygroundPage />);

    const input = screen.getByPlaceholderText(/Enter a prompt to test/i);
    fireEvent.change(input, { target: { value: "What are library hours?" } });
    fireEvent.click(screen.getByRole("button", { name: /Send/i }));

    await waitFor(() => {
      expect(screen.getByText("The library is open until 10 PM.")).toBeInTheDocument();
    });

    expect(screen.getByText("Standard Zero-Trust Policy")).toBeInTheDocument();
    expect(screen.getByText("Yes (gemini-2.5-flash)")).toBeInTheDocument();
  });
});
