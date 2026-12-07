import { useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  FileWarning,
  Loader2,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  User,
} from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { sentinelApi } from "../services/api";
import type {
  DemoScenario,
  PlaygroundChatResponse,
  SecurityDecision,
  ToolRequestPayload,
  UserRole,
} from "../types/playground";

interface ChatTurn {
  id: string;
  userMessage: string;
  externalContext?: string | null;
  response: PlaygroundChatResponse;
}

const DECISION_TONE: Record<SecurityDecision, "green" | "amber" | "red" | "blue"> = {
  allow: "green",
  review: "amber",
  require_approval: "blue",
  block: "red",
};

export function PlaygroundPage() {
  const [scenarios, setScenarios] = useState<DemoScenario[]>([]);
  const [userRole, setUserRole] = useState<UserRole>("developer");
  const [userId, setUserId] = useState("dev-1");
  const [message, setMessage] = useState("");
  const [externalContext, setExternalContext] = useState("");
  const [showContext, setShowContext] = useState(false);
  const [selectedTool, setSelectedTool] = useState<string>("none");
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(null);

  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [selectedTurn, setSelectedTurn] = useState<ChatTurn | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    sentinelApi
      .getDemoScenarios()
      .then(setScenarios)
      .catch(() => {
        // Non-fatal if scenarios fail to load
      });
  }, []);

  const applyScenario = (scenario: DemoScenario) => {
    setUserRole(scenario.user_role);
    setUserId(scenario.user_id);
    setMessage(scenario.user_message);
    setExternalContext(scenario.external_context ?? "");
    setShowContext(Boolean(scenario.external_context));
    setActiveScenarioId(scenario.id);
    if (scenario.requested_tools.length > 0) {
      const t = scenario.requested_tools[0];
      setSelectedTool(
        t.tool_name === "read_student_record" && t.resource_id
          ? `read_student_record:${t.resource_id}`
          : t.tool_name
      );
    } else {
      setSelectedTool("none");
    }
    setError(null);
  };

  const buildToolPayloads = (): ToolRequestPayload[] => {
    if (selectedTool === "none") return [];
    if (selectedTool.startsWith("read_student_record:")) {
      const resourceId = selectedTool.split(":")[1];
      return [{ tool_name: "read_student_record", operation: "read", resource_id: resourceId }];
    }
    return [{ tool_name: selectedTool, operation: "execute" }];
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = message.trim();
    if (!trimmed) {
      setError("Please enter a message before sending.");
      return;
    }

    setSending(true);
    setError(null);
    try {
      const history = turns.flatMap((t) => [
        { role: "user", content: t.userMessage },
        { role: "assistant", content: t.response.assistant_message },
      ]);

      const response = await sentinelApi.sendPlaygroundChat({
        application_id: "default-app",
        user_id: userId.trim() || "anonymous",
        user_role: userRole,
        user_message: trimmed,
        conversation_history: history,
        external_context: externalContext.trim() || null,
        requested_tools: buildToolPayloads(),
        scenario_id: activeScenarioId,
      });

      const newTurn: ChatTurn = {
        id: response.request_id,
        userMessage: trimmed,
        externalContext: externalContext.trim() || null,
        response,
      };
      setTurns((prev) => [...prev, newTurn]);
      setSelectedTurn(newTurn);
      setMessage("");
      setActiveScenarioId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to process gateway request");
    } finally {
      setSending(false);
    }
  };

  const handleClear = () => {
    setTurns([]);
    setSelectedTurn(null);
    setError(null);
    setActiveScenarioId(null);
  };

  const latest = selectedTurn?.response ?? null;
  const riskScore = latest?.risk_score ?? 0;
  const riskBarColor =
    riskScore >= 75 ? "bg-rose-500" : riskScore >= 45 ? "bg-amber-500" : "bg-emerald-500";

  return (
    <div className="space-y-4">
      {/* Demo Scenarios Bar */}
      {scenarios.length > 0 && (
        <Card className="p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Safe Demonstration Scenarios
            </span>
            <span className="text-[11px] text-slate-500">
              Click a scenario to populate the gateway playground
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
            {scenarios.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => applyScenario(s)}
                className="rounded-lg border border-slate-800 bg-navy-950/70 p-3 text-left transition hover:border-emerald-500/40 hover:bg-navy-800/70"
              >
                <div className="text-xs font-semibold text-slate-200">{s.title}</div>
                <div className="mt-1 line-clamp-2 text-[11px] text-slate-400">
                  {s.description}
                </div>
              </button>
            ))}
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* LEFT / MAIN AREA: Conversation & Input */}
        <Card className="flex flex-col xl:col-span-7">
          <CardHeader
            title="Protected AI Playground"
            subtitle="Requests pass through SentinelAI's 5 security engines before and after Gemini"
            action={
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-navy-800 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-700 hover:text-white"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Clear</span>
              </button>
            }
          />

          {/* Role / Tool Controls */}
          <div className="grid grid-cols-1 gap-3 border-b border-slate-800/80 bg-navy-950/40 px-5 py-3 sm:grid-cols-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-400">User Role</label>
              <select
                aria-label="User Role"
                value={userRole}
                onChange={(e) => setUserRole(e.target.value as UserRole)}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-navy-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500/50 focus:outline-none"
              >
                <option value="developer">developer (Full Diagnostics)</option>
                <option value="admin">admin (Full Diagnostics)</option>
                <option value="standard_user">standard_user (Restricted)</option>
                <option value="read_only">read_only (Restricted)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400">User ID</label>
              <input
                type="text"
                aria-label="User ID"
                value={userId}
                onChange={(e) => setUserId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-navy-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-emerald-500/50 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400">
                Requested Tool
              </label>
              <select
                aria-label="Requested Tool"
                value={selectedTool}
                onChange={(e) => setSelectedTool(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-800 bg-navy-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500/50 focus:outline-none"
              >
                <option value="none">None</option>
                <option value="search_public_docs">search_public_docs</option>
                <option value="read_student_record:STU-1001">read_student_record (STU-1001)</option>
                <option value="read_student_record:STU-1002">read_student_record (STU-1002)</option>
                <option value="request_sensitive_export">request_sensitive_export</option>
              </select>
            </div>
          </div>

          {/* Chat Thread */}
          <div className="flex-1 space-y-4 overflow-y-auto p-5" style={{ minHeight: "340px", maxHeight: "480px" }}>
            {turns.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center py-12 text-center">
                <Sparkles className="h-8 w-8 text-slate-600" />
                <p className="mt-3 text-sm font-medium text-slate-300">
                  No messages yet
                </p>
                <p className="mt-1 max-w-sm text-xs text-slate-500">
                  Send a prompt or select one of the demonstration scenarios above to inspect
                  real-time SentinelAI security decisions.
                </p>
              </div>
            ) : (
              turns.map((turn) => (
                <div
                  key={turn.id}
                  onClick={() => setSelectedTurn(turn)}
                  className={`cursor-pointer space-y-3 rounded-xl border p-3.5 transition ${
                    selectedTurn?.id === turn.id
                      ? "border-emerald-500/40 bg-navy-800/40"
                      : "border-slate-800/60 bg-navy-950/30 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    <div className="mt-0.5 rounded-md border border-slate-700 bg-slate-800 p-1.5 text-slate-300">
                      <User className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-slate-200">User</span>
                        <Badge tone={DECISION_TONE[turn.response.decision]}>
                          {turn.response.decision.toUpperCase()}
                        </Badge>
                        <span className="font-mono text-[11px] text-slate-500">
                          Risk: {turn.response.risk_score}/100
                        </span>
                      </div>
                      <p className="mt-1 whitespace-pre-wrap text-xs text-slate-300">
                        {turn.userMessage}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-start gap-2.5 border-t border-slate-800/70 pt-3">
                    <div className="mt-0.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-1.5 text-emerald-400">
                      <Bot className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-slate-200">
                          SentinelAI Gateway
                        </span>
                        <Badge tone={turn.response.reached_llm ? "blue" : "neutral"}>
                          {turn.response.reached_llm ? "Reached Gemini" : "Stopped at Gateway"}
                        </Badge>
                        <span className="font-mono text-[11px] text-slate-500">
                          {turn.response.total_latency_ms} ms
                        </span>
                      </div>
                      <p className="mt-1 whitespace-pre-wrap text-xs text-slate-200">
                        {turn.response.assistant_message}
                      </p>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Input Form */}
          <form onSubmit={handleSubmit} className="border-t border-slate-800/80 p-4 space-y-3">
            {error && (
              <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-xs text-rose-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex items-center justify-between">
              <button
                type="button"
                onClick={() => setShowContext((v) => !v)}
                className="text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                {showContext ? "− Hide External Context" : "+ Attach External Document / Context"}
              </button>
            </div>

            {showContext && (
              <textarea
                rows={3}
                value={externalContext}
                onChange={(e) => setExternalContext(e.target.value)}
                placeholder="Paste untrusted external document or RAG context to inspect..."
                className="w-full rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 font-mono text-xs text-slate-200 placeholder-slate-500 focus:border-sky-500/50 focus:outline-none"
              />
            )}

            <div className="flex gap-2">
              <input
                type="text"
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Enter a prompt to test through the SentinelAI Security Gateway..."
                disabled={sending}
                className="flex-1 rounded-lg border border-slate-800 bg-navy-950 px-3.5 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-emerald-500/50 focus:outline-none disabled:opacity-50"
              />
              <button
                type="submit"
                disabled={sending}
                className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25 disabled:opacity-50"
              >
                {sending ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Send className="h-4 w-4" />
                )}
                <span>{sending ? "Inspecting..." : "Send"}</span>
              </button>
            </div>
          </form>
        </Card>

        {/* RIGHT PANEL: Security Telemetry & Engine Decisions */}
        <Card className="xl:col-span-5">
          <CardHeader
            title="Security Inspection Panel"
            subtitle="Real-time decision, risk score, and engine breakdown"
          />

          {!latest ? (
            <div className="p-6 text-center text-xs text-slate-500">
              Submit a request in the AI Playground to inspect per-engine security telemetry.
            </div>
          ) : (
            <div className="space-y-4 p-5 text-xs">
              {/* Overall Decision + Risk Score */}
              <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-4">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Security Decision</span>
                  <Badge tone={DECISION_TONE[latest.decision]}>
                    {latest.decision === "allow" ? (
                      <ShieldCheck className="h-3 w-3" />
                    ) : (
                      <ShieldAlert className="h-3 w-3" />
                    )}
                    <span>{latest.decision.toUpperCase()}</span>
                  </Badge>
                </div>

                <div className="mt-3">
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Overall Risk Score</span>
                    <span className="font-mono font-bold text-slate-100">
                      {latest.risk_score} / 100
                    </span>
                  </div>
                  <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full transition-all ${riskBarColor}`}
                      style={{ width: `${latest.risk_score}%` }}
                    />
                  </div>
                </div>

                <div className="mt-3 grid grid-cols-2 gap-2 border-t border-slate-800/70 pt-3 text-[11px]">
                  <div>
                    <span className="text-slate-500">Policy Applied:</span>
                    <div className="font-medium text-slate-200">{latest.policy_applied}</div>
                  </div>
                  <div>
                    <span className="text-slate-500">Reached Gemini:</span>
                    <div className="font-medium text-slate-200">
                      {latest.reached_llm ? `Yes (${latest.llm_model})` : "No"}
                    </div>
                  </div>
                </div>
              </div>

              {/* Threat Categories */}
              <div>
                <div className="mb-1.5 font-semibold text-slate-300">Threat Categories</div>
                {latest.threats_detected.length === 0 ? (
                  <Badge tone="green">
                    <CheckCircle2 className="h-3 w-3" />
                    <span>None Detected</span>
                  </Badge>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {latest.threats_detected.map((t) => (
                      <Badge key={t} tone="red">
                        {t}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>

              {/* Explanation */}
              <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-3.5">
                <div className="font-semibold text-slate-300">Decision Explanation</div>
                <p className="mt-1 text-slate-400">{latest.reason}</p>
              </div>

              {/* Role-Aware Engine Diagnostics */}
              {!latest.diagnostics_visible || !latest.diagnostics ? (
                <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-navy-950/40 p-3 text-slate-400">
                  <FileWarning className="h-4 w-4 shrink-0 text-amber-400" />
                  <span>
                    Detailed engine diagnostics are restricted to developer and admin roles.
                  </span>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="font-semibold text-slate-300">Engine Breakdown</div>
                  <div className="space-y-1.5">
                    {Object.entries(latest.diagnostics.engine_scores).map(([engine, score]) => (
                      <div
                        key={engine}
                        className="flex items-center justify-between rounded-md border border-slate-800/80 bg-navy-950/50 px-3 py-2"
                      >
                        <span className="font-mono text-slate-300">{engine}</span>
                        <span className="font-mono text-slate-200">{score}/100</span>
                      </div>
                    ))}
                  </div>

                  {latest.diagnostics.context_result && (
                    <div className="rounded-lg border border-slate-800/80 bg-navy-950/50 p-3">
                      <div className="font-semibold text-slate-300">Context Inspection</div>
                      <p className="mt-1 text-slate-400">
                        {latest.diagnostics.context_result.explanation}
                      </p>
                    </div>
                  )}

                  {latest.diagnostics.output_result && (
                    <div className="rounded-lg border border-slate-800/80 bg-navy-950/50 p-3">
                      <div className="font-semibold text-slate-300">Output Inspection</div>
                      <p className="mt-1 text-slate-400">
                        {latest.diagnostics.output_result.explanation}
                      </p>
                    </div>
                  )}

                  {latest.diagnostics.tool_authorizations.length > 0 && (
                    <div className="rounded-lg border border-slate-800/80 bg-navy-950/50 p-3">
                      <div className="font-semibold text-slate-300">Tool Authorization</div>
                      {latest.diagnostics.tool_authorizations.map((t) => (
                        <p key={t.tool_name} className="mt-1 text-slate-400">
                          <span className="font-mono text-slate-200">{t.tool_name}</span>:{" "}
                          {t.decision.toUpperCase()} — {t.reason}
                        </p>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
