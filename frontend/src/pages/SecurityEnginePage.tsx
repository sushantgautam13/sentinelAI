import { useEffect, useState } from "react";
import { CheckCircle2, Cpu, RefreshCw } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { SecurityAnalyticsSummary, SecurityEventItem } from "../types/security";
import type { SystemStatusResponse } from "../types/system";

const ENGINE_CAPABILITIES: Record<string, { checks: string[]; module: string }> = {
  "Input Security Engine": {
    module: "injection_detector.py + jailbreak_detector.py",
    checks: [
      "Direct prompt injection & instruction overrides",
      "System delimiter spoofing (<|im_start|>system, [SYSTEM])",
      "Jailbreak personas (DAN, safety-free roleplay)",
      "Optional Gemini semantic classification with fail-safe",
    ],
  },
  "Context Security Engine": {
    module: "context_inspector.py",
    checks: [
      "Indirect prompt injection in uploaded/retrieved docs",
      "Hidden HTML comment & exfiltration directives",
      "Untrusted data isolation via explicit boundary tags",
    ],
  },
  "Data Loss Prevention Engine": {
    module: "dlp_engine.py",
    checks: [
      "Email addresses, phone numbers, SSNs & student IDs",
      "API keys & secrets (sk-, AIza, ghp_, AKIA, private keys)",
      "Configurable DETECT, MASK, and BLOCK policies",
    ],
  },
  "Tool Permission Engine": {
    module: "tool_permissions.py",
    checks: [
      "Backend-enforced RBAC (admin, developer, standard_user, read_only)",
      "Resource ownership checks on fictional student records",
      "Human approval gate for restricted operations",
    ],
  },
  "Output Security Engine": {
    module: "output_inspector.py",
    checks: [
      "Post-generation PII and secret leakage inspection",
      "Internal prompt delimiter & confidential marker detection",
      "Response masking or full blocking before user delivery",
    ],
  },
};

export function SecurityEnginePage() {
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [analytics, setAnalytics] = useState<SecurityAnalyticsSummary | null>(null);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, an, ev] = await Promise.all([
        sentinelApi.getSystemStatus(),
        sentinelApi.getSecurityAnalytics("default-app"),
        sentinelApi.getSecurityEvents("default-app", undefined, 25),
      ]);
      setStatus(st);
      setAnalytics(an);
      setEvents(ev);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load security engines");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading && !status) return <LoadingState label="Loading security engine telemetry..." />;
  if (error && !status) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!status) return null;

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="Five Core Security Engines"
          subtitle="Live status, inspection scope, and recent enforcement activity"
          action={
            <button
              type="button"
              onClick={() => void load()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-navy-800 px-3 py-1.5 text-xs text-slate-300 hover:text-white"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Refresh</span>
            </button>
          }
        />
        <div className="grid grid-cols-1 gap-4 p-5 lg:grid-cols-2">
          {status.engines.map((eng) => {
            const meta = ENGINE_CAPABILITIES[eng.name];
            return (
              <div
                key={eng.name}
                className="rounded-xl border border-slate-800/80 bg-navy-950/60 p-4"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <div className="rounded-lg border border-slate-800 bg-navy-800 p-2 text-sky-400">
                      <Cpu className="h-4 w-4" />
                    </div>
                    <div>
                      <div className="text-sm font-semibold text-slate-100">{eng.name}</div>
                      {meta && (
                        <div className="font-mono text-[11px] text-slate-500">{meta.module}</div>
                      )}
                    </div>
                  </div>
                  <Badge tone={eng.phase_ready ? "green" : "amber"}>
                    <CheckCircle2 className="h-3 w-3" />
                    <span>{eng.status.toUpperCase()}</span>
                  </Badge>
                </div>
                {meta && (
                  <ul className="mt-3 space-y-1 text-xs text-slate-400">
                    {meta.checks.map((c) => (
                      <li key={c}>• {c}</li>
                    ))}
                  </ul>
                )}
              </div>
            );
          })}
        </div>
      </Card>

      {analytics && (
        <Card>
          <CardHeader
            title="Gateway & Engine Activity Counts"
            subtitle={`Total logged events: ${analytics.total_events} · Latest events shown: ${events.length}`}
          />
          <div className="flex flex-wrap gap-3 p-5">
            {Object.entries(analytics.by_engine).length === 0 ? (
              <span className="text-xs text-slate-500">No engine activity recorded yet.</span>
            ) : (
              Object.entries(analytics.by_engine).map(([engine, count]) => (
                <div
                  key={engine}
                  className="rounded-lg border border-slate-800 bg-navy-950/70 px-4 py-2.5 text-xs"
                >
                  <div className="font-mono text-slate-400">{engine}</div>
                  <div className="mt-1 text-lg font-bold text-slate-100">{count} events</div>
                </div>
              ))
            )}
          </div>
        </Card>
      )}
    </div>
  );
}
