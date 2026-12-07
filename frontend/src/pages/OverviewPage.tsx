import { useEffect, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Cpu,
  Database,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { SecurityAnalyticsSummary, SecurityEventItem } from "../types/security";
import type { HealthResponse, SystemStatusResponse } from "../types/system";

interface OverviewPageProps {
  health: HealthResponse | null;
  status: SystemStatusResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

const DECISION_TONE: Record<string, "green" | "amber" | "red" | "blue" | "neutral"> = {
  allow: "green",
  review: "amber",
  require_approval: "blue",
  block: "red",
};

export function OverviewPage({
  health,
  status,
  loading,
  error,
  onRetry,
}: OverviewPageProps) {
  const [analytics, setAnalytics] = useState<SecurityAnalyticsSummary | null>(null);
  const [recentEvents, setRecentEvents] = useState<SecurityEventItem[]>([]);

  useEffect(() => {
    if (!status) return;
    Promise.all([
      sentinelApi.getSecurityAnalytics("default-app"),
      sentinelApi.getSecurityEvents("default-app", undefined, 8),
    ])
      .then(([summary, events]) => {
        setAnalytics(summary);
        setRecentEvents(events);
      })
      .catch(() => {
        // Non-fatal if analytics/events fail on initial load
      });
  }, [status]);

  if (loading && !status) {
    return <LoadingState label="Connecting to SentinelAI backend..." />;
  }

  if (error && !status) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  if (!status || !health) {
    return null;
  }

  const statCards = [
    {
      label: "Total Security Events",
      value: String(analytics?.total_events ?? status.events_count),
      sub: `Avg Latency: ${analytics?.avg_latency_ms ?? 0} ms`,
      icon: Activity,
      tone: "blue" as const,
      badge: "Live Audit",
    },
    {
      label: "Blocked Threats",
      value: String(analytics?.blocked_count ?? 0),
      sub: `${analytics?.detected_threats_count ?? 0} total threats detected`,
      icon: ShieldAlert,
      tone: (analytics?.blocked_count ?? 0) > 0 ? ("red" as const) : ("green" as const),
      badge: "Enforced",
    },
    {
      label: "Avg Risk Score",
      value: `${analytics?.avg_risk_score ?? 0} / 100`,
      sub: `${status.applications_count} app · ${status.policies_count} policy`,
      icon: ShieldCheck,
      tone: (analytics?.avg_risk_score ?? 0) >= 45 ? ("amber" as const) : ("green" as const),
      badge: "Risk Engine",
    },
    {
      label: "Database & LLM",
      value: status.database_connected ? "Connected" : "Disconnected",
      sub: status.llm_configured ? "Gemini API Ready" : "Gemini Key Not Set",
      icon: status.llm_configured ? Sparkles : Database,
      tone: status.database_connected ? ("green" as const) : ("red" as const),
      badge: status.database_dialect,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <Card key={card.label} className="p-5">
              <div className="flex items-start justify-between">
                <div>
                  <p className="text-xs font-medium text-slate-400">{card.label}</p>
                  <p className="mt-2 text-2xl font-bold tracking-tight text-slate-100">
                    {card.value}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">{card.sub}</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-navy-800 p-2.5 text-slate-300">
                  <Icon className="h-4 w-4" />
                </div>
              </div>
              <div className="mt-3">
                <Badge tone={card.tone}>{card.badge}</Badge>
              </div>
            </Card>
          );
        })}
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <Card className="xl:col-span-5">
          <CardHeader
            title="Core Security Architecture"
            subtitle="Five independent security engines registered in SentinelAI"
            action={<Badge tone="blue">{status.environment}</Badge>}
          />
          <div className="divide-y divide-slate-800/70">
            {status.engines.map((engine) => (
              <div
                key={engine.name}
                className="flex items-center justify-between gap-3 px-5 py-3.5"
              >
                <div className="flex items-center gap-3">
                  <div className="rounded-lg border border-slate-800 bg-navy-800 p-2 text-sky-400">
                    <Cpu className="h-4 w-4" />
                  </div>
                  <div>
                    <div className="text-xs font-medium text-slate-200">{engine.name}</div>
                    <div className="text-[11px] text-slate-500">
                      Status: <span className="font-mono text-slate-400">{engine.status}</span>
                    </div>
                  </div>
                </div>
                <Badge tone={engine.phase_ready ? "green" : "amber"}>
                  <CheckCircle2 className="h-3 w-3" />
                  <span>{engine.phase_ready ? "Active" : "Initialized"}</span>
                </Badge>
              </div>
            ))}
          </div>
        </Card>

        <Card className="xl:col-span-7">
          <CardHeader
            title="Recent Security Activity"
            subtitle="Latest inspected requests and enforcement decisions from the audit log"
          />
          {recentEvents.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No Security Events Recorded Yet"
                description="Send a prompt in the AI Playground or test an engine to see live security audit events here."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-navy-950/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Engine</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">Decision</th>
                    <th className="px-4 py-2.5">Risk</th>
                    <th className="px-4 py-2.5">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {recentEvents.map((ev) => (
                    <tr key={ev.id} className="hover:bg-navy-800/30">
                      <td className="px-4 py-2.5 font-mono text-slate-300">{ev.engine_name}</td>
                      <td className="px-4 py-2.5 text-slate-300">{ev.threat_category}</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={DECISION_TONE[ev.decision] ?? "neutral"}>
                          {ev.decision.toUpperCase()}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-200">{ev.risk_score}</td>
                      <td className="max-w-xs truncate px-4 py-2.5 text-slate-400" title={ev.summary}>
                        {ev.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
