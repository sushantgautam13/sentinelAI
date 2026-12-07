import {
  CheckCircle2,
  Cpu,
  Database,
  Layers,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/StatusStates";
import type { HealthResponse, SystemStatusResponse } from "../types/system";

interface OverviewPageProps {
  health: HealthResponse | null;
  status: SystemStatusResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

export function OverviewPage({
  health,
  status,
  loading,
  error,
  onRetry,
}: OverviewPageProps) {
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
      label: "Database Status",
      value: status.database_connected ? "Connected" : "Disconnected",
      sub: `Dialect: ${status.database_dialect}`,
      icon: Database,
      tone: status.database_connected ? ("green" as const) : ("red" as const),
    },
    {
      label: "Protected Applications",
      value: String(status.applications_count),
      sub: `${status.policies_count} active policy profile(s)`,
      icon: Layers,
      tone: "blue" as const,
    },
    {
      label: "Security Events Logged",
      value: String(status.events_count),
      sub: "Live database audit trail",
      icon: ShieldCheck,
      tone: "neutral" as const,
    },
    {
      label: "LLM Provider",
      value: status.llm_configured ? "Configured" : "Not Configured",
      sub: "Google Gemini (Env)",
      icon: Sparkles,
      tone: status.llm_configured ? ("green" as const) : ("amber" as const),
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
                <Badge tone={card.tone}>{card.label === "LLM Provider" && !status.llm_configured ? "Awaiting API Key" : "Verified"}</Badge>
              </div>
            </Card>
          );
        })}
      </div>

      <Card>
        <CardHeader
          title="Core Security Architecture"
          subtitle="Five independent security engines registered in the SentinelAI gateway"
          action={<Badge tone="blue">{status.environment}</Badge>}
        />
        <div className="divide-y divide-slate-800/70">
          {status.engines.map((engine) => (
            <div
              key={engine.name}
              className="flex flex-col justify-between gap-3 px-5 py-3.5 sm:flex-row sm:items-center"
            >
              <div className="flex items-center gap-3">
                <div className="rounded-lg border border-slate-800 bg-navy-800 p-2 text-sky-400">
                  <Cpu className="h-4 w-4" />
                </div>
                <div>
                  <div className="text-sm font-medium text-slate-200">{engine.name}</div>
                  <div className="text-xs text-slate-500">
                    Status: <span className="font-mono text-slate-400">{engine.status}</span>
                  </div>
                </div>
              </div>
              <Badge tone={engine.phase_ready ? "green" : "amber"}>
                <CheckCircle2 className="h-3 w-3" />
                <span>{engine.phase_ready ? "Active" : "Foundation Ready (Phase 2)"}</span>
              </Badge>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
