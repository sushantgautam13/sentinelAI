import { Lock, Server } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/StatusStates";
import type { SystemConfigResponse } from "../types/system";

interface SettingsPageProps {
  config: SystemConfigResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

export function SettingsPage({
  config,
  loading,
  error,
  onRetry,
}: SettingsPageProps) {
  if (loading && !config) {
    return <LoadingState label="Loading system configuration..." />;
  }

  if (error && !config) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  if (!config) {
    return null;
  }

  const rows = [
    { label: "Application Name", value: config.app_name },
    { label: "Environment", value: config.app_env },
    { label: "Version", value: config.app_version },
    { label: "Database Dialect", value: config.database_dialect },
    { label: "LLM Provider", value: config.llm_provider },
    { label: "LLM Model", value: config.llm_model },
    { label: "Default DLP Action", value: config.default_dlp_action },
    { label: "Log Level", value: config.log_level },
  ];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="System Configuration"
          subtitle="Read-only view from GET /api/v1/system/config (secrets are never exposed)"
          action={
            <Badge tone="green">
              <Lock className="h-3 w-3" />
              <span>Secrets Masked</span>
            </Badge>
          }
        />
        <div className="grid grid-cols-1 gap-4 p-5 sm:grid-cols-2">
          {rows.map((row) => (
            <div
              key={row.label}
              className="rounded-lg border border-slate-800/80 bg-navy-950/60 px-4 py-3"
            >
              <div className="text-xs text-slate-400">{row.label}</div>
              <div className="mt-1 font-mono text-sm font-medium text-slate-100">
                {row.value}
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader
          title="Allowed CORS Origins"
          subtitle="Configured frontend origins permitted to access the security gateway"
          action={<Server className="h-4 w-4 text-slate-400" />}
        />
        <div className="flex flex-wrap gap-2 p-5">
          {config.cors_origins.map((origin) => (
            <Badge key={origin} tone="blue">
              <span className="font-mono">{origin}</span>
            </Badge>
          ))}
        </div>
      </Card>
    </div>
  );
}
