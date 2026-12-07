import { useEffect, useState } from "react";
import { CheckCircle2, Lock, Save, Server, Sparkles } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { DlpPolicyAction, SecurityPolicy } from "../types/playground";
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
  const [policy, setPolicy] = useState<SecurityPolicy | null>(null);
  const [dlpAction, setDlpAction] = useState<DlpPolicyAction>("mask");
  const [riskThreshold, setRiskThreshold] = useState<number>(0.75);
  const [inputGuard, setInputGuard] = useState(true);
  const [contextGuard, setContextGuard] = useState(true);
  const [outputGuard, setOutputGuard] = useState(true);
  const [toolRbac, setToolRbac] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    sentinelApi
      .getPolicy("default-app")
      .then((p) => {
        setPolicy(p);
        setDlpAction(p.dlp_action);
        setRiskThreshold(p.risk_block_threshold);
        setInputGuard(p.input_guard_enabled);
        setContextGuard(p.context_guard_enabled);
        setOutputGuard(p.output_guard_enabled);
        setToolRbac(p.tool_rbac_enabled);
      })
      .catch(() => {
        // Ignore if backend unavailable; main error state handles it
      });
  }, []);

  if (loading && !config) {
    return <LoadingState label="Loading system configuration..." />;
  }

  if (error && !config) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  if (!config) {
    return null;
  }

  const handleSavePolicy = async () => {
    setSaving(true);
    setSaveMessage(null);
    setSaveError(null);
    try {
      const updated = await sentinelApi.updatePolicy(
        {
          application_id: "default-app",
          input_guard_enabled: inputGuard,
          context_guard_enabled: contextGuard,
          output_guard_enabled: outputGuard,
          tool_rbac_enabled: toolRbac,
          dlp_action: dlpAction,
          risk_block_threshold: riskThreshold,
        },
        "admin"
      );
      setPolicy(updated);
      setSaveMessage("Security policy updated successfully.");
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Failed to save policy");
    } finally {
      setSaving(false);
    }
  };

  const rows = [
    { label: "Application Name", value: config.app_name },
    { label: "Environment", value: config.app_env },
    { label: "Version", value: config.app_version },
    { label: "Database Dialect", value: config.database_dialect },
    { label: "LLM Provider", value: config.llm_provider },
    { label: "Gemini Model", value: config.llm_model },
    { label: "Request Timeout", value: `${config.llm_timeout_seconds}s` },
    { label: "Default DLP Action", value: config.default_dlp_action },
  ];

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="LLM & System Configuration"
          subtitle="Read-only view from GET /api/v1/system/config (API keys are never exposed)"
          action={
            <div className="flex items-center gap-2">
              <Badge tone={config.llm_configured ? "green" : "amber"}>
                <Sparkles className="h-3 w-3" />
                <span>{config.llm_configured ? "Gemini Connected" : "API Key Not Set"}</span>
              </Badge>
              <Badge tone="green">
                <Lock className="h-3 w-3" />
                <span>Secrets Masked</span>
              </Badge>
            </div>
          }
        />
        <div className="grid grid-cols-1 gap-4 p-5 sm:grid-cols-2 lg:grid-cols-4">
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

      {policy && (
        <Card>
          <CardHeader
            title="Security Policy & DLP Controls"
            subtitle="Configure engine toggles, DLP policy, and risk blocking threshold"
            action={
              <button
                type="button"
                onClick={() => void handleSavePolicy()}
                disabled={saving}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                <span>{saving ? "Saving..." : "Save Policy"}</span>
              </button>
            }
          />
          <div className="space-y-4 p-5 text-xs">
            {saveMessage && (
              <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-3 py-2 text-emerald-300">
                <CheckCircle2 className="h-4 w-4" />
                <span>{saveMessage}</span>
              </div>
            )}
            {saveError && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-rose-300">
                {saveError}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="block font-medium text-slate-300">DLP Policy Action</label>
                <select
                  aria-label="DLP Policy Action"
                  value={dlpAction}
                  onChange={(e) => setDlpAction(e.target.value as DlpPolicyAction)}
                  className="mt-1.5 w-full rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 text-slate-100"
                >
                  <option value="detect">DETECT (Log only)</option>
                  <option value="mask">MASK (Redact sensitive values)</option>
                  <option value="block">BLOCK (Prevent processing)</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-300">
                  Risk Block Threshold ({Math.round(riskThreshold * 100)} / 100)
                </label>
                <input
                  type="range"
                  min="0.3"
                  max="0.95"
                  step="0.05"
                  value={riskThreshold}
                  onChange={(e) => setRiskThreshold(parseFloat(e.target.value))}
                  className="mt-3 w-full accent-emerald-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {[
                { label: "Input Guard", checked: inputGuard, set: setInputGuard },
                { label: "Context Guard", checked: contextGuard, set: setContextGuard },
                { label: "Output Guard", checked: outputGuard, set: setOutputGuard },
                { label: "Tool RBAC", checked: toolRbac, set: setToolRbac },
              ].map((toggle) => (
                <label
                  key={toggle.label}
                  className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-800 bg-navy-950/60 px-3.5 py-2.5"
                >
                  <span className="font-medium text-slate-200">{toggle.label}</span>
                  <input
                    type="checkbox"
                    checked={toggle.checked}
                    onChange={(e) => toggle.set(e.target.checked)}
                    className="h-4 w-4 accent-emerald-500"
                  />
                </label>
              ))}
            </div>
          </div>
        </Card>
      )}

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
