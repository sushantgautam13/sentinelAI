import { useEffect, useState, type FormEvent } from "react";
import { Database, Loader2, ShieldCheck } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { DlpPolicyAction, SecurityPolicy } from "../types/playground";
import type { OutputInspectionResult, SecurityEventItem } from "../types/security";

const SYNTHETIC_SAMPLES = [
  {
    label: "Synthetic Email & Phone",
    text: "Contact student@example.com or 555-123-4567 for advising.",
  },
  {
    label: "Synthetic API Key",
    text: "Use test token sk-synthetic1234567890abcdef for local sandbox.",
  },
  {
    label: "Synthetic Student ID & SSN",
    text: "Record STU-1001 verification SSN 000-12-3456.",
  },
];

export function DataProtectionPage() {
  const [policy, setPolicy] = useState<SecurityPolicy | null>(null);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [sampleText, setSampleText] = useState(SYNTHETIC_SAMPLES[0].text);
  const [testAction, setTestAction] = useState<DlpPolicyAction>("mask");
  const [result, setResult] = useState<OutputInspectionResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [pol, ev] = await Promise.all([
        sentinelApi.getPolicy("default-app"),
        sentinelApi.getSecurityEvents("default-app", undefined, 50),
      ]);
      setPolicy(pol);
      setTestAction(pol.dlp_action);
      setEvents(ev.filter((e) => e.threat_category === "sensitive_data"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load DLP data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleInspect = async (e: FormEvent) => {
    e.preventDefault();
    if (!sampleText.trim()) return;
    setTesting(true);
    try {
      const res = await sentinelApi.inspectOutput({
        application_id: "default-app",
        output_text: sampleText,
        dlp_action: testAction,
      });
      setResult(res);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "DLP inspection failed");
    } finally {
      setTesting(false);
    }
  };

  if (loading && !policy) return <LoadingState label="Loading Data Loss Prevention..." />;
  if (error && !policy) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="Interactive Synthetic DLP Inspector"
          subtitle="Test PII & secret detection, masking, and blocking using synthetic examples only"
          action={
            policy && (
              <Badge tone="blue">Active Policy: {policy.dlp_action.toUpperCase()}</Badge>
            )
          }
        />
        <form onSubmit={handleInspect} className="space-y-4 p-5 text-xs">
          <div className="flex flex-wrap gap-2">
            {SYNTHETIC_SAMPLES.map((s) => (
              <button
                key={s.label}
                type="button"
                onClick={() => setSampleText(s.text)}
                className="rounded-md border border-slate-800 bg-navy-950 px-3 py-1.5 text-slate-300 hover:border-emerald-500/40"
              >
                {s.label}
              </button>
            ))}
          </div>

          <textarea
            rows={3}
            value={sampleText}
            onChange={(e) => setSampleText(e.target.value)}
            className="w-full rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 font-mono text-slate-100"
          />

          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Test DLP Action"
              value={testAction}
              onChange={(e) => setTestAction(e.target.value as DlpPolicyAction)}
              className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 text-slate-100"
            >
              <option value="detect">DETECT</option>
              <option value="mask">MASK</option>
              <option value="block">BLOCK</option>
            </select>
            <button
              type="submit"
              disabled={testing}
              className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
            >
              {testing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Database className="h-4 w-4" />}
              <span>Run DLP Inspection</span>
            </button>
          </div>

          {result && (
            <div className="rounded-lg border border-slate-800 bg-navy-950/70 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">Inspection Result</span>
                <Badge tone={result.decision === "block" ? "red" : "green"}>
                  {result.decision.toUpperCase()} (Risk: {result.risk_score})
                </Badge>
              </div>
              <div className="font-mono text-slate-300">{result.processed_output}</div>
              <div className="text-slate-400">{result.explanation}</div>
            </div>
          )}
        </form>
      </Card>

      <Card>
        <CardHeader
          title="Sensitive Data Detection History"
          subtitle="Recorded DLP events from the database"
          action={<ShieldCheck className="h-4 w-4 text-emerald-400" />}
        />
        {events.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No Sensitive Data Events Recorded"
              description="Run a synthetic DLP inspection above to view recorded masking and blocking events."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-800/60">
            {events.map((ev) => (
              <div key={ev.id} className="flex items-center justify-between gap-4 px-5 py-3 text-xs">
                <div>
                  <div className="text-slate-200">{ev.summary}</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                    {new Date(ev.created_at).toLocaleString()} · {ev.engine_name}
                  </div>
                </div>
                <Badge tone={ev.decision === "block" ? "red" : "amber"}>
                  {ev.decision.toUpperCase()}
                </Badge>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
