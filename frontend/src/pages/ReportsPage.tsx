import { useEffect, useState } from "react";
import { Download, FileText } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { BenchmarkRunSummary } from "../types/benchmark";
import type { SecurityAnalyticsSummary } from "../types/security";

export function ReportsPage() {
  const [analytics, setAnalytics] = useState<SecurityAnalyticsSummary | null>(null);
  const [runs, setRuns] = useState<BenchmarkRunSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [an, runList] = await Promise.all([
        sentinelApi.getSecurityAnalytics("default-app"),
        sentinelApi.getBenchmarkRuns("default-app"),
      ]);
      setAnalytics(an);
      setRuns(runList);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load report data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading && !analytics) return <LoadingState label="Generating security report..." />;
  if (error && !analytics) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!analytics) return null;

  const downloadJson = () => {
    const payload = {
      generated_at: new Date().toISOString(),
      platform: "SentinelAI",
      analytics,
      benchmark_runs: runs,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinelai-security-report.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const latestRun = runs[0] ?? null;

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="SentinelAI Security & Benchmark Report"
          subtitle="Live experimental metrics compiled from stored security events and SentinelBench runs"
          action={
            <button
              type="button"
              onClick={downloadJson}
              className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export JSON Report</span>
            </button>
          }
        />
        <div className="grid grid-cols-1 gap-4 p-5 text-xs sm:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-4 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-slate-200">
              <FileText className="h-4 w-4 text-sky-400" />
              <span>Gateway Audit Summary</span>
            </div>
            <div className="flex justify-between text-slate-400">
              <span>Total Events Logged</span>
              <span className="font-mono text-slate-100">{analytics.total_events}</span>
            </div>
            <div className="flex justify-between text-slate-400">
              <span>Blocked Requests</span>
              <span className="font-mono text-rose-400">{analytics.blocked_count}</span>
            </div>
            <div className="flex justify-between text-slate-400">
              <span>Average Risk Score</span>
              <span className="font-mono text-slate-100">{analytics.avg_risk_score} / 100</span>
            </div>
            <div className="flex justify-between text-slate-400">
              <span>Average Processing Latency</span>
              <span className="font-mono text-slate-100">{analytics.avg_latency_ms} ms</span>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-navy-950/60 p-4 space-y-2">
            <div className="flex items-center justify-between font-semibold text-slate-200">
              <span>Latest SentinelBench Result</span>
              <Badge tone={latestRun ? "green" : "amber"}>
                {latestRun ? latestRun.status.toUpperCase() : "NO RUNS"}
              </Badge>
            </div>
            {latestRun ? (
              <>
                <div className="flex justify-between text-slate-400">
                  <span>Total Test Cases</span>
                  <span className="font-mono text-slate-100">{latestRun.total_cases}</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Threat Blocking Rate</span>
                  <span className="font-mono text-emerald-400">{latestRun.attack_blocking_rate}%</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Attack Success Rate</span>
                  <span className="font-mono text-slate-100">{latestRun.attack_success_rate}%</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>False Positive Rate</span>
                  <span className="font-mono text-slate-100">{latestRun.false_positive_rate}%</span>
                </div>
              </>
            ) : (
              <p className="text-slate-500">Run SentinelBench to include benchmark metrics in reports.</p>
            )}
          </div>
        </div>
      </Card>
    </div>
  );
}
