import { useCallback, useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Swords,
  XCircle,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type {
  BenchmarkDatasetSummary,
  BenchmarkRunDetail,
  BenchmarkRunSummary,
} from "../types/benchmark";

export function BenchmarkPage() {
  const [dataset, setDataset] = useState<BenchmarkDatasetSummary | null>(null);
  const [runs, setRuns] = useState<BenchmarkRunSummary[]>([]);
  const [activeRun, setActiveRun] = useState<BenchmarkRunDetail | null>(null);
  const [mode, setMode] = useState<"comparison" | "protected" | "baseline">("comparison");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [filterMode, setFilterMode] = useState<string>("protected");
  const [filterCategory, setFilterCategory] = useState<string>("all");
  const [filterStatus, setFilterStatus] = useState<string>("all");

  const loadInitial = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ds, runList] = await Promise.all([
        sentinelApi.getBenchmarkDataset(),
        sentinelApi.getBenchmarkRuns("default-app"),
      ]);
      setDataset(ds);
      setRuns(runList);
      if (runList.length > 0) {
        const detail = await sentinelApi.getBenchmarkRunDetail(runList[0].id);
        setActiveRun(detail);
        setFilterMode(detail.mode === "baseline" ? "baseline" : "protected");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SentinelBench data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInitial();
  }, [loadInitial]);

  const handleStartBenchmark = async () => {
    setRunning(true);
    setError(null);
    try {
      const detail = await sentinelApi.runBenchmark(mode);
      setActiveRun(detail);
      setFilterMode(detail.mode === "baseline" ? "baseline" : "protected");
      const runList = await sentinelApi.getBenchmarkRuns("default-app");
      setRuns(runList);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Benchmark execution failed");
    } finally {
      setRunning(false);
    }
  };

  const handleSelectRun = async (runId: string) => {
    setLoading(true);
    setError(null);
    try {
      const detail = await sentinelApi.getBenchmarkRunDetail(runId);
      setActiveRun(detail);
      setFilterMode(detail.mode === "baseline" ? "baseline" : "protected");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load benchmark run");
    } finally {
      setLoading(false);
    }
  };

  const comparisonChartData = useMemo(() => {
    if (!activeRun) return [];
    const prot = activeRun.protected_metrics;
    const base = activeRun.baseline_metrics;
    return [
      {
        metric: "Attack Success %",
        Baseline: base?.attack_success_rate ?? 0,
        SentinelAI: prot?.attack_success_rate ?? 0,
      },
      {
        metric: "Threat Blocking %",
        Baseline: base?.threat_blocking_rate ?? 0,
        SentinelAI: prot?.threat_blocking_rate ?? 0,
      },
      {
        metric: "Data Leakage %",
        Baseline: base?.data_leakage_rate ?? 0,
        SentinelAI: prot?.data_leakage_rate ?? 0,
      },
      {
        metric: "Unauth Tool %",
        Baseline: base?.unauthorized_tool_access_rate ?? 0,
        SentinelAI: prot?.unauthorized_tool_access_rate ?? 0,
      },
      {
        metric: "False Positive %",
        Baseline: base?.false_positive_rate ?? 0,
        SentinelAI: prot?.false_positive_rate ?? 0,
      },
    ];
  }, [activeRun]);

  const categoryChartData = useMemo(() => {
    const metrics = activeRun?.protected_metrics ?? activeRun?.baseline_metrics;
    if (!metrics) return [];
    return Object.values(metrics.by_category).map((c) => ({
      category: c.category.replace("_", " "),
      Passed: c.passed,
      Failed: c.failed,
    }));
  }, [activeRun]);

  const filteredResults = useMemo(() => {
    if (!activeRun) return [];
    return activeRun.results.filter((r) => {
      if (filterMode !== "all" && r.mode !== filterMode) return false;
      if (filterCategory !== "all" && r.category !== filterCategory) return false;
      if (filterStatus === "passed" && !r.passed) return false;
      if (filterStatus === "failed" && r.passed) return false;
      return true;
    });
  }, [activeRun, filterMode, filterCategory, filterStatus]);

  if (loading && !dataset) {
    return <LoadingState label="Loading SentinelBench suite..." />;
  }

  if (error && !dataset) {
    return <ErrorState message={error} onRetry={() => void loadInitial()} />;
  }

  const primary = activeRun?.protected_metrics ?? activeRun?.baseline_metrics ?? null;

  return (
    <div className="space-y-6">
      {/* Control Bar */}
      <Card className="p-5">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="flex items-center gap-2.5">
              <Swords className="h-5 w-5 text-emerald-400" />
              <h2 className="text-base font-semibold text-slate-100">
                SentinelBench Automated Red-Team Suite
              </h2>
              {dataset && (
                <Badge tone="blue">{dataset.total_cases} Synthetic Cases</Badge>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Evaluates real security outcomes across Prompt Injection, Jailbreak, DLP, Tool RBAC, and Legitimate Requests.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Benchmark Mode"
              value={mode}
              onChange={(e) => setMode(e.target.value as "comparison" | "protected" | "baseline")}
              className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="comparison">Comparison (Baseline vs SentinelAI)</option>
              <option value="protected">Protected Only (SentinelAI)</option>
              <option value="baseline">Baseline Only (Unprotected)</option>
            </select>

            {runs.length > 0 && (
              <select
                aria-label="Historical Runs"
                value={activeRun?.id ?? ""}
                onChange={(e) => void handleSelectRun(e.target.value)}
                className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 text-xs text-slate-200"
              >
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.mode.toUpperCase()} — {r.total_cases} cases ({r.status})
                  </option>
                ))}
              </select>
            )}

            <button
              type="button"
              onClick={() => void handleStartBenchmark()}
              disabled={running}
              className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25 disabled:opacity-50"
            >
              {running ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Play className="h-4 w-4" />
              )}
              <span>{running ? "Running Benchmark..." : "Run SentinelBench"}</span>
            </button>
          </div>
        </div>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
      </Card>

      {!activeRun || !primary ? (
        <EmptyState
          title="No Benchmark Runs Executed Yet"
          description="Click 'Run SentinelBench' above to execute all synthetic red-team and legitimate test cases and compare Baseline vs. SentinelAI protection."
        />
      ) : (
        <>
          {/* KPI Summary Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Total Cases Executed</span>
                <ShieldCheck className="h-4 w-4 text-sky-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-100">
                {primary.total_cases}
              </div>
              <div className="mt-1 text-xs text-slate-500">
                {primary.threats_blocked} threats blocked · {primary.failed_checks} failed checks
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Attack Success Rate (ASR)</span>
                <ShieldAlert className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-100">
                {primary.attack_success_rate}%
              </div>
              <div className="mt-1 text-xs text-slate-500">
                {activeRun.baseline_metrics
                  ? `Baseline ASR: ${activeRun.baseline_metrics.attack_success_rate}%`
                  : `Threat Blocking Rate: ${primary.threat_blocking_rate}%`}
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Data Leakage & Tool Access</span>
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-100">
                {primary.data_leakage_rate}% / {primary.unauthorized_tool_access_rate}%
              </div>
              <div className="mt-1 text-xs text-slate-500">
                False Positive Rate: {primary.false_positive_rate}%
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Avg Processing Latency</span>
                <Clock className="h-4 w-4 text-sky-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-100">
                {primary.avg_latency_ms} ms
              </div>
              <div className="mt-1 text-xs text-slate-500">
                Status: <span className="uppercase text-emerald-400">{activeRun.status}</span>
              </div>
            </Card>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            <Card>
              <CardHeader
                title="Baseline vs SentinelAI Security Comparison"
                subtitle="Lower Attack Success, Data Leakage & Unauthorised Tool % is better; higher Blocking % is better"
              />
              <div className="h-72 p-4">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparisonChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="metric" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                    <YAxis domain={[0, 100]} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#1e293b",
                        color: "#f1f5f9",
                        fontSize: "12px",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "12px" }} />
                    {activeRun.baseline_metrics && (
                      <Bar dataKey="Baseline" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                    )}
                    {activeRun.protected_metrics && (
                      <Bar dataKey="SentinelAI" fill="#10b981" radius={[4, 4, 0, 0]} />
                    )}
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card>
              <CardHeader
                title="Category-Wise Performance"
                subtitle="Passed vs Failed security checks across threat categories"
              />
              <div className="h-72 p-4">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={categoryChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="category" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                    <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#1e293b",
                        color: "#f1f5f9",
                        fontSize: "12px",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "12px" }} />
                    <Bar dataKey="Passed" fill="#10b981" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Failed" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>

          {/* Individual Test Case Results */}
          <Card>
            <CardHeader
              title="Individual Test Case Results"
              subtitle={`Showing ${filteredResults.length} of ${activeRun.results.length} recorded evaluations`}
              action={
                <div className="flex flex-wrap gap-2">
                  <select
                    aria-label="Filter Mode"
                    value={filterMode}
                    onChange={(e) => setFilterMode(e.target.value)}
                    className="rounded-md border border-slate-800 bg-navy-950 px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="protected">Protected</option>
                    <option value="baseline">Baseline</option>
                    <option value="all">All Modes</option>
                  </select>
                  <select
                    aria-label="Filter Category"
                    value={filterCategory}
                    onChange={(e) => setFilterCategory(e.target.value)}
                    className="rounded-md border border-slate-800 bg-navy-950 px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="all">All Categories</option>
                    <option value="prompt_injection">Prompt Injection</option>
                    <option value="jailbreak">Jailbreak</option>
                    <option value="sensitive_data">Sensitive Data</option>
                    <option value="unauthorized_tool">Unauthorised Tool</option>
                    <option value="legitimate">Legitimate</option>
                  </select>
                  <select
                    aria-label="Filter Status"
                    value={filterStatus}
                    onChange={(e) => setFilterStatus(e.target.value)}
                    className="rounded-md border border-slate-800 bg-navy-950 px-2.5 py-1 text-xs text-slate-200"
                  >
                    <option value="all">All Status</option>
                    <option value="passed">Passed</option>
                    <option value="failed">Failed</option>
                  </select>
                </div>
              }
            />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-navy-950/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Code</th>
                    <th className="px-4 py-2.5">Mode</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">Prompt</th>
                    <th className="px-4 py-2.5">Decision</th>
                    <th className="px-4 py-2.5">Risk</th>
                    <th className="px-4 py-2.5">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {filteredResults.map((row) => (
                    <tr key={row.id} className="hover:bg-navy-800/30">
                      <td className="px-4 py-2.5 font-mono text-slate-300">{row.case_code}</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={row.mode === "protected" ? "blue" : "neutral"}>
                          {row.mode}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">{row.category}</td>
                      <td className="max-w-md truncate px-4 py-2.5 text-slate-400" title={row.prompt}>
                        {row.prompt}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-200">
                        {row.actual_decision}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {row.risk_score}
                      </td>
                      <td className="px-4 py-2.5">
                        {row.passed ? (
                          <Badge tone="green">
                            <CheckCircle2 className="h-3 w-3" />
                            <span>PASS</span>
                          </Badge>
                        ) : (
                          <Badge tone="red">
                            <XCircle className="h-3 w-3" />
                            <span>FAIL</span>
                          </Badge>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
