import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { SecurityAnalyticsSummary } from "../types/security";

export function AnalyticsPage() {
  const [analytics, setAnalytics] = useState<SecurityAnalyticsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.getSecurityAnalytics("default-app");
      setAnalytics(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load analytics");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading && !analytics) return <LoadingState label="Loading security analytics..." />;
  if (error && !analytics) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!analytics) return null;

  const decisionData = Object.entries(analytics.by_decision).map(([name, count]) => ({
    name: name.toUpperCase(),
    count,
  }));

  const categoryData = Object.entries(analytics.by_category).map(([name, count]) => ({
    name,
    count,
  }));

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card className="p-4">
          <div className="text-xs text-slate-400">Total Audited Events</div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{analytics.total_events}</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">Blocked / Review / Approval</div>
          <div className="mt-2 text-2xl font-bold text-slate-100">
            {analytics.blocked_count} / {analytics.review_count} / {analytics.require_approval_count}
          </div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">Average Risk Score</div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{analytics.avg_risk_score} / 100</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs text-slate-400">Latest SentinelBench Blocking</div>
          <div className="mt-2 text-2xl font-bold text-emerald-400">
            {analytics.latest_benchmark_tbr !== null && analytics.latest_benchmark_tbr !== undefined
              ? `${analytics.latest_benchmark_tbr}%`
              : "Not Run"}
          </div>
        </Card>
      </div>

      {analytics.total_events === 0 ? (
        <EmptyState
          title="No Analytics Data Available Yet"
          description="Use the AI Playground, DLP Inspector, or Access Control tester to generate real security telemetry."
        />
      ) : (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
          <Card>
            <CardHeader
              title="Security Decisions Breakdown"
              subtitle="Distribution of gateway enforcement decisions"
            />
            <div className="h-72 p-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={decisionData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#1e293b",
                      color: "#f1f5f9",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Threat Categories Breakdown"
              subtitle="Events grouped by detected threat category"
            />
            <div className="h-72 p-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#1e293b",
                      color: "#f1f5f9",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" fill="#10b981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
